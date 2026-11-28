using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Xrypt.Engine.Memory;

/// <summary>
/// Reads and writes JSON string values that may contain a secret (a seed, its passphrase, a wallet file
/// password, a key, or anything else in a slot or a wallet-rpc request) without going through the runtime's
/// pooled buffers. Utf8JsonWriter escapes strings that need it (a quote, a plus sign, any non-ASCII character)
/// and Utf8JsonReader.GetString() unescapes them in arrays rented from the shared pool and returned without
/// clearing, which would leave a long seed passphrase in memory after a lock. Escaped strings are handled here
/// in pinned memory that the app zeroes.
/// </summary>
internal static class SensitiveJson
{
    /// <summary>Routes every string value through <see cref="ReadString"/> and <see cref="WriteString"/> when
    /// added to <see cref="JsonSerializerOptions.Converters"/> for both directions. Dictionary keys keep the
    /// default handling.</summary>
    internal sealed class StringConverter : JsonConverter<string>
    {
        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            ReadString(ref reader);

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
            WriteString(writer, value);
    }

    /// <summary>Decodes a JSON string value without renting uncleared buffers from <see cref="ArrayPool{T}.Shared"/>.</summary>
    public static string? ReadString(ref Utf8JsonReader reader)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return null;
        }

        if (reader.TokenType != JsonTokenType.String)
        {
            return reader.GetString();
        }

        if (!reader.ValueIsEscaped && !reader.HasValueSequence)
        {
            return Encoding.UTF8.GetString(reader.ValueSpan);
        }

        int maxBytes = reader.HasValueSequence ? checked((int)reader.ValueSequence.Length) : reader.ValueSpan.Length;
        if (maxBytes == 0)
        {
            return string.Empty;
        }

        byte[] utf8 = GC.AllocateUninitializedArray<byte>(maxBytes, pinned: true);
        try
        {
            int written = reader.CopyString(utf8);
            return Encoding.UTF8.GetString(utf8.AsSpan(0, written));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }

    /// <summary>Writes <paramref name="value"/> as a JSON string with the same escaping that
    /// <see cref="Utf8JsonWriter.WriteStringValue(ReadOnlySpan{char})"/> applies.</summary>
    public static void WriteString(Utf8JsonWriter writer, ReadOnlySpan<char> value)
    {
        ArgumentNullException.ThrowIfNull(writer);

        // Room for the two quotes and up to six output characters (a u-escape) per input character.
        char[] escaped = GC.AllocateArray<char>((value.Length * 6) + 2, pinned: true);
        byte[]? utf8 = null;
        try
        {
            OperationStatus status = JavaScriptEncoder.Default.Encode(value, escaped.AsSpan(1, escaped.Length - 2), out int consumed, out int written);
            if (status != OperationStatus.Done || consumed != value.Length)
            {
                throw new InvalidOperationException("JSON escaping of a string failed.");
            }

            if (written == value.Length)
            {
                // No escaping needed, so the writer transcodes directly into its output without a buffer of its own.
                writer.WriteStringValue(value);
                return;
            }

            escaped[0] = '"';
            escaped[written + 1] = '"';
            utf8 = GC.AllocateArray<byte>(written + 2, pinned: true);
            for (int i = 0; i < utf8.Length; i++)
            {
                char c = escaped[i];
                if (c > '\u007F')
                {
                    throw new InvalidOperationException("JSON escaping of a string failed.");
                }

                utf8[i] = (byte)c;
            }

            writer.WriteRawValue(utf8, skipInputValidation: true);
        }
        finally
        {
            Array.Clear(escaped);
            if (utf8 is not null)
            {
                CryptographicOperations.ZeroMemory(utf8);
            }
        }
    }
}
