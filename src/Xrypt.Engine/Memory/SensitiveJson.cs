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

    /// <summary>Works like <see cref="StringConverter"/>, but writes with <see cref="WriteRpcString"/>, the form
    /// monero-wallet-rpc decodes to the same bytes as every other Monero wallet.</summary>
    internal sealed class RpcStringConverter : JsonConverter<string>
    {
        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            ReadString(ref reader);

        public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
            WriteRpcString(writer, value, earlierSurrogateForm: false);
    }

    /// <summary>
    /// Writes <paramref name="value"/> as a JSON string for monero-wallet-rpc: as raw UTF-8, escaping only the quote,
    /// the backslash and control characters. The epee parser of every released wallet-rpc decodes a \u escape on
    /// its own and does not join a surrogate pair, so a character above U+FFFF written as an escaped pair (as
    /// <see cref="WriteString"/> does) arrives as two 3-byte sequences rather than its 4-byte UTF-8 form. Raw bytes
    /// are copied unchanged, so this form reaches wallet-rpc exactly as any other Monero wallet sends it. Characters
    /// up to U+FFFF give the same bytes either way.
    /// <para>
    /// <paramref name="earlierSurrogateForm"/> writes a character above U+FFFF as those two 3-byte sequences, the
    /// bytes wallet-rpc received from Xrypt 1.0.2 and earlier. Only a seed offset uses it, so a wallet stored with such
    /// a passphrase keeps opening to the same wallet. Sent as raw bytes rather than as escapes, they stay the same
    /// when wallet-rpc starts joining escaped pairs. A lone surrogate is refused.
    /// </para>
    /// </summary>
    public static void WriteRpcString(Utf8JsonWriter writer, ReadOnlySpan<char> value, bool earlierSurrogateForm)
    {
        ArgumentNullException.ThrowIfNull(writer);

        // Room for the two quotes and up to six output bytes (a u-escape, or two 3-byte sequences) per character.
        byte[] utf8 = GC.AllocateArray<byte>((value.Length * 6) + 2, pinned: true);
        try
        {
            int n = 0;
            utf8[n++] = (byte)'"';
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c == '"' || c == '\\')
                {
                    utf8[n++] = (byte)'\\';
                    utf8[n++] = (byte)c;
                }
                else if (ShortEscape(c) is { } letter)
                {
                    utf8[n++] = (byte)'\\';
                    utf8[n++] = (byte)letter;
                }
                else if (c < 0x20)
                {
                    utf8[n++] = (byte)'\\';
                    utf8[n++] = (byte)'u';
                    utf8[n++] = (byte)'0';
                    utf8[n++] = (byte)'0';
                    utf8[n++] = (byte)"0123456789abcdef"[c >> 4];
                    utf8[n++] = (byte)"0123456789abcdef"[c & 0xF];
                }
                else if (char.IsHighSurrogate(c) && i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
                {
                    if (earlierSurrogateForm)
                    {
                        n += Utf8Of3Bytes(c, utf8.AsSpan(n));
                        n += Utf8Of3Bytes(value[i + 1], utf8.AsSpan(n));
                    }
                    else
                    {
                        int cp = char.ConvertToUtf32(c, value[i + 1]);
                        utf8[n++] = (byte)(0xF0 | (cp >> 18));
                        utf8[n++] = (byte)(0x80 | ((cp >> 12) & 0x3F));
                        utf8[n++] = (byte)(0x80 | ((cp >> 6) & 0x3F));
                        utf8[n++] = (byte)(0x80 | (cp & 0x3F));
                    }

                    i++;
                }
                else if (char.IsSurrogate(c))
                {
                    throw new InvalidOperationException("The text holds a broken character and cannot be sent.");
                }
                else
                {
                    n += Utf8Of3Bytes(c, utf8.AsSpan(n));
                }
            }

            utf8[n++] = (byte)'"';
            writer.WriteRawValue(utf8.AsSpan(0, n), skipInputValidation: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }

    // The control characters that JSON (and the earlier escaping) writes with a letter.
    private static char? ShortEscape(char c) => c switch
    {
        '\b' => 'b',
        '\t' => 't',
        '\n' => 'n',
        '\f' => 'f',
        '\r' => 'r',
        _ => null,
    };

    // Encodes one UTF-16 unit as UTF-8 in one to three bytes; a surrogate gives the 3-byte form epee produces for it.
    private static int Utf8Of3Bytes(char c, Span<byte> into)
    {
        if (c < 0x80)
        {
            into[0] = (byte)c;
            return 1;
        }

        if (c < 0x800)
        {
            into[0] = (byte)(0xC0 | (c >> 6));
            into[1] = (byte)(0x80 | (c & 0x3F));
            return 2;
        }

        into[0] = (byte)(0xE0 | (c >> 12));
        into[1] = (byte)(0x80 | ((c >> 6) & 0x3F));
        into[2] = (byte)(0x80 | (c & 0x3F));
        return 3;
    }

    /// <summary>Returns true when <paramref name="value"/> holds a character above U+FFFF (a surrogate pair), the
    /// one case where <see cref="WriteRpcString"/> with and without the earlier form differ.</summary>
    public static bool HasCharacterAboveBmp(ReadOnlySpan<char> value) => value.IndexOfAnyInRange('\uD800', '\uDFFF') >= 0;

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
