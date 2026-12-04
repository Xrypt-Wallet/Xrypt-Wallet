using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Xrypt.Engine.Memory;

/// <summary>
/// Holds secret characters that are not allowed to become a string: the seed passphrase typed for a wallet the
/// vault does not store (a secure wallet) and the password for that wallet's files. The characters sit in pinned
/// memory owned by this object and are zeroed by <see cref="Dispose"/>. A wallet-rpc request that includes one
/// copies it directly into the request's pinned buffer (<see cref="SensitiveJson.WriteRpcString"/>), so no string
/// copy is created along the way.
/// </summary>
[JsonConverter(typeof(Converter))]
public sealed class CharSecret : IDisposable
{
    private readonly char[] _chars;
    private bool _disposed;

    public CharSecret(ReadOnlySpan<char> text)
    {
        _chars = GC.AllocateArray<char>(text.Length, pinned: true);
        text.CopyTo(_chars);
    }

    private CharSecret(int length) => _chars = GC.AllocateArray<char>(length, pinned: true);

    public int Length => _chars.Length;

    /// <summary>Gets the characters for reading in place. The span is not to be stored or turned into a string.</summary>
    public ReadOnlySpan<char> Span
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _chars;
        }
    }

    public bool IsDisposed => _disposed;

    /// <summary>Returns <paramref name="bytes"/> random bytes in hexadecimal, a wallet file password that is
    /// never typed.</summary>
    public static CharSecret RandomHex(int bytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(bytes);
        byte[] random = GC.AllocateArray<byte>(bytes, pinned: true);
        try
        {
            RandomNumberGenerator.Fill(random);
            return Hex(random);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(random);
        }
    }

    /// <summary>Encodes <paramref name="bytes"/> as upper-case hexadecimal directly into pinned memory.</summary>
    internal static CharSecret Hex(ReadOnlySpan<byte> bytes)
    {
        var hex = new CharSecret(bytes.Length * 2);
        if (!Convert.TryToHexString(bytes, hex._chars, out int written) || written != hex._chars.Length)
        {
            hex.Dispose();
            throw new InvalidOperationException("Hexadecimal encoding of the bytes failed.");
        }

        return hex;
    }

    public void Dispose()
    {
        Array.Clear(_chars);
        _disposed = true;
        GC.SuppressFinalize(this);
    }

    // A buffer whose Dispose was missed is zeroed on collection rather than left on the pinned heap, which is never
    // compacted. AsSpan copes with an array the constructor never assigned.
    ~CharSecret() => CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(_chars.AsSpan()));

    /// <summary>Serializes the value as a JSON string through pinned buffers. Deserializing is not supported.</summary>
    internal sealed class Converter : JsonConverter<CharSecret>
    {
        public override CharSecret Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            throw new NotSupportedException("Secrets are write-only and cannot be deserialized.");

        public override void Write(Utf8JsonWriter writer, CharSecret value, JsonSerializerOptions options) =>
            SensitiveJson.WriteRpcString(writer, value.Span, earlierSurrogateForm: false);
    }
}
