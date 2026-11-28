using System.Buffers.Binary;

namespace Xrypt.Engine.Browser;

/// <summary>
/// Implements the framing Chrome and Firefox use with a native messaging host. Each message is UTF-8 JSON
/// preceded by its length as a 32-bit unsigned integer in machine byte order, which is little-endian on
/// every platform Xrypt ships for.
/// </summary>
public static class NativeMessaging
{
    /// <summary>The largest message accepted from the browser. Browser link messages take a few hundred bytes;
    /// the browsers allow far more, which only a broken or hostile sender would use.</summary>
    public const int MaxIncomingBytes = 64 * 1024;

    /// <summary>The largest message a host may send to the browser, the limit both browsers apply.</summary>
    public const int MaxOutgoingBytes = 1024 * 1024;

    /// <summary>
    /// Reads the next message, or returns null when the browser closed the stream between messages, which is
    /// the normal end. A stream that ends inside a message, or a message above <see cref="MaxIncomingBytes"/>,
    /// throws <see cref="InvalidDataException"/>, since the framing cannot be trusted afterwards.
    /// </summary>
    public static async Task<byte[]?> ReadAsync(Stream input, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        byte[] header = new byte[4];
        int got = await ReadFullyAsync(input, header, ct).ConfigureAwait(false);
        if (got == 0)
        {
            return null;
        }

        if (got < header.Length)
        {
            throw new InvalidDataException("The browser message ended inside its length prefix.");
        }

        uint length = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (length > MaxIncomingBytes)
        {
            throw new InvalidDataException($"The browser sent a {length}-byte message, and the limit is {MaxIncomingBytes} bytes.");
        }

        byte[] message = new byte[length];
        if (await ReadFullyAsync(input, message, ct).ConfigureAwait(false) < message.Length)
        {
            throw new InvalidDataException("The browser message ended before its stated length.");
        }

        return message;
    }

    /// <summary>Writes one message and flushes it, because the browser waits for it.</summary>
    public static async Task WriteAsync(Stream output, ReadOnlyMemory<byte> message, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(output);
        if (message.Length > MaxOutgoingBytes)
        {
            throw new ArgumentException($"A message to the browser is limited to {MaxOutgoingBytes} bytes.", nameof(message));
        }

        byte[] header = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)message.Length);
        await output.WriteAsync(header, ct).ConfigureAwait(false);
        await output.WriteAsync(message, ct).ConfigureAwait(false);
        await output.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task<int> ReadFullyAsync(Stream input, byte[] buffer, CancellationToken ct)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = await input.ReadAsync(buffer.AsMemory(total), ct).ConfigureAwait(false);
            if (n == 0)
            {
                break;
            }

            total += n;
        }

        return total;
    }
}

/// <summary>
/// Implements the local channel between the native host (or a second launch of the app) and the running
/// app. A connection carries one request line and one reply line, then closes. A line is a JSON object
/// followed by '\n'; compact JSON never contains a raw newline.
/// </summary>
public static class CompanionWire
{
    /// <summary>Reads one line without its newline. Returns null when the other side closed before sending
    /// anything, and throws <see cref="InvalidDataException"/> when the line exceeds <paramref name="maxBytes"/>
    /// or the stream ends inside it.</summary>
    public static async Task<byte[]?> ReadLineAsync(Stream input, int maxBytes, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        var line = new MemoryStream();
        byte[] oneBuf = new byte[1];
        Memory<byte> one = oneBuf;
        while (true)
        {
            int n = await input.ReadAsync(one, ct).ConfigureAwait(false);
            if (n == 0)
            {
                if (line.Length == 0)
                {
                    return null;
                }

                throw new InvalidDataException("The message ended without a newline.");
            }

            if (oneBuf[0] == (byte)'\n')
            {
                return line.ToArray();
            }

            if (line.Length >= maxBytes)
            {
                throw new InvalidDataException($"A message is limited to {maxBytes} bytes.");
            }

            line.WriteByte(oneBuf[0]);
        }
    }

    public static async Task WriteLineAsync(Stream output, ReadOnlyMemory<byte> json, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(output);
        if (json.Span.IndexOf((byte)'\n') >= 0)
        {
            throw new ArgumentException("A message cannot contain a newline.", nameof(json));
        }

        byte[] framed = new byte[json.Length + 1];
        json.CopyTo(framed);
        framed[^1] = (byte)'\n';
        await output.WriteAsync(framed, ct).ConfigureAwait(false);
        await output.FlushAsync(ct).ConfigureAwait(false);
    }
}
