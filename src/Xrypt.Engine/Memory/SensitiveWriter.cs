using System.Buffers;
using System.Security.Cryptography;

namespace Xrypt.Engine.Memory;

/// <summary>
/// Collects secret bytes (a slot's JSON, an RPC request carrying a seed or wallet password) as an
/// <see cref="IBufferWriter{T}"/>. The memory comes from the pinned heap, so the collector never leaves a moved
/// copy, is never rented from a pool, and is zeroed whenever it grows and on <see cref="Dispose"/>.
/// System.Text.Json and HttpClient otherwise write into pooled buffers that are returned uncleared, which would
/// keep a serialized seed in memory after a lock.
/// </summary>
internal sealed class SensitiveWriter : IBufferWriter<byte>, IDisposable
{
    private byte[] _buffer;
    private int _written;
    private bool _disposed;

    public SensitiveWriter(int initialCapacity = 4096)
    {
        _buffer = GC.AllocateArray<byte>(Math.Max(initialCapacity, 256), pinned: true);
    }

    /// <summary>Gets the bytes written so far.</summary>
    public ReadOnlySpan<byte> WrittenSpan
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _buffer.AsSpan(0, _written);
        }
    }

    public int WrittenCount => _written;

    /// <summary>Gets the whole backing array for APIs that take an array, offset and count. Only the first
    /// <see cref="WrittenCount"/> bytes are content, and the array is zeroed on <see cref="Dispose"/>.</summary>
    public byte[] UnsafeArray
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _buffer;
        }
    }

    public void Advance(int count)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (count < 0 || count > _buffer.Length - _written)
        {
            throw new ArgumentOutOfRangeException(nameof(count));
        }

        _written += count;
    }

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        EnsureRoom(sizeHint);
        return _buffer.AsMemory(_written);
    }

    public Span<byte> GetSpan(int sizeHint = 0)
    {
        EnsureRoom(sizeHint);
        return _buffer.AsSpan(_written);
    }

    /// <summary>Appends <paramref name="bytes"/>.</summary>
    public void Write(ReadOnlySpan<byte> bytes)
    {
        bytes.CopyTo(GetSpan(bytes.Length));
        Advance(bytes.Length);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_buffer);
        _written = 0;
        _disposed = true;
        GC.SuppressFinalize(this);
    }

    // A writer whose Dispose was missed is zeroed on collection rather than left on the pinned heap, which is never
    // compacted. Only the current buffer needs it, because a grown-out one was zeroed when it was replaced.
    ~SensitiveWriter() => CryptographicOperations.ZeroMemory(_buffer);

    private void EnsureRoom(int sizeHint)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        int needed = Math.Max(sizeHint, 1);
        if (_buffer.Length - _written >= needed)
        {
            return;
        }

        int size = (int)Math.Min(Array.MaxLength, Math.Max((long)_buffer.Length * 2, (long)_written + needed));
        if (size - _written < needed)
        {
            throw new InvalidOperationException("The secret buffer has reached its maximum size.");
        }

        byte[] next = GC.AllocateArray<byte>(size, pinned: true);
        _buffer.AsSpan(0, _written).CopyTo(next);
        CryptographicOperations.ZeroMemory(_buffer);
        _buffer = next;
    }
}
