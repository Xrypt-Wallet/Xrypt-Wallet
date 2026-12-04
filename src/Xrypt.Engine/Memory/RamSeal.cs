using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Xrypt.Engine.Logging;

namespace Xrypt.Engine.Memory;

/// <summary>
/// Encrypts a secret in RAM while it waits between uses, in the way VeraCrypt protects its master keys. Data is
/// sealed with AES-256-GCM under a key that is never kept: it is the SHA-256 of a 1 MiB random pool, computed
/// for each operation and zeroed straight after, so a memory capture that misses or corrupts any part of the
/// pool cannot recover it. On Windows the pool itself is also encrypted by the system between uses
/// (CryptProtectMemory, same-process scope), which leaves neither the key nor the pool readable in a dump. The
/// pool's pages are locked in RAM when the system permits, and a refusal is written to the log once per run.
///
/// Each vault session has its own seal: a fresh pool on unlock, zeroed when the session ends by lock or exit,
/// after which nothing sealed under it can be opened. The seal defends against memory capture, not against code
/// running inside this process, which can unseal exactly as the app does.
/// </summary>
public sealed class RamSeal : IDisposable
{
    internal const int PoolBytes = 1 << 20;
    private const int KeyBytes = 32;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;
    private const uint CryptProtectMemorySameProcess = 0;

    private readonly object _sync = new();
    private readonly byte[] _pool;
    private readonly bool _pagesLocked;
    private bool _disposed;

    /// <exception cref="CryptographicException">Windows could not protect the pool. The seal is then not created,
    /// rather than holding the pool unprotected.</exception>
    public RamSeal()
    {
        _pool = GC.AllocateArray<byte>(PoolBytes, pinned: true);
        RandomNumberGenerator.Fill(_pool);
        _pagesLocked = LockForTesting.Value is { } tryLock ? tryLock(_pool) : PageLock.TryLock(_pool);
        if (!_pagesLocked)
        {
            // The same for every session and either password, so the line says nothing about which one opened.
            Log.WarnOnce("seal-pool-pageable", "The seal pool could not be locked in RAM, so it can be paged to disk.");
        }
        try
        {
            ProtectPool();
        }
        catch
        {
            Wipe();
            throw;
        }
    }

    /// <summary>Gets whether the pool's pages are locked in RAM, which keeps them out of the page file and swap.</summary>
    public bool PagesLocked => _pagesLocked;

    /// <summary>Test hook that replaces the page lock, so a test can make the system refuse it. Null in the app.</summary>
    internal static readonly AsyncLocal<Func<byte[], bool>?> LockForTesting = new();

    /// <summary>Test hook invoked wherever the pool is protected, so a test can make protection fail. Null in
    /// the app.</summary>
    internal Action? ProtectForTesting { get; set; }

    private IntPtr Address => Marshal.UnsafeAddrOfPinnedArrayElement(_pool, 0);

    /// <summary>Returns the sealed form of <paramref name="plaintext"/> (nonce, tag, ciphertext). It contains no
    /// plaintext and may be stored anywhere.</summary>
    public byte[] Seal(ReadOnlySpan<byte> plaintext)
    {
        byte[] sealedBytes = new byte[NonceBytes + TagBytes + plaintext.Length];
        Span<byte> nonce = sealedBytes.AsSpan(0, NonceBytes);
        RandomNumberGenerator.Fill(nonce);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            using PinnedSecret key = DeriveKey();
            using var gcm = new AesGcm(key.Span, TagBytes);
            gcm.Encrypt(nonce, plaintext, sealedBytes.AsSpan(NonceBytes + TagBytes), sealedBytes.AsSpan(NonceBytes, TagBytes));
        }

        return sealedBytes;
    }

    /// <summary>Returns the plaintext of <paramref name="sealedBytes"/> in a buffer that the caller disposes,
    /// and so zeroes, as soon as it has been used.</summary>
    /// <exception cref="ObjectDisposedException">The seal has ended because the vault locked.</exception>
    /// <exception cref="CryptographicException">The data was not sealed under this seal or has been altered.</exception>
    public PinnedSecret Unseal(byte[] sealedBytes)
    {
        ArgumentNullException.ThrowIfNull(sealedBytes);
        if (sealedBytes.Length < NonceBytes + TagBytes)
        {
            throw new CryptographicException("The data is too short to be a sealed secret.");
        }

        var plaintext = new PinnedSecret(sealedBytes.Length - NonceBytes - TagBytes);
        try
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                using PinnedSecret key = DeriveKey();
                using var gcm = new AesGcm(key.Span, TagBytes);
                gcm.Decrypt(sealedBytes.AsSpan(0, NonceBytes), sealedBytes.AsSpan(NonceBytes + TagBytes),
                    sealedBytes.AsSpan(NonceBytes, TagBytes), plaintext.Span);
            }

            return plaintext;
        }
        catch
        {
            plaintext.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            Wipe();
        }
    }

    // Runs under _sync. When the pool cannot be protected again it is zeroed and the seal ends (nothing sealed
    // under it opens afterwards) instead of staying in the clear, and the key is disposed with it.
    private PinnedSecret DeriveKey()
    {
        var key = new PinnedSecret(KeyBytes);
        try
        {
            UnprotectPool();
            try
            {
                SHA256.HashData(_pool, key.Span);
            }
            catch
            {
                ReprotectOrEnd();
                throw;
            }

            ReprotectOrEnd();
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    // Runs under _sync.
    private void ReprotectOrEnd()
    {
        try
        {
            ProtectPool();
        }
        catch
        {
            _disposed = true;
            Wipe();
            throw;
        }
    }

    private void ProtectPool()
    {
        ProtectForTesting?.Invoke();
        if (OperatingSystem.IsWindows() && !CryptProtectMemory(Address, PoolBytes, CryptProtectMemorySameProcess))
        {
            throw new CryptographicException("System memory protection failed (Windows error " + Marshal.GetLastPInvokeError() + ").");
        }
    }

    private void UnprotectPool()
    {
        if (OperatingSystem.IsWindows() && !CryptUnprotectMemory(Address, PoolBytes, CryptProtectMemorySameProcess))
        {
            throw new CryptographicException("System memory protection failed (Windows error " + Marshal.GetLastPInvokeError() + ").");
        }
    }

    private void Wipe()
    {
        CryptographicOperations.ZeroMemory(_pool);
        if (_pagesLocked)
        {
            PageLock.Unlock(_pool);
        }
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectMemory(IntPtr data, uint size, uint flags);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectMemory(IntPtr data, uint size, uint flags);

    /// <summary>Locks pages in RAM with VirtualLock or mlock where possible. When a working-set or memlock limit
    /// refuses, the pool still works and is merely pageable.</summary>
    private static class PageLock
    {
        public static bool TryLock(byte[] pinned)
        {
            try
            {
                IntPtr at = Marshal.UnsafeAddrOfPinnedArrayElement(pinned, 0);
                if (OperatingSystem.IsWindows())
                {
                    // VirtualLock locks no more than the minimum working set allows (about 200 KiB by default), so a
                    // refusal raises both working-set bounds by twice the pool's size once, as VeraCrypt does, and
                    // tries again. Raising the minimum takes a right every account has by default.
                    return VirtualLock(at, (UIntPtr)pinned.Length)
                           || (GrowWorkingSet(2 * pinned.Length) && VirtualLock(at, (UIntPtr)pinned.Length));
                }

                return (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()) && mlock(at, (UIntPtr)pinned.Length) == 0;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
            {
                return false;
            }
        }

        public static void Unlock(byte[] pinned)
        {
            try
            {
                IntPtr at = Marshal.UnsafeAddrOfPinnedArrayElement(pinned, 0);
                if (OperatingSystem.IsWindows())
                {
                    _ = VirtualUnlock(at, (UIntPtr)pinned.Length);
                }
                else if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
                {
                    _ = munlock(at, (UIntPtr)pinned.Length);
                }
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
            {
            }
        }

        private static bool GrowWorkingSet(int bytes)
        {
            IntPtr self = GetCurrentProcess();
            nuint extra = (nuint)bytes;
            return GetProcessWorkingSetSize(self, out UIntPtr minimum, out UIntPtr maximum)
                   && maximum <= nuint.MaxValue - extra // never true in practice, but an overflow must not end the unlock
                   && SetProcessWorkingSetSize(self, minimum + extra, maximum + extra);
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessWorkingSetSize(IntPtr process, out UIntPtr minimum, out UIntPtr maximum);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetProcessWorkingSetSize(IntPtr process, UIntPtr minimum, UIntPtr maximum);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool VirtualLock(IntPtr address, UIntPtr size);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool VirtualUnlock(IntPtr address, UIntPtr size);

        [DllImport("libc", SetLastError = true)]
        private static extern int mlock(IntPtr address, UIntPtr size);

        [DllImport("libc", SetLastError = true)]
        private static extern int munlock(IntPtr address, UIntPtr size);
    }
}
