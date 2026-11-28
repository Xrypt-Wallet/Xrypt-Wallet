using System.Security.Cryptography;

namespace Xrypt.Engine.Money;

/// <summary>
/// Carries the monero-wallet-rpc files of one wallet, copied out of its session folder when its backend stopped.
/// The keys file holds the keys, encrypted by wallet-rpc under the ephemeral wallet password; the wallet file
/// holds the scan position, the coins and the history. A new backend that opens them resumes where the old one
/// stopped instead of rescanning from the restore height. <see cref="Dispose"/> zeroes both buffers.
/// </summary>
public sealed class WalletFiles : IDisposable
{
    public WalletFiles(byte[] keys, byte[] cache, string address)
    {
        Keys = keys ?? throw new ArgumentNullException(nameof(keys));
        Cache = cache ?? throw new ArgumentNullException(nameof(cache));
        Address = address ?? throw new ArgumentNullException(nameof(address));
    }

    /// <summary>Gets the contents of the keys file ("w.keys").</summary>
    public byte[] Keys { get; }

    /// <summary>Gets the contents of the wallet file ("w"), which holds the scan, the coins and the history.</summary>
    public byte[] Cache { get; }

    /// <summary>Gets the main address the backend reported when the files were copied.</summary>
    public string Address { get; }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(Keys);
        CryptographicOperations.ZeroMemory(Cache);
    }
}
