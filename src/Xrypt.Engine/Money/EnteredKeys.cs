using Xrypt.Engine.Memory;

namespace Xrypt.Engine.Money;

/// <summary>
/// Holds the two secrets a secure wallet opens with: the seed passphrase the user typed (the Monero seed offset)
/// and the password its wallet-rpc files are written under. Neither is persisted. Both reach monero-wallet-rpc
/// from pinned memory and are zeroed by <see cref="Dispose"/> once the wallet is open; the wallet service keeps its own
/// copy of the file password until the scan is done (<see cref="Rpc.MoneroWalletService.ReadPoolAgainAsync"/>). The seed words come from
/// the open wallet (<see cref="Vault.WalletCredentials.Mnemonic"/>), whose
/// <see cref="Vault.WalletCredentials.SeedOffset"/> and <see cref="Vault.WalletCredentials.EphemeralWalletPassword"/>
/// remain empty.
/// </summary>
public sealed class EnteredKeys : IDisposable
{
    public EnteredKeys(CharSecret seedOffset, CharSecret filePassword)
    {
        SeedOffset = seedOffset ?? throw new ArgumentNullException(nameof(seedOffset));
        FilePassword = filePassword ?? throw new ArgumentNullException(nameof(filePassword));
    }

    /// <summary>Gets the passphrase exactly as typed. Every character is kept because it is hashed byte for byte.</summary>
    public CharSecret SeedOffset { get; }

    /// <summary>Gets the keys-file password. It is random when the files live only in the session folder, and derived
    /// from the passphrase when they are kept in a folder the user picked (<see cref="KeptWalletFiles.DeriveFilePassword"/>).</summary>
    public CharSecret FilePassword { get; }

    public bool IsDisposed => SeedOffset.IsDisposed || FilePassword.IsDisposed;

    public void Dispose()
    {
        SeedOffset.Dispose();
        FilePassword.Dispose();
    }
}
