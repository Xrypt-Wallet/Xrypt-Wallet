using System.Reflection;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that a password change also writes the profile, as it stood at the call (serialized on
/// the calling thread like a save), never older than a save already written and never overwritten by an older pending
/// save. A failed seal leaves the password unchanged.
/// </summary>
public sealed class OpenVaultSnapshotTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"xrtsnap_{Guid.NewGuid():N}.dat");
    private const string Password = "snapshot-password-123";
    private const string NewPassword = "snapshot-password-456";

    public OpenVaultSnapshotTests()
    {
        using var pw = Pw(Password);
        VaultStore.Create(_path, pw,
            new WalletCredentials { Name = "as created", Network = MoneroNetwork.Stagenet, Mnemonic = "abandon", RestoreHeight = 1, DaemonAddress = "http://127.0.0.1:38081", EphemeralWalletPassword = "secret" },
            argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
    }

    public void Dispose()
    {
        try { File.Delete(_path); } catch (IOException) { }
    }

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private OpenVault Open(string password = Password)
    {
        using var pw = Pw(password);
        return VaultStore.Load(_path).OpenSession(pw)!;
    }

    /// <summary>Reads the name without unlocking: an unlock re-seals the slot, after which the session under test
    /// rightly refuses to save over it (OX2-02).</summary>
    private string NameOnDisk(string password)
    {
        using PinnedSecret pw = Pw(password);
        (PinnedSecret plaintext, _) = VaultImage.Deserialize(File.ReadAllBytes(_path)).TryUnlock(pw)
            ?? throw new Xunit.Sdk.XunitException("the password opens nothing");
        using (plaintext)
        {
            return SlotContent.Deserialize(plaintext.Span, out _).Wallets[0].Name;
        }
    }

    private static object StateLockOf(OpenVault s) =>
        typeof(OpenVault).GetField("_stateLock", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(s)!;

    [Fact]
    public async Task PasswordChangeWritesProfileAsOfTheCall()
    {
        using OpenVault s = Open();
        s.Profile.Wallets[0].Name = "when called";

        // The UI edits the profile while the key is derived on another thread, and that thread must not serialize it.
        s.AfterSnapshotForTest = () => s.Profile.Wallets[0].Name = "changed meanwhile";
        using PinnedSecret current = Pw(Password);
        using PinnedSecret next = Pw(NewPassword);
        Assert.True(await s.ChangePasswordAsync(current, next));

        Assert.Equal("when called", NameOnDisk(NewPassword));
    }

    [Fact]
    public async Task PendingOlderSaveNeverOverwritesPasswordChange()
    {
        using OpenVault s = Open();
        Task older;
        lock (StateLockOf(s)) // the pending save cannot write before the change does
        {
            s.Profile.Wallets[0].Name = "older";
            older = s.SaveAsync();
            s.Profile.Wallets[0].Name = "newer";
            using PinnedSecret current = Pw(Password);
            using PinnedSecret next = Pw(NewPassword);
            Assert.True(s.ChangePassword(current, next));
        }

        await older; // skipped, since its snapshot is older than the one written
        Assert.Equal("newer", NameOnDisk(NewPassword));
    }

    [Fact]
    public void SaveDuringPasswordChangeIsKeptUnderNewPassword()
    {
        using OpenVault s = Open();
        s.AfterSnapshotForTest = () =>
        {
            s.Profile.Wallets[0].Name = "saved meanwhile";
            s.Save();
            s.Profile.Wallets[0].Name = "not saved";
        };

        using PinnedSecret current = Pw(Password);
        using PinnedSecret next = Pw(NewPassword);
        Assert.True(s.ChangePassword(current, next));

        Assert.Equal("saved meanwhile", NameOnDisk(NewPassword));
        s.Save();
        Assert.Equal("not saved", NameOnDisk(NewPassword)); // the session continues under the new key
    }

    [Fact]
    public void SealFailureLeavesPasswordUnchanged()
    {
        using OpenVault s = Open();
        var seal = (RamSeal)typeof(OpenVault).GetField("_seal", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(s)!;
        s.AfterSnapshotForTest = () => seal.ProtectForTesting = () => throw new System.Security.Cryptography.CryptographicException("no protection");

        using PinnedSecret current = Pw(Password);
        using PinnedSecret next = Pw(NewPassword);
        Assert.Throws<System.Security.Cryptography.CryptographicException>(() => s.ChangePassword(current, next));

        Assert.Equal("as created", NameOnDisk(Password));
        using PinnedSecret tried = Pw(NewPassword);
        Assert.Null(VaultStore.Load(_path).OpenSession(tried));
    }
}
