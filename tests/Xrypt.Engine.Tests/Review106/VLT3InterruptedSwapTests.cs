using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Tests.Review104;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review106;

/// <summary>VLT-3: ReplaceFile on Windows renames the live vault aside before it renames the new one into place, so a
/// stop in between leaves the new vault under its temporary name, the old one under the second name, and nothing under
/// the live name. Setting up a vault then must not overwrite both; the vault the swap left is put back instead.</summary>
[Collection(PendingDuressWork.Name)]
public sealed class VLT3InterruptedSwapTests : IDisposable
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-vlt3-").FullName;

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

    private string TmpPath => VaultPath + ".tmp";

    public void Dispose()
    {
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    /// <summary>Leaves the state a stop between the two renames of ReplaceFile leaves: the displaced vault under .prev,
    /// the new one, which the real password opens, under .tmp, and no live vault.</summary>
    internal static void LeaveTheSwapHalfWay(string vaultPath)
    {
        PendingDuressWork.CreateVault(vaultPath);
        string older = vaultPath + ".older";
        File.Copy(vaultPath, older);
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(vaultPath), PendingDuressWork.Real)); // a newer version
        File.Move(vaultPath, vaultPath + ".tmp");
        File.Move(older, AtomicReplace.PreviousPath(vaultPath));
        Assert.False(VaultStore.Exists(vaultPath));
    }

    [Fact]
    public void SettingUpAVaultKeepsTheVaultASwapLeftWithoutItsName()
    {
        LeaveTheSwapHalfWay(VaultPath);

        using (PinnedSecret pw = PendingDuressWork.Pw("a-brand-new-password-1"))
        {
            var ex = Assert.Throws<IOException>(() => VaultStore.Create(VaultPath, pw, new WalletCredentials
            {
                Network = MoneroNetwork.Stagenet,
                Mnemonic = "new seed words",
                DaemonAddress = "http://127.0.0.1:38081",
                EphemeralWalletPassword = "ABCDEF",
            }, argon: FastArgon));
            Assert.Contains("already exists", ex.Message, StringComparison.Ordinal);
        }

        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
        Assert.False(File.Exists(TmpPath));
    }

    /// <summary>The swap's fallback keeps no second name, so a stop inside it leaves the new vault alone under the
    /// temporary name. Setting up a vault puts it back instead of shredding the only copy.</summary>
    [Fact]
    public void SettingUpAVaultKeepsAVaultLeftAloneUnderTheTemporaryName()
    {
        PendingDuressWork.CreateVault(VaultPath);
        File.Move(VaultPath, TmpPath);
        byte[] waiting = File.ReadAllBytes(TmpPath);

        using (PinnedSecret pw = PendingDuressWork.Pw("a-brand-new-password-2"))
        {
            var ex = Assert.Throws<IOException>(() => VaultStore.Create(VaultPath, pw, new WalletCredentials
            {
                Network = MoneroNetwork.Stagenet,
                Mnemonic = "new seed words",
                DaemonAddress = "http://127.0.0.1:38081",
                EphemeralWalletPassword = "ABCDEF",
            }, argon: FastArgon));
            Assert.Contains("already exists", ex.Message, StringComparison.Ordinal);
        }

        Assert.Equal(waiting, File.ReadAllBytes(VaultPath));
        Assert.False(File.Exists(TmpPath));
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
    }

    /// <summary>A temporary file that is no whole vault is still cleared by a setup, as before.</summary>
    [Fact]
    public void SettingUpAVaultClearsATemporaryFileThatIsNoVault()
    {
        byte[] partial = new byte[4096];
        Random.Shared.NextBytes(partial);
        File.WriteAllBytes(TmpPath, partial);

        using (PinnedSecret pw = PendingDuressWork.Pw("a-brand-new-password-3"))
        {
            VaultStore.Create(VaultPath, pw, new WalletCredentials
            {
                Network = MoneroNetwork.Stagenet,
                Mnemonic = "new seed words",
                DaemonAddress = "http://127.0.0.1:38081",
                EphemeralWalletPassword = "ABCDEF",
            }, argon: FastArgon);
        }

        Assert.True(VaultStore.Exists(VaultPath));
        Assert.False(File.Exists(TmpPath));
    }
}
