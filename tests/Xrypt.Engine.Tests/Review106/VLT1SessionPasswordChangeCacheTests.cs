using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review106;

/// <summary>VLT-1: a password change made with a wallet open seals the sync cache again only when there is one. Creating
/// it there, with Remember sync progress off, left a file whose part for the other password does not open, which tells
/// whoever holds that password that another one wrote it.</summary>
public sealed class VLT1SessionPasswordChangeCacheTests : IDisposable
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-vlt1-").FullName;

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private static WalletCredentials Wallet(string words) => new()
    {
        Network = MoneroNetwork.Stagenet,
        Mnemonic = words,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = "ABCDEF",
    };

    [Fact]
    public async Task PasswordChangeInAnOpenSessionCreatesNoSyncCache()
    {
        using (PinnedSecret mp = Pw("main-password-123"))
        using (PinnedSecret dp = Pw("decoy-password-456"))
        {
            VaultStore.Create(VaultPath, mp, Wallet("real seed words"), dp, Wallet("decoy seed words"), FastArgon);
        }

        string cache = ScanCache.PathFor(VaultPath);
        using (PinnedSecret current = Pw("main-password-123"))
        using (PinnedSecret next = Pw("main-password-changed-789"))
        using (OpenVault session = VaultStore.Load(VaultPath).OpenSession(current)!)
        {
            Assert.True(await session.ChangePasswordAsync(current, next)); // what Settings does with a wallet open
        }

        Assert.False(File.Exists(cache));
        Assert.False(File.Exists(cache + ".tmp"));
        using PinnedSecret changed = Pw("main-password-changed-789");
        using OpenVault? reopened = VaultStore.Load(VaultPath).OpenSession(changed);
        Assert.NotNull(reopened);
    }
}
