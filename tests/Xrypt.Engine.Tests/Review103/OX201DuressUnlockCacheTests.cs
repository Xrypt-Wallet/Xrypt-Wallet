using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>OX1-01 and OX2-01: a duress unlock that fires the wipe leaves wallets.cache as a normal unlock does,
/// untouched until the decoy's next write of it. A rewrite at unlock time would show in file times and journals
/// which password was given.</summary>
public class OX201DuressUnlockCacheTests : IDisposable
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private const string Main = "main-password-123";
    private const string Duress = "duress-password-456";
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-ox201-").FullName;

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

    private string CachePath => ScanCache.PathFor(VaultPath);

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

    private static WalletCredentials Wallet(string words, bool wipe = false) => new()
    {
        Network = MoneroNetwork.Stagenet,
        Mnemonic = words,
        RestoreHeight = 1234,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
        WipeOtherSlotOnUnlock = wipe,
    };

    private static WalletFiles Files(byte fill) =>
        new(Enumerable.Repeat((byte)(fill ^ 0x5A), 1600).ToArray(), Enumerable.Repeat(fill, 4096).ToArray(), "5address");

    /// <summary>Creates a vault whose decoy wipes on its first open and stores sync progress for the real profile.</summary>
    private void CreateWithRealProgress()
    {
        using (PinnedSecret mp = Pw(Main))
        using (PinnedSecret dp = Pw(Duress))
        {
            VaultStore.Create(VaultPath, mp, Wallet("real seed words"), dp, Wallet("decoy seed words", wipe: true), FastArgon);
        }

        using PinnedSecret main = Pw(Main);
        using OpenVault real = VaultStore.Load(VaultPath).OpenSession(main)!;
        using WalletFiles files = Files(7);
        real.SaveSync([(real.Profile.ActiveWallet!, files)]);
    }

    private static bool RegionSame(byte[] a, byte[] b, int region)
    {
        int offset = 12 + (region * ScanCache.RegionBytes);
        return a.AsSpan(offset, ScanCache.RegionBytes).SequenceEqual(b.AsSpan(offset, ScanCache.RegionBytes));
    }

    [Fact]
    public void DuressSessionLeavesCacheUntilItsOwnWrite()
    {
        CreateWithRealProgress();
        byte[] before = File.ReadAllBytes(CachePath);
        DateTime writtenBefore = File.GetLastWriteTimeUtc(CachePath);

        using PinnedSecret dp = Pw(Duress);
        using OpenVault decoy = VaultStore.Load(VaultPath).OpenSession(dp)!;
        Assert.Null(decoy.ReadSync(decoy.Profile.ActiveWallet!)); // the decoy reads only its own part
        Thread.Sleep(200); // a background write, if there were one, has had time to start

        Assert.Equal(before, File.ReadAllBytes(CachePath));
        Assert.Equal(writtenBefore, File.GetLastWriteTimeUtc(CachePath));
        Assert.False(File.Exists(CachePath + ".tmp"));

        // At the decoy's lock with Remember sync progress on, the wiped profile's part is replaced as well.
        using (WalletFiles files = Files(9))
        {
            decoy.SaveSync([(decoy.Profile.ActiveWallet!, files)]);
        }

        byte[] after = File.ReadAllBytes(CachePath);
        Assert.False(RegionSame(before, after, 0));
        Assert.False(RegionSame(before, after, 1));
    }

    [Fact]
    public void BareDuressUnlockLeavesCacheUntouched()
    {
        CreateWithRealProgress();
        byte[] before = File.ReadAllBytes(CachePath);
        DateTime writtenBefore = File.GetLastWriteTimeUtc(CachePath);

        using (PinnedSecret dp = Pw(Duress))
        {
            Assert.Equal("decoy seed words", VaultStore.Load(VaultPath).Unlock(dp)!.Secrets.Mnemonic);
        }

        using (PinnedSecret mp = Pw(Main))
        {
            Assert.Null(VaultStore.Load(VaultPath).Unlock(mp)); // the wipe fired
        }

        Assert.Equal(before, File.ReadAllBytes(CachePath));
        Assert.Equal(writtenBefore, File.GetLastWriteTimeUtc(CachePath));
    }
}
