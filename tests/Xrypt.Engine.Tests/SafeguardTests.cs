using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks the guards that protect funds: refusing colliding passwords and seeds when a vault is created or a
/// password changes, and keeping the duress wipe working when the disk write fails.
/// </summary>
public class VaultSafeguardTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"xrttest_{Guid.NewGuid():N}.dat");
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private static WalletCredentials Secrets(string mnemonic, bool wipe = false) =>
        new() { Mnemonic = mnemonic, WipeOtherSlotOnUnlock = wipe };

    [Fact]
    public void CreateRefusesDuressPasswordSameAsMain()
    {
        // A password that matches both slots makes each unlock pick a slot by chance, and with wipe-on-duress an
        // ordinary unlock could destroy the real wallet.
        using var mp = Pw("same-password-123");
        using var dp = Pw("same-password-123");
        Assert.Throws<ArgumentException>(() =>
            VaultStore.Create(_path, mp, Secrets("real seed"), dp, Secrets("decoy seed"), FastArgon));
        Assert.False(File.Exists(_path));
    }

    [Fact]
    public void CreateRefusesOneSeedInBothSlots()
    {
        using var mp = Pw("main-password-123");
        using var dp = Pw("duress-password-456");
        Assert.Throws<ArgumentException>(() =>
            VaultStore.Create(_path, mp, Secrets("identical seed words"), dp, Secrets("  IDENTICAL   seed words "), FastArgon));
        Assert.False(File.Exists(_path));
    }

    [Fact]
    public void CreateRefusesEmptyMainPassword()
    {
        using var mp = Pw("");
        Assert.Throws<ArgumentException>(() =>
            VaultStore.Create(_path, mp, Secrets("real seed"), argon: FastArgon));
    }

    [Fact]
    public void CreateRefusesIncompleteDuressSetup()
    {
        // A password without secrets, or the reverse, would quietly create a vault without a decoy while the user
        // believes there is one.
        using var mp = Pw("main-password-123");
        using var dp = Pw("duress-password-456");
        Assert.Throws<ArgumentException>(() =>
            VaultStore.Create(_path, mp, Secrets("real seed"), dp, null, FastArgon));
    }

    [Fact]
    public void ChangePasswordRefusesPasswordOfOtherSlot()
    {
        using (var mp = Pw("main-password-123"))
        using (var dp = Pw("duress-password-456"))
        {
            VaultStore.Create(_path, mp, Secrets("real seed"), dp, Secrets("decoy seed"), FastArgon);
        }

        var mgr = VaultStore.Load(_path);
        using var cur = Pw("main-password-123");
        using var collides = Pw("duress-password-456");
        Assert.Throws<ArgumentException>(() => mgr.ChangePassword(cur, collides, new AttemptLimiter(_path + ".attempts.json")));

        // The vault is unchanged, and both original passwords still open it.
        var mgr2 = VaultStore.Load(_path);
        using var mp2 = Pw("main-password-123");
        Assert.NotNull(mgr2.Unlock(mp2));
        var mgr3 = VaultStore.Load(_path);
        using var dp2 = Pw("duress-password-456");
        UnlockResult? duress = mgr3.Unlock(dp2);
        Assert.NotNull(duress);
        Assert.Equal("decoy seed", duress!.Secrets.Mnemonic);
    }

    [Fact]
    public void ChangePasswordAcceptsDistinctNewPassword()
    {
        using (var mp = Pw("main-password-123"))
        using (var dp = Pw("duress-password-456"))
        {
            VaultStore.Create(_path, mp, Secrets("real seed"), dp, Secrets("decoy seed"), FastArgon);
        }

        var mgr = VaultStore.Load(_path);
        using (var cur = Pw("main-password-123"))
        using (var next = Pw("brand-new-password-789"))
        {
            Assert.True(mgr.ChangePassword(cur, next, new AttemptLimiter(_path + ".attempts.json")).IsRight);
        }

        var mgr2 = VaultStore.Load(_path);
        using var np = Pw("brand-new-password-789");
        UnlockResult? r = mgr2.Unlock(np);
        Assert.NotNull(r);
        Assert.Equal("real seed", r!.Secrets.Mnemonic);
    }

    [Fact]
    public void DuressUnlockOpensDecoyEvenWhenWriteFails()
    {
        using (var mp = Pw("main-password-123"))
        using (var dp = Pw("duress-password-456"))
        {
            VaultStore.Create(_path, mp, Secrets("real seed"), dp, Secrets("decoy seed", wipe: true), FastArgon);
        }

        // Only Windows enforces FileShare.None as a mandatory lock. On Linux and macOS it is advisory and rename()
        // succeeds anyway, so the write never fails there and the test would pass without testing anything.
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var mgr = VaultStore.Load(_path);

        // The disk write fails at the worst moment (an antivirus lock, read-only media), simulated by holding the vault
        // open without sharing so that File.Replace and File.Move cannot touch it.
        using (var fileLock = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            using var dp2 = Pw("duress-password-456");
            UnlockResult? r = mgr.Unlock(dp2);

            // Under coercion the decoy still opens as usual, because an error here would make a duress unlock look
            // different from a normal one.
            Assert.NotNull(r);
            Assert.Equal("decoy seed", r!.Secrets.Mnemonic);
        }
    }

    [Fact]
    public void DuressWipeDestroysRealSlotWhenWriteSucceeds()
    {
        using (var mp = Pw("main-password-123"))
        using (var dp = Pw("duress-password-456"))
        {
            VaultStore.Create(_path, mp, Secrets("real seed"), dp, Secrets("decoy seed", wipe: true), FastArgon);
        }

        var mgr = VaultStore.Load(_path);
        using (var dp2 = Pw("duress-password-456"))
        {
            UnlockResult? r = mgr.Unlock(dp2);
            Assert.NotNull(r);
            Assert.Equal("decoy seed", r!.Secrets.Mnemonic);
        }

        // After the wipe the real password opens nothing, while the duress password still works.
        var after = VaultStore.Load(_path);
        using var mp2 = Pw("main-password-123");
        Assert.Null(after.Unlock(mp2));
        var after2 = VaultStore.Load(_path);
        using var dp3 = Pw("duress-password-456");
        Assert.NotNull(after2.Unlock(dp3));
    }

    public void Dispose()
    {
        try
        {
            if (File.Exists(_path))
            {
                File.Delete(_path + ".attempts.json");
                File.Delete(_path);
            }
        }
        catch
        {
            // Only a temporary file is involved.
        }
    }
}

/// <summary>Checks the bounds of converting XMR amounts to atomic units.</summary>
public class AmountConversionTests
{
    [Theory]
    [InlineData(0, 0UL)]
    [InlineData(1, 1_000_000_000_000UL)]
    [InlineData(0.5, 500_000_000_000UL)]
    [InlineData(0.000000000001, 1UL)] // one piconero
    public void XmrToAtomicIsExact(decimal xmr, ulong expected) =>
        Assert.Equal(expected, MoneroRpcClient.XmrToAtomic(xmr));

    [Fact]
    public void XmrToAtomicRefusesNegativeAmount() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => MoneroRpcClient.XmrToAtomic(-0.1m));

    [Fact]
    public void XmrToAtomicRefusesAmountAboveSupply()
    {
        // Without the bound, a typo in the amount field would end in an uncaught OverflowException.
        Assert.Throws<ArgumentOutOfRangeException>(() => MoneroRpcClient.XmrToAtomic(19_000_000m));
    }

    [Fact]
    public void XmrToAtomicConvertsItsMaximumWithoutOverflow()
    {
        // The cap has to fit in a ulong of atomic units, or the top of the guarded range would still raise the
        // OverflowException the guard is there to prevent.
        ulong atomic = MoneroRpcClient.XmrToAtomic(MoneroRpcClient.MaxXmrAmount);
        Assert.True(atomic > 0);
    }

    [Fact]
    public void XmrToAtomicRefusesAmountBeyondUlongRange()
    {
        // 18,460,000 XMR exceeds a ulong of atomic units (about 18,446,744 XMR) and is reported as
        // ArgumentOutOfRangeException rather than OverflowException.
        Assert.Throws<ArgumentOutOfRangeException>(() => MoneroRpcClient.XmrToAtomic(18_460_000m));
    }

    [Theory]
    [InlineData(0UL)]
    [InlineData(1UL)]
    [InlineData(1_000_000_000_000UL)]
    [InlineData(123_456_789_012_345UL)]
    public void AtomicAmountSurvivesRoundTrip(ulong atomic) =>
        Assert.Equal(atomic, MoneroRpcClient.XmrToAtomic(MoneroRpcClient.AtomicToXmr(atomic)));
}

/// <summary>Checks the structural address check for each network.</summary>
public class MoneroAddressTests
{
    // Base58 strings of the right length and structure that belong to no real wallet.
    private static string Addr(char prefix, int length = 95) => prefix + new string('A', length - 1);

    [Fact]
    public void WellFormedMainnetAddressPasses() =>
        Assert.Null(MoneroAddress.Problem(Addr('4'), MoneroNetwork.Mainnet));

    [Fact]
    public void WellFormedIntegratedAddressPasses() =>
        Assert.Null(MoneroAddress.Problem(Addr('4', 106), MoneroNetwork.Mainnet));

    [Fact]
    public void EmptyAddressFails() =>
        Assert.NotNull(MoneroAddress.Problem("", MoneroNetwork.Mainnet));

    [Fact]
    public void ShortenedAddressFails() =>
        Assert.NotNull(MoneroAddress.Problem(Addr('4', 60), MoneroNetwork.Mainnet));

    [Fact]
    public void NonBase58CharacterFails()
    {
        // '0', 'O', 'I', 'l' are not in the base58 alphabet.
        string addr = '4' + new string('A', 93) + '0';
        Assert.NotNull(MoneroAddress.Problem(addr, MoneroNetwork.Mainnet));
    }

    [Theory]
    [InlineData('9')] // testnet standard
    [InlineData('5')] // stagenet standard
    public void OtherNetworkPrefixFailsOnMainnet(char prefix) =>
        Assert.NotNull(MoneroAddress.Problem(Addr(prefix), MoneroNetwork.Mainnet));

    [Fact]
    public void MainnetAddressFailsOnStagenet() =>
        Assert.NotNull(MoneroAddress.Problem(Addr('4'), MoneroNetwork.Stagenet));

    [Fact]
    public void SurroundingWhitespaceIsIgnored() =>
        Assert.Null(MoneroAddress.Problem("  " + Addr('4') + "  ", MoneroNetwork.Mainnet));
}
