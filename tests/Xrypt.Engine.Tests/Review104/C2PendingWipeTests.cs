using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>C2: a duress wipe that could not be written holds for every later password test in this process, in the
/// same store and in a store loaded after a lock, until a write of it succeeds, and it is written as the app exits. A
/// different vault restored under the same name is left alone.</summary>
[Collection(PendingDuressWork.Name)]
public class C2PendingWipeTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-c2-").FullName;

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

    private string Blocker => VaultPath + ".tmp"; // a folder under the temporary name makes every write fail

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

    [Fact]
    public void UnwrittenWipeHoldsInTheSameStoreAndInAStoreLoadedLater()
    {
        PendingDuressWork.CreateVault(VaultPath);
        Directory.CreateDirectory(Blocker);
        VaultStore first = VaultStore.Load(VaultPath);
        Assert.True(PendingDuressWork.Opens(first, PendingDuressWork.Duress));
        Assert.True(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);

        VaultStore later = VaultStore.Load(VaultPath); // what the next unlock attempt after a lock loads
        Assert.False(PendingDuressWork.Opens(first, PendingDuressWork.Real));
        Assert.False(PendingDuressWork.Opens(later, PendingDuressWork.Real));
        using (PinnedSecret real = PendingDuressWork.Pw(PendingDuressWork.Real))
        {
            Assert.False(first.CheckPassword(real));
            Assert.False(later.CheckPassword(real));
        }

        Assert.True(PendingDuressWork.Opens(later, PendingDuressWork.Duress)); // the decoy still opens
        Assert.True(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);
    }

    [Fact]
    public void WipeIsWrittenOnceWritesWorkAgain()
    {
        PendingDuressWork.CreateVault(VaultPath);
        Directory.CreateDirectory(Blocker);
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
        Directory.Delete(Blocker);

        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress)); // this write carries the wipe
        Assert.False(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);

        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath); // a new process knows nothing of it
        Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
    }

    [Fact]
    public void WipeIsWrittenAsTheAppExits()
    {
        PendingDuressWork.CreateVault(VaultPath);
        Directory.CreateDirectory(Blocker);
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
        Directory.Delete(Blocker);

        VaultStore.FinishPendingDuressWork(VaultPath); // what the app runs as it closes, for this vault alone
        Assert.False(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);

        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
    }

    /// <summary>The wipe written at the exit leaves the opener without its flag, in the vault and in the recovery copy, as a
    /// wipe written at the unlock does: whoever has the duress password cannot read there that a wipe happened.</summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void AWipeWrittenAtTheExitUsesUpItsFlag(bool passwordChange, bool oldFormat)
    {
        if (oldFormat) // a vault last written by 1.0.8 or before
        {
            File.WriteAllBytes(VaultPath, MultiWalletVaultTests.FileFromLayout(out _, decoyWipes: true));
        }
        else
        {
            PendingDuressWork.CreateVault(VaultPath);
        }

        Assert.True(PendingDuressWork.HoldsWipeFlag(VaultPath));
        Directory.CreateDirectory(Blocker);
        VaultStore store = VaultStore.Load(VaultPath);
        if (passwordChange)
        {
            using PinnedSecret duress = PendingDuressWork.Pw(PendingDuressWork.Duress);
            using PinnedSecret next = PendingDuressWork.Pw("another-duress-789");
            Assert.ThrowsAny<Exception>(() => store.ChangePassword(duress, next, new AttemptLimiter(VaultPath + ".attempts.json")));
        }
        else
        {
            Assert.True(PendingDuressWork.Opens(store, PendingDuressWork.Duress));
        }

        Directory.Delete(Blocker);
        Assert.True(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);
        VaultStore.FinishPendingDuressWork(VaultPath);

        Assert.False(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);
        Assert.False(PendingDuressWork.HoldsWipeFlag(VaultPath));
        Assert.False(PendingDuressWork.HoldsWipeFlag(VaultStore.RecoveryPath(VaultPath)));
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
    }

    /// <summary>A password change needs the recovery copy gone, and fails while another program holds it. The current password
    /// was right all the same: a duress password has wiped then, on disk and not in memory alone, and any other password
    /// leaves both profiles as they were.</summary>
    [Theory]
    [InlineData(PendingDuressWork.Duress)]
    [InlineData(PendingDuressWork.Real)]
    public void AChangeThatFailsLeavesTheVaultAsAnUnlockDoes(string password)
    {
        bool wipes = password == PendingDuressWork.Duress;
        PendingDuressWork.CreateVault(VaultPath);
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real)); // makes the recovery copy
        string copy = VaultStore.RecoveryPath(VaultPath), dated = VaultStore.UnusedReplacedPath(VaultPath);
        File.Copy(VaultPath, dated);
        AtomicReplace.CopyHeldForTesting.Value = path => path == copy;
        try
        {
            using PinnedSecret current = PendingDuressWork.Pw(password), next = PendingDuressWork.Pw("a-new-password-789");
            Assert.Equal("Close other programs using the recovery copy and try again.", Assert.Throws<IOException>(
                () => VaultStore.Load(VaultPath).ChangePassword(current, next, new AttemptLimiter(VaultPath + ".attempts.json"))).Message);
        }
        finally
        {
            AtomicReplace.CopyHeldForTesting.Value = null;
        }

        Assert.False(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);
        Assert.Equal(!wipes, PendingDuressWork.HoldsWipeFlag(VaultPath));
        Assert.Equal(!wipes, File.Exists(dated));
        VaultStore.FinishPendingDuressWork(VaultPath); // takes the copy that was held
        Assert.Equal(!wipes, File.Exists(copy));
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath); // the program was stopped
        Assert.Equal(!wipes, PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
    }

    /// <summary>A copy that another program lets go of while the unlock still runs is gone at its end, not at some later
    /// one.</summary>
    [Fact]
    public void ACopyHeldForAMomentGoesWithTheSameUnlock()
    {
        PendingDuressWork.CreateVault(VaultPath);
        string dated = VaultStore.UnusedReplacedPath(VaultPath);
        File.Copy(VaultPath, dated);
        int asked = 0;
        AtomicReplace.CopyHeldForTesting.Value = path => path == dated && asked++ == 0;
        try
        {
            Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
        }
        finally
        {
            AtomicReplace.CopyHeldForTesting.Value = null;
        }

        Assert.False(File.Exists(dated));
        Assert.False(VaultStore.PendingDuressWorkForTesting(VaultPath).Shreds);
    }

    /// <summary>Another copy of the program saved the opener's slot while the wipe waited. The wipe then takes the other slot
    /// alone, since the opener's slot as the unlock sealed it is older by now.</summary>
    [Fact]
    public void AWipeWrittenLateKeepsAProfileSavedSince()
    {
        PendingDuressWork.CreateVault(VaultPath);
        Directory.CreateDirectory(Blocker);
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
        Directory.Delete(Blocker);

        VaultImage image = VaultImage.Deserialize(File.ReadAllBytes(VaultPath));
        using PinnedSecret duress = PendingDuressWork.Pw(PendingDuressWork.Duress);
        using (OpenedSlot opened = image.TryOpen(duress)!)
        {
            WalletProfile profile = SlotContent.Deserialize(opened.Plaintext.Span, out _);
            profile.WipeOtherSlotOnUnlock = false;
            profile.Contacts.Add(new Contact { Name = "saved since", Address = "address" });
            image.ResealSlot(opened, SlotContent.Serialize(profile));
        }

        File.WriteAllBytes(VaultPath, image.Serialize());
        VaultStore.FinishPendingDuressWork(VaultPath);

        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
        Assert.Equal("saved since", Assert.Single(VaultStore.Load(VaultPath).Unlock(duress)!.Profile.Contacts).Name);
    }

    /// <summary>A backup exported while the wipe waits holds neither the wiped profile nor the flag that caused the wipe, and an
    /// open session can still save after it, which then writes the wipe.</summary>
    [Fact]
    public void ABackupMadeWhileTheWipeWaitsDoesNotHoldTheWipedProfile()
    {
        PendingDuressWork.CreateVault(VaultPath);
        byte[] before = VaultStore.ReadForBackup(VaultPath);
        Assert.Equal(File.ReadAllBytes(VaultPath), before); // the file itself while nothing waits
        Directory.CreateDirectory(Blocker);
        using PinnedSecret duress = PendingDuressWork.Pw(PendingDuressWork.Duress);
        using OpenVault session = VaultStore.Load(VaultPath).OpenSession(duress)!;
        Assert.True(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);

        string backup = Path.Combine(_dir, "exported.dat");
        File.WriteAllBytes(backup, VaultStore.ReadForBackup(VaultPath));
        Assert.Equal(before, File.ReadAllBytes(VaultPath)); // reading it wrote nothing
        Assert.False(PendingDuressWork.HoldsWipeFlag(backup));
        Assert.False(PendingDuressWork.Opens(VaultStore.Load(backup), PendingDuressWork.Real));

        Directory.Delete(Blocker);
        session.Profile.Wallets[0].Name = "Renamed";
        session.Save();
        Assert.False(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);
    }

    /// <summary>A restore keeps the vault it replaces, so a wipe that waits is written into that one first, and the restore does
    /// not go on while it cannot be.</summary>
    [Fact]
    public void TheWipeIsWrittenBeforeARestoreKeepsTheVault()
    {
        PendingDuressWork.CreateVault(VaultPath);
        VaultStore.FinishPendingDuressWorkBeforeRestore(VaultPath); // nothing waits
        Directory.CreateDirectory(Blocker);
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));

        Assert.Throws<IOException>(() => VaultStore.FinishPendingDuressWorkBeforeRestore(VaultPath));
        Assert.True(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);

        Directory.Delete(Blocker);
        VaultStore.FinishPendingDuressWorkBeforeRestore(VaultPath);
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        Assert.False(PendingDuressWork.HoldsWipeFlag(VaultPath));
        Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
    }

    [Fact]
    public void AnotherVaultRestoredUnderTheNameIsLeftAlone()
    {
        PendingDuressWork.CreateVault(VaultPath);
        Directory.CreateDirectory(Blocker);
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
        Directory.Delete(Blocker);

        File.Delete(VaultPath);
        PendingDuressWork.CreateVault(VaultPath); // new salts in every slot
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
        Assert.False(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe); // its first write settled it
    }
}

/// <summary>The tests that leave duress work pending share one collection, so that one of them finishing the work of the
/// process (as the app does at exit) cannot finish another's while it runs.</summary>
internal static class PendingDuressWork
{
    public const string Name = "Pending duress work";

    public const string Real = "main-password-123";

    public const string Duress = "duress-password-456";

    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);

    public static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    /// <summary>Creates a vault whose duress profile wipes the real one at its unlock.</summary>
    public static void CreateVault(string path)
    {
        using PinnedSecret mp = Pw(Real);
        using PinnedSecret dp = Pw(Duress);
        VaultStore.Create(path, mp, Wallet("real seed words"), dp, Wallet("decoy seed words", wipe: true), FastArgon);
    }

    /// <summary>Returns whether <paramref name="password"/> opens a profile of <paramref name="store"/>.</summary>
    public static bool Opens(VaultStore store, string password)
    {
        using PinnedSecret pw = Pw(password);
        using OpenVault? session = store.OpenSession(pw);
        return session is not null;
    }

    /// <summary>Returns whether the slot that the duress password opens in the vault file <paramref name="file"/> still says
    /// that it wipes the other one.</summary>
    public static bool HoldsWipeFlag(string file)
    {
        using PinnedSecret pw = Pw(Duress);
        var hit = VaultImage.Deserialize(File.ReadAllBytes(file)).TryUnlock(pw) ?? throw new Xunit.Sdk.XunitException("the duress password opened nothing");
        try
        {
            using var json = System.Text.Json.JsonDocument.Parse(System.Text.Encoding.UTF8.GetString(hit.plaintext.Span));
            return json.RootElement.GetProperty("wipeOther").GetBoolean();
        }
        finally
        {
            hit.plaintext.Dispose();
        }
    }

    private static WalletCredentials Wallet(string words, bool wipe = false) => new()
    {
        Network = MoneroNetwork.Stagenet,
        Mnemonic = words,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = "ABCDEF",
        WipeOtherSlotOnUnlock = wipe,
    };
}
