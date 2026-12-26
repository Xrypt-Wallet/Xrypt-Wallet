using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Tests.Review104;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// The app loads a store for each unlock and each check, and two of them can be at work on one vault file: an unlock that was
/// left behind goes on for seconds beside the next. Each reads the file, derives a key and writes the whole file back, so
/// they take turns from the read to the write. In each test the first stops between the two while the second starts. Without
/// the turns the second ends then, and the first puts its older file over the result.
/// </summary>
[Collection(PendingDuressWork.Name)]
public sealed class StoresOnOneFileTests : IDisposable
{
    private const string New = "a-new-password-789";

    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-turns-").FullName;

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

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
    public void AnUnlockDoesNotBringBackWhatADuressUnlockWiped()
    {
        CreateVault();
        InOrder(() => Opens(PendingDuressWork.Real), () => Assert.True(Opens(PendingDuressWork.Duress)));
        AssertWiped();
    }

    [Fact]
    public void APasswordChangeDoesNotBringBackWhatADuressUnlockWiped()
    {
        CreateVault();
        InOrder(() => Assert.True(Change(PendingDuressWork.Real, New)), () => Assert.True(Opens(PendingDuressWork.Duress)));
        Assert.False(Opens(New));
        AssertWiped();
    }

    [Fact]
    public void ASaveDoesNotBringBackWhatADuressUnlockWiped()
    {
        CreateVault();
        using OpenVault session = Open(PendingDuressWork.Real);
        InOrder(session.Save, () => Assert.True(Opens(PendingDuressWork.Duress)));
        AssertWiped();
    }

    [Fact]
    public void APasswordChangeInASessionDoesNotBringBackWhatADuressUnlockWiped()
    {
        CreateVault();
        using OpenVault session = Open(PendingDuressWork.Real);
        InOrder(
            () =>
            {
                using PinnedSecret current = PendingDuressWork.Pw(PendingDuressWork.Real), next = PendingDuressWork.Pw(New);
                Assert.True(session.ChangePassword(current, next));
            },
            () => Assert.True(Opens(PendingDuressWork.Duress)));
        Assert.False(Opens(New));
        AssertWiped();
    }

    [Fact]
    public void AnUnlockDoesNotUndoAPasswordChange()
    {
        CreateVault();
        InOrder(() => Opens(PendingDuressWork.Real), () => Assert.True(Change(PendingDuressWork.Real, New)));
        Assert.False(Opens(PendingDuressWork.Real));
        Assert.True(Opens(New));
    }

    /// <summary>An unlock with the other password, of a decoy that does not wipe, beside a wallet that saves.</summary>
    [Fact]
    public void AnUnlockDoesNotUndoASave()
    {
        using (PinnedSecret main = PendingDuressWork.Pw(PendingDuressWork.Real), duress = PendingDuressWork.Pw(PendingDuressWork.Duress))
        {
            VaultStore.Create(VaultPath, main, new WalletCredentials { Mnemonic = "real seed words" }, duress, new WalletCredentials { Mnemonic = "decoy seed words" },
                new VaultCipher.Argon2Parameters(19_456, 2, 1));
        }

        using (OpenVault session = Open(PendingDuressWork.Real))
        {
            session.Profile.Wallets[0].Name = "Saved meanwhile";
            InOrder(() => Assert.True(Opens(PendingDuressWork.Duress)), session.Save);
        }

        using OpenVault again = Open(PendingDuressWork.Real);
        Assert.Equal("Saved meanwhile", again.Profile.Wallets[0].Name);
    }

    [Fact]
    public void TheWorkOfAnExitDoesNotUndoAPasswordChange()
    {
        CreateVault();
        Directory.CreateDirectory(VaultPath + ".tmp"); // makes every write fail
        Assert.True(Opens(PendingDuressWork.Duress));
        Directory.Delete(VaultPath + ".tmp");
        InOrder(() => VaultStore.FinishPendingDuressWork(VaultPath), () => Assert.True(Change(PendingDuressWork.Duress, New)));
        Assert.False(Opens(PendingDuressWork.Duress));
        Assert.True(Opens(New));
    }

    /// <summary>An exported backup is read when no save is at work, so it cannot miss a wipe which that save writes.</summary>
    [Fact]
    public void ABackupIsTheVaultAfterTheSaveUnderWay()
    {
        CreateVault();
        using OpenVault session = Open(PendingDuressWork.Real);
        byte[] exported = [];
        InOrder(session.Save, () => exported = VaultStore.ReadForBackup(VaultPath));
        Assert.Equal(File.ReadAllBytes(VaultPath), exported);
    }

    /// <summary>A restore that fails rewrites the slot it wipes in the file that is there. That must never be a vault which another
    /// restore, or a setup, put there in the meantime.</summary>
    [Theory]
    [InlineData("restore")]
    [InlineData("restore with a wrong password")] // answered like any other: the vault is there again
    [InlineData("setup")]
    [InlineData("setup already begun")]
    public void ARestoreDoesNotDamageAVaultThatAppearsMeanwhile(string other)
    {
        CreateVault();
        File.Delete(VaultPath);
        var restore = () => { Assert.True(Restores(PendingDuressWork.Duress)); };
        if (other == "setup already begun")
        {
            Paused? restoring = null;
            Exception? refused = null;
            using var begun = new ManualResetEventSlim();
            var setup = new Thread(() =>
            {
                VaultStore.BeforeCreatePlacedForTesting.Value = _ =>
                {
                    VaultStore.BeforeCreatePlacedForTesting.Value = null;
                    restoring = new Paused(VaultPath, restore);
                    begun.Set();
                };
                refused = Record.Exception(SetUp);
            });
            setup.Start();
            begun.Wait();
            restoring!.GoOnAfter(setup);
            Assert.IsType<IOException>(refused);
        }
        else
        {
            InOrder(restore, () => Assert.Throws<IOException>(other switch
            {
                "setup" => SetUp,
                "restore" => () => Restores(PendingDuressWork.Real),
                _ => () => Restores("not-a-password"),
            }), isWritten: other == "setup");
        }

        AssertWiped();
    }

    /// <summary>A store goes by the image it holds when the file cannot be read for a moment, but not when the file was written
    /// since. No password is tried then, so the answer is the same for each.</summary>
    [Theory]
    [InlineData(PendingDuressWork.Real)]
    [InlineData(PendingDuressWork.Duress)]
    [InlineData("not-a-password")]
    public void AStoreDoesNotGoByAnOlderImage(string password)
    {
        CreateVault();
        VaultStore store = VaultStore.Load(VaultPath);
        using (Hold())
        {
            Assert.Equal(password != "not-a-password", PendingDuressWork.Opens(store, password)); // nothing newer is known
        }

        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        store = VaultStore.Load(VaultPath);
        Assert.True(Opens(PendingDuressWork.Duress));
        using (Hold())
        {
            Assert.Equal("The vault file could not be read. Another program may have it open.",
                Assert.Throws<IOException>(() => PendingDuressWork.Opens(store, password)).Message);
        }

        AssertWiped();

        FileStream Hold() => new(VaultPath, FileMode.Open, FileAccess.Read, FileShare.None);
    }

    [Fact]
    public void ASessionDoesNotWriteBackAnOlderImageOfAMissingVault()
    {
        CreateVault();
        using OpenVault session = Open(PendingDuressWork.Real);
        Assert.True(Opens(PendingDuressWork.Duress));
        File.Delete(VaultPath);
        Assert.Throws<IOException>(session.Save);
        Assert.False(File.Exists(VaultPath));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ADestroyedVaultDoesNotComeBack(bool whileUnlocking)
    {
        CreateVault();
        if (whileUnlocking)
        {
            InOrder(() => Opens(PendingDuressWork.Real), Destroy);
        }
        else
        {
            VaultStore store = VaultStore.Load(VaultPath);
            Destroy();
            Assert.Throws<FileNotFoundException>(() => PendingDuressWork.Opens(store, PendingDuressWork.Real));
        }

        Assert.Empty(Directory.GetFiles(_dir));

        void Destroy() => VaultEraser.Destroy(VaultPath, () => { }, () => { });
    }

    private void CreateVault()
    {
        PendingDuressWork.CreateVault(VaultPath);
        Assert.True(Opens(PendingDuressWork.Real)); // leaves the recovery copy as well
    }

    private bool Opens(string password) => PendingDuressWork.Opens(VaultStore.Load(VaultPath), password);

    private OpenVault Open(string password)
    {
        using PinnedSecret pw = PendingDuressWork.Pw(password);
        return VaultStore.Load(VaultPath).OpenSession(pw)!;
    }

    private bool Change(string password, string to)
    {
        using PinnedSecret current = PendingDuressWork.Pw(password), next = PendingDuressWork.Pw(to);
        return VaultStore.Load(VaultPath).ChangePassword(current, next, Limiter()).IsRight;
    }

    private bool Restores(string password)
    {
        using PinnedSecret pw = PendingDuressWork.Pw(password);
        (PasswordCheck check, OpenVault? session) = VaultStore.RecoverSession(VaultPath, pw, Limiter());
        session?.Dispose();
        return check.IsRight;
    }

    private void SetUp()
    {
        using PinnedSecret pw = PendingDuressWork.Pw(New);
        VaultStore.Create(VaultPath, pw, new WalletCredentials { Mnemonic = "new seed words" }, argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
    }

    private AttemptLimiter Limiter() => new(Path.Combine(_dir, "attempts-" + Guid.NewGuid().ToString("N")));

    private void AssertWiped()
    {
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath); // a new process knows nothing of it
        Assert.False(Opens(PendingDuressWork.Real));
        Assert.True(Opens(PendingDuressWork.Duress));
    }

    /// <summary>Starts <paramref name="first"/>, which stops before its file takes the place of the vault, then runs
    /// <paramref name="second"/> until it has ended or waits for its turn, and then both to their end.</summary>
    private void InOrder(Action first, Action second, bool isWritten = false)
    {
        var one = new Paused(VaultPath, first, isWritten);
        Exception? failed = null;
        var other = new Thread(() => failed = Record.Exception(second));
        other.Start();
        one.GoOnAfter(other);
        Assert.Null(failed);
    }

    /// <summary>Work that has read the vault and stands still before it writes its temporary file, or with
    /// <paramref name="isWritten"/> set before that file is swapped in.</summary>
    private sealed class Paused
    {
        private readonly ManualResetEventSlim _goOn = new();
        private readonly Thread _thread;
        private Exception? _failed;

        public Paused(string vault, Action work, bool isWritten = false)
        {
            using var stopped = new ManualResetEventSlim();
            _thread = new Thread(() =>
            {
                bool once = false;
                RestrictedFiles.BeforeOpenForTesting.Value = path => Stop(!isWritten && path == vault + ".tmp"); // Linux and macOS
                AtomicReplace.FaultAfterBackupForTesting.Value = (_, path, _) => Stop(path == vault);
                VaultStore.BeforeCreatePlacedForTesting.Value = _ => Stop(true);
                _failed = Record.Exception(work);
                Stop(true);

                void Stop(bool here)
                {
                    if (here && !once)
                    {
                        once = true;
                        stopped.Set();
                        _goOn.Wait();
                    }
                }
            });
            _thread.Start();
            stopped.Wait();
        }

        public void GoOnAfter(Thread other)
        {
            for (int waits = 0; waits < 40 && !other.Join(25);)
            {
                waits = (other.ThreadState & ThreadState.WaitSleepJoin) != 0 ? waits + 1 : 0; // a slow one is not a waiting one
            }

            _goOn.Set();
            _thread.Join();
            other.Join();
            _goOn.Dispose();
            Assert.Null(_failed);
        }
    }
}
