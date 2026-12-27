using System.Reflection;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks the final write before sleep, which stores the current profile and then zeroes the key.</summary>
public sealed class OpenVaultSleepSaveTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"xrtsleep_{Guid.NewGuid():N}.dat");
    private const string Password = "sleep-password-123";

    public OpenVaultSleepSaveTests()
    {
        using var pw = Pw();
        VaultStore.Create(_path, pw,
            new WalletCredentials { Name = WalletCredentials.DefaultName, Network = MoneroNetwork.Stagenet, Mnemonic = "abandon", RestoreHeight = 1, DaemonAddress = "http://127.0.0.1:38081", EphemeralWalletPassword = "secret" },
            argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
    }

    public void Dispose()
    {
        try { File.Delete(_path); } catch (IOException) { }
    }

    private static PinnedSecret Pw() => PinnedSecret.FromPassword(Password.ToCharArray());

    private OpenVault Open()
    {
        using var pw = Pw();
        return VaultStore.Load(_path).OpenSession(pw)!;
    }

    private string NameOnDisk()
    {
        using OpenVault again = Open();
        return again.Profile.Wallets[0].Name;
    }

    [Fact]
    public void UnsavedChangeIsWrittenBeforeKeyIsZeroed()
    {
        using OpenVault s = Open();
        s.Profile.Wallets[0].Name = "handed out just before sleep";

        Assert.Equal(FinalSave.Saved, s.SaveThenDispose(TimeSpan.FromSeconds(10)));

        Assert.Throws<ObjectDisposedException>(() => { _ = s.SaveAsync(); });
        Assert.Equal("handed out just before sleep", NameOnDisk());
        Assert.Equal(FinalSave.Saved, s.SaveThenDispose(TimeSpan.FromSeconds(10))); // a second call does nothing more
    }

    [Fact]
    public async Task OlderSnapshotNeverOverwritesNewerOne()
    {
        for (int i = 0; i < 25; i++)
        {
            using OpenVault s = Open();
            s.Profile.Wallets[0].Name = "older " + i;
            Task older = s.SaveAsync();
            s.Profile.Wallets[0].Name = "newer " + i;
            Assert.Equal(FinalSave.Saved, s.SaveThenDispose(TimeSpan.FromSeconds(10)));
            try
            {
                await older; // written before the newer save, skipped after it, or refused once the key is zeroed
            }
            catch (ObjectDisposedException)
            {
                // The key was already zeroed when its turn came, which the caller treats as covered by the final save.
            }
            Assert.Equal("newer " + i, NameOnDisk());
        }
    }

    private static object StateLockOf(OpenVault s) =>
        typeof(OpenVault).GetField("_stateLock", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(s)!;

    /// <summary>Returns whether another thread can acquire <paramref name="gate"/> within half a second.</summary>
    private static bool IsTakenByAnotherThread(object gate)
    {
        bool took = false;
        var other = new Thread(() =>
        {
            if (Monitor.TryEnter(gate, TimeSpan.FromMilliseconds(500)))
            {
                took = true;
                Monitor.Exit(gate);
            }
        });
        other.Start();
        other.Join();
        return took;
    }

    [Fact]
    public void PasswordCheckReleasesLockWhileDeriving()
    {
        using OpenVault s = Open();
        bool free = false;
        s.AfterSnapshotForTest = () => free = IsTakenByAnotherThread(StateLockOf(s));

        using PinnedSecret pw = Pw();
        Assert.True(s.CheckPassword(pw));
        Assert.True(free, "the session's lock should be free while the password is derived");
    }

    [Fact]
    public void PasswordChangeReleasesLockWhileDeriving()
    {
        using OpenVault s = Open();
        bool free = false;
        s.AfterSnapshotForTest = () => free = IsTakenByAnotherThread(StateLockOf(s));

        using PinnedSecret current = Pw();
        using PinnedSecret next = PinnedSecret.FromPassword("sleep-password-456".ToCharArray());
        Assert.True(s.ChangePassword(current, next));
        Assert.True(free, "the session's lock should be free while the passwords are derived");
    }

    [Fact]
    public void SleepDuringPasswordCheckSavesAndZeroesKeyInTime()
    {
        using OpenVault s = Open();
        s.Profile.Wallets[0].Name = "saved during a check";
        FinalSave? result = null;
        s.AfterSnapshotForTest = () => result = s.SaveThenDispose(TimeSpan.FromSeconds(5)); // the check waits here in the meantime

        using PinnedSecret pw = Pw();
        bool answer = s.CheckPassword(pw);

        Assert.Equal(FinalSave.Saved, result);
        Assert.True(answer); // the answer the check already had
        Assert.Throws<ObjectDisposedException>(() => { _ = s.SaveAsync(); });
        Assert.Equal("saved during a check", NameOnDisk());
    }

    [Fact]
    public void SleepDuringPasswordChangeSavesAndKeepsOldPassword()
    {
        using OpenVault s = Open();
        s.Profile.Wallets[0].Name = "saved during a change";
        FinalSave? result = null;
        s.AfterSnapshotForTest = () => result = s.SaveThenDispose(TimeSpan.FromSeconds(5));

        using PinnedSecret current = Pw();
        using PinnedSecret next = PinnedSecret.FromPassword("never-set-password-1".ToCharArray());
        Assert.Throws<ObjectDisposedException>(() => s.ChangePassword(current, next)); // closed before the change was written, so no answer about the password

        Assert.Equal(FinalSave.Saved, result);
        Assert.Equal("saved during a change", NameOnDisk()); // the old password still opens it
    }

    [Fact]
    public void PasswordChangeLosingRaceLeavesWinnerInPlace()
    {
        using OpenVault s = Open();
        using PinnedSecret current = Pw();
        using PinnedSecret first = PinnedSecret.FromPassword("first-new-password-1".ToCharArray());
        using PinnedSecret second = PinnedSecret.FromPassword("second-new-password-2".ToCharArray());
        bool innerChanged = false;
        s.AfterSnapshotForTest = () =>
        {
            s.AfterSnapshotForTest = null;
            innerChanged = s.ChangePassword(current, first); // completes while the outer change derives
        };

        Assert.False(s.ChangePassword(current, second)); // restarted, and the old password no longer opens the slot
        Assert.True(innerChanged);
        using OpenVault reopened = VaultStore.Load(_path).OpenSession(first)!;
        Assert.NotNull(reopened);
        Assert.Null(VaultStore.Load(_path).OpenSession(second));
    }

    [Fact]
    public void LateWriteReportsNotInTimeAndZeroesKeyWhenDone()
    {
        using OpenVault s = Open();
        s.Profile.Wallets[0].Name = "slow write";
        object gate = typeof(OpenVault).GetField("_stateLock", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(s)!;

        FinalSave result;
        lock (gate) // the write cannot start until this is released, as with a slow disk
        {
            result = s.SaveThenDispose(TimeSpan.FromMilliseconds(100));
        }

        Assert.Equal(FinalSave.NotInTime, result);

        FieldInfo disposed = typeof(OpenVault).GetField("_disposed", BindingFlags.Instance | BindingFlags.NonPublic)!;
        DateTime until = DateTime.UtcNow.AddSeconds(10);
        while (!(bool)disposed.GetValue(s)! && DateTime.UtcNow < until)
        {
            Thread.Sleep(20);
        }

        bool zeroed = (bool)disposed.GetValue(s)!;
        Assert.True(zeroed, "the key should be zeroed once the write has ended");
        Assert.Equal("slow write", NameOnDisk());
    }

    /// <summary>Holds the session's lock from another thread, as a save does whose disk is slow, until it is disposed (for a
    /// minute at most).</summary>
    private sealed class SlowWrite : IDisposable
    {
        private readonly ManualResetEventSlim _ends = new();
        private readonly Thread _thread;

        public SlowWrite(OpenVault s)
        {
            object gate = StateLockOf(s);
            using var runs = new ManualResetEventSlim();
            _thread = new Thread(() =>
            {
                lock (gate)
                {
                    runs.Set();
                    _ends.Wait(TimeSpan.FromMinutes(1)); // a caller that waits for it fails its test instead of hanging it
                }
            }) { IsBackground = true };
            _thread.Start();
            runs.Wait();
        }

        public void Dispose()
        {
            _ends.Set();
            _thread.Join();
        }
    }

    /// <summary>Runs <paramref name="work"/> and fails when it does not end while the slow write still runs.</summary>
    private static T EndsMeanwhile<T>(Func<T> work)
    {
        Task<T> task = Task.Factory.StartNew(work, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        Assert.True(task.Wait(TimeSpan.FromSeconds(30)), "the call waited for the slow write");
        return task.Result;
    }

    private static T PrivateOf<T>(OpenVault s, string name) =>
        (T)typeof(OpenVault).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(s)!;

    [Fact]
    public void AnEarlierWriteThatStillRunsCountsTowardTheBudget()
    {
        using OpenVault s = Open();
        string seed = s.Profile.Wallets[0].Mnemonic;
        using (new SlowWrite(s))
        {
            s.Profile.Wallets[0].Name = "changed during a slow write";
            Assert.True(EndsMeanwhile(s.RoomLeft) > 0);
            Assert.Equal(FinalSave.NotInTime, EndsMeanwhile(() => s.SaveThenDispose(TimeSpan.FromMilliseconds(100))));
            Assert.Equal(FinalSave.NotInTime, EndsMeanwhile(() => s.SaveThenDispose(TimeSpan.FromMilliseconds(100)))); // told again
            Assert.Throws<ObjectDisposedException>(() => { _ = s.SaveAsync(); }); // the key goes with the write that waits, not a later one
            Assert.False(PrivateOf<bool>(s, "_disposed"));
        }

        Assert.Equal(FinalSave.Saved, s.SaveThenDispose(TimeSpan.FromSeconds(30)));
        Assert.True(PrivateOf<bool>(s, "_disposed"));
        Assert.All(PrivateOf<byte[]>(s, "_sealedKey"), b => Assert.Equal(0, b));
        Assert.All(seed, c => Assert.Equal('\0', c));
        Assert.Equal("changed during a slow write", NameOnDisk());
    }

    /// <summary>A save that was already waiting for the slow write holds an older profile, and never lands over the last one.</summary>
    [Fact]
    public async Task ASaveWaitingAtTheSleepNeverReplacesTheLastOne()
    {
        for (int i = 0; i < 10; i++)
        {
            using OpenVault s = Open();
            Task older;
            using (new SlowWrite(s))
            {
                s.Profile.Wallets[0].Name = "older " + i;
                older = EndsMeanwhile(s.SaveAsync);
                s.Profile.Wallets[0].Name = "newer " + i;
                Assert.Equal(FinalSave.NotInTime, EndsMeanwhile(() => s.SaveThenDispose(TimeSpan.FromMilliseconds(10))));
            }

            Assert.Equal(FinalSave.Saved, s.SaveThenDispose(TimeSpan.FromSeconds(30)));
            try
            {
                await older;
            }
            catch (ObjectDisposedException)
            {
                // The last write went first and closed the session.
            }

            Assert.Equal("newer " + i, NameOnDisk());
        }
    }

    [Fact]
    public void ARepeatedCallReturnsTheResultOfTheFirst()
    {
        using OpenVault s = Open();
        s.Profile.Wallets[0].Name = "never written";
        AtomicReplace.FaultAfterBackupForTesting.Value = (_, _, _) => throw new IOException("the disk is full");
        try
        {
            Assert.Equal(FinalSave.Failed, s.SaveThenDispose(TimeSpan.FromSeconds(30)));
        }
        finally
        {
            AtomicReplace.FaultAfterBackupForTesting.Value = null;
        }

        Assert.Equal(FinalSave.Failed, s.SaveThenDispose(TimeSpan.FromSeconds(30)));
        Assert.True(PrivateOf<bool>(s, "_disposed"));
        Assert.Equal(WalletCredentials.DefaultName, NameOnDisk());
    }

    [Fact]
    public void ASessionThatALockClosedIsNotReportedAsSaved()
    {
        OpenVault s = Open();
        s.Profile.Wallets[0].Name = "never saved";
        s.Dispose();

        Assert.Equal(FinalSave.AlreadyClosed, s.SaveThenDispose(TimeSpan.FromSeconds(30)));
        Assert.Equal(WalletCredentials.DefaultName, NameOnDisk());
    }

    /// <summary>The rest of a lock closes the session as well, while the write before sleep may still wait for its turn. Closing
    /// the session first would lose the change that write carries.</summary>
    [Fact]
    public void ClosingTheSessionWaitsForTheWriteBeforeSleep()
    {
        OpenVault s = Open();
        var last = new TaskCompletionSource<FinalSave>();
        FieldInfo write = typeof(OpenVault).GetField("_finalSave", BindingFlags.Instance | BindingFlags.NonPublic)!;
        write.SetValue(s, last.Task);
        var closing = new Thread(s.Dispose) { IsBackground = true };
        closing.Start();

        Assert.False(closing.Join(TimeSpan.FromMilliseconds(300)));
        Assert.False(PrivateOf<bool>(s, "_disposed"));

        last.SetResult(FinalSave.Saved);
        Assert.True(closing.Join(TimeSpan.FromSeconds(30)));
        Assert.True(PrivateOf<bool>(s, "_disposed"));
    }

    /// <summary>The last step of a password change seals the kept sync progress again and can take long. It holds no lock that the
    /// write before sleep needs, and the vault's key goes meanwhile.</summary>
    [Fact]
    public void SleepWhileSyncProgressIsSealedAgainZeroesTheKey()
    {
        using OpenVault s = Open();
        s.Profile.Wallets[0].Name = "saved under the new password";
        bool closed = false;
        s.BeforeRekeyForTest = () =>
        {
            EndsMeanwhile(() => s.SaveThenDispose(TimeSpan.FromSeconds(1)));
            closed = SpinWait.SpinUntil(() => PrivateOf<bool>(s, "_disposed"), TimeSpan.FromSeconds(30));
        };

        using PinnedSecret current = Pw();
        using PinnedSecret next = PinnedSecret.FromPassword("sleep-password-456".ToCharArray());
        Assert.True(s.ChangePassword(current, next));

        Assert.True(closed);
        Assert.Equal(FinalSave.Saved, s.SaveThenDispose(TimeSpan.FromSeconds(30))); // what the call above began
        using OpenVault again = VaultStore.Load(_path).OpenSession(next)!;
        Assert.Equal("saved under the new password", again.Profile.Wallets[0].Name);
    }
}
