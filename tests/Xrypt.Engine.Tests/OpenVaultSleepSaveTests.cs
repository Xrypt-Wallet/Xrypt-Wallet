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

    /// <summary>After a duress unlock the other profile's region of wallets.cache is scrubbed in the background. The final
    /// save before sleep has to zero the key within the two seconds Windows allows without waiting for that scrub, while
    /// Dispose at lock still waits for it so that nothing writes afterwards.</summary>
    [Fact]
    public async Task DuressSessionZeroesKeyInTimeWhileScrubRuns()
    {
        string path = Path.Combine(Path.GetTempPath(), $"xrtsleepd_{Guid.NewGuid():N}.dat");
        using var release = new ManualResetEventSlim();
        using var scrubbing = new ManualResetEventSlim();
        static PinnedSecret Typed(string s) => PinnedSecret.FromPassword(s.ToCharArray());
        static WalletCredentials Wallet(string words, bool wipe = false) => new()
        {
            Network = MoneroNetwork.Stagenet, Mnemonic = words, DaemonAddress = "http://127.0.0.1:38081", EphemeralWalletPassword = "ABCDEF",
            WipeOtherSlotOnUnlock = wipe,
        };

        try
        {
            using (PinnedSecret mp = Typed("main-password-123"))
            using (PinnedSecret dp = Typed("duress-password-456"))
            {
                VaultStore.Create(path, mp, Wallet("real seed words"), dp, Wallet("decoy seed words", wipe: true), new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            OpenVault decoy;
            OpenVault.ScrubForTesting.Value = () =>
            {
                scrubbing.Set();
                release.Wait(TimeSpan.FromSeconds(30));
            };
            try
            {
                using PinnedSecret dp = Typed("duress-password-456");
                decoy = VaultStore.Load(path).OpenSession(dp)!;
            }
            finally
            {
                OpenVault.ScrubForTesting.Value = null;
            }

            Assert.True(scrubbing.Wait(TimeSpan.FromSeconds(10))); // the scrub is running and held
            var watch = System.Diagnostics.Stopwatch.StartNew();
            Assert.Equal(FinalSave.Saved, decoy.SaveThenDispose(TimeSpan.FromSeconds(2)));
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(2), watch.Elapsed.ToString());
            Assert.Throws<ObjectDisposedException>(() => { _ = decoy.SaveAsync(); }); // the key is zeroed

            Task disposing = Task.Run(decoy.Dispose);
            Assert.NotSame(disposing, await Task.WhenAny(disposing, Task.Delay(300))); // the session ends only after the scrub
            release.Set();
            await disposing.WaitAsync(TimeSpan.FromSeconds(10));
        }
        finally
        {
            release.Set();
            foreach (string p in new[] { path, ScanCache.PathFor(path), AtomicReplace.PreviousPath(path) })
            {
                try { File.Delete(p); } catch (IOException) { }
            }
        }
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
}
