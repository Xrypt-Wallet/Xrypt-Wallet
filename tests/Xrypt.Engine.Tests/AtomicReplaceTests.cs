using System.Runtime.InteropServices;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks the atomic replace, which keeps the displaced file under a second name until it is overwritten. On Unix that
/// name is a hard link, and a write interrupted between the link and the rename leaves it pointing at the live vault,
/// so such a name is only ever unlinked.
/// </summary>
public class AtomicReplaceTests : IDisposable
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"xrtswap_{Guid.NewGuid():N}");

    public AtomicReplaceTests()
    {
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    internal static void HardLink(string existing, string newName)
    {
        bool linked = OperatingSystem.IsWindows() ? CreateHardLinkW(newName, existing, IntPtr.Zero) : link(existing, newName) == 0;
        Assert.True(linked, "could not create a hard link");
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int link(string existing, string newName);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string newName, string existing, IntPtr securityAttributes);

    private static WalletCredentials Wallet(string words, bool wipe = false) => new()
    {
        Network = MoneroNetwork.Stagenet,
        Mnemonic = words,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = "ABCDEF",
        WipeOtherSlotOnUnlock = wipe,
    };

    [Fact]
    public void SecondNameOfLiveFileIsUnlinkedNotOverwritten()
    {
        string path = Path.Combine(_dir, "file.bin");
        byte[] live = Enumerable.Range(0, 70_000).Select(i => (byte)i).ToArray();
        File.WriteAllBytes(path, live);
        HardLink(path, AtomicReplace.PreviousPath(path)); // the state a write interrupted between link and rename leaves

        AtomicReplace.DiscardPrevious(path);
        Assert.False(File.Exists(AtomicReplace.PreviousPath(path)));
        Assert.Equal(live, File.ReadAllBytes(path));

        // A swap that finds such a name proceeds normally and leaves the file complete.
        HardLink(path, AtomicReplace.PreviousPath(path));
        string tmp = path + ".tmp";
        File.WriteAllBytes(tmp, [1, 2, 3]);
        AtomicReplace.Replace(tmp, path);
        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(path));
        Assert.False(File.Exists(AtomicReplace.PreviousPath(path)));
    }

    [Fact]
    public void LeftoverEarlierVersionIsOverwrittenBeforeRemoval()
    {
        string path = Path.Combine(_dir, "file.bin");
        File.WriteAllBytes(path, [4, 5, 6]);
        byte[] earlier = Enumerable.Repeat((byte)0x5A, 4096).ToArray();
        string previous = AtomicReplace.PreviousPath(path);
        File.WriteAllBytes(previous, earlier);
        string witness = previous + ".witness";
        HardLink(previous, witness); // shows what happened to the earlier version's blocks

        // The link is itself a second name, which the swap would spare, so the test reports one name, as for any
        // displaced version nobody has linked.
        using (new LinkCountOverride(1))
        {
            AtomicReplace.DiscardPrevious(path);
        }

        Assert.False(File.Exists(previous));
        Assert.NotEqual(earlier, File.ReadAllBytes(witness));
        Assert.Equal(new byte[] { 4, 5, 6 }, File.ReadAllBytes(path));
    }

    /// <summary>Windows does not swap a file that is marked read-only, as one copied back from a disc or by a backup tool is, so
    /// the mark goes before the swap.</summary>
    [Fact]
    public void AReadOnlyFileIsReplaced()
    {
        string path = Path.Combine(_dir, "file.bin"), tmp = path + ".tmp";
        File.WriteAllBytes(path, [4, 5, 6]);
        File.WriteAllBytes(tmp, [1, 2, 3]);
        File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.ReadOnly);
        bool? isReadOnlyAtTheSwap = null;
        AtomicReplace.FaultAfterBackupForTesting.Value = (_, live, _) => isReadOnlyAtTheSwap = (File.GetAttributes(live) & FileAttributes.ReadOnly) != 0;
        try
        {
            AtomicReplace.Replace(tmp, path);
        }
        finally
        {
            AtomicReplace.FaultAfterBackupForTesting.Value = null;
        }

        Assert.False(isReadOnlyAtTheSwap);
        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(path));
        Assert.False(File.Exists(AtomicReplace.PreviousPath(path)));
    }

    [Fact]
    public void ReadOnlyFilesKeepNeitherThePasswordOutNorAWipeAway()
    {
        string attempts = Path.Combine(_dir, "attempts.json");
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        VaultStore.Create(VaultPath, main, Wallet("real seed words"), duress, Wallet("decoy seed words", wipe: true), FastArgon);
        Assert.Equal(CheckVerdict.Right, Unlock(main));
        foreach (PinnedSecret password in new[] { main, duress })
        {
            foreach (string file in new[] { VaultPath, attempts, VaultStore.RecoveryPath(VaultPath) })
            {
                File.SetAttributes(file, File.GetAttributes(file) | FileAttributes.ReadOnly);
            }

            byte[] before = File.ReadAllBytes(VaultPath);
            Assert.Equal(CheckVerdict.Right, Unlock(password)); // the count was written, or it would have thrown
            Assert.NotEqual(before, File.ReadAllBytes(VaultPath));
        }

        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath); // as after a restart: the wipe is on disk
        Assert.False(VaultStore.Load(VaultPath).CheckPassword(main));

        CheckVerdict Unlock(PinnedSecret password)
        {
            VaultStore store = VaultStore.Load(VaultPath);
            return new AttemptLimiter(attempts).Check(password, p =>
            {
                using OpenVault? session = store.OpenSession(p);
                session?.Save();
                return session is not null;
            }).Verdict;
        }
    }

    /// <summary>
    /// A hard-linked copy of the vault shares its blocks under another name. Overwriting the displaced version through
    /// the swap's second name would turn such a backup into noise at the next save or unlock, so a file with other
    /// names is only unlinked, while the sole name of a displaced version is still overwritten.
    /// </summary>
    [Fact]
    public void HardLinkedVaultCopySurvivesSwap()
    {
        string path = Path.Combine(_dir, "wallets.dat");
        byte[] original = Enumerable.Range(0, 70_000).Select(i => (byte)(i * 7)).ToArray();
        File.WriteAllBytes(path, original);
        string backup = Path.Combine(_dir, "my-backup.dat");
        HardLink(path, backup);

        byte[] next = Enumerable.Repeat((byte)0x33, 70_000).ToArray();
        string tmp = path + ".tmp";
        File.WriteAllBytes(tmp, next);
        AtomicReplace.Replace(tmp, path);

        Assert.Equal(original, File.ReadAllBytes(backup)); // the user's copy keeps the content it was made with
        Assert.Equal(next, File.ReadAllBytes(path));
        Assert.False(File.Exists(AtomicReplace.PreviousPath(path)));
        Assert.False(File.Exists(tmp));

        // The same applies to a leftover from an interrupted write when it has another name.
        string previous = AtomicReplace.PreviousPath(path);
        File.WriteAllBytes(previous, original);
        string second = Path.Combine(_dir, "second-backup.dat");
        HardLink(previous, second);
        AtomicReplace.DiscardPrevious(path);
        Assert.False(File.Exists(previous));
        Assert.Equal(original, File.ReadAllBytes(second));
        Assert.Equal(next, File.ReadAllBytes(path));

        // A leftover with no other name is still removed.
        File.WriteAllBytes(previous, original);
        AtomicReplace.DiscardPrevious(path);
        Assert.False(File.Exists(previous));
        Assert.Equal(next, File.ReadAllBytes(path));
    }

    /// <summary>Reads the real link count on this system, where the other tests supply it to the swap.</summary>
    [Fact]
    public void LinkCountAndFileIdentityAreRead()
    {
        string path = Path.Combine(_dir, "file.bin");
        File.WriteAllBytes(path, [1, 2, 3]);
        string other = Path.Combine(_dir, "other.bin");
        File.WriteAllBytes(other, [1, 2, 3]);

        FileLinks.Info? alone = FileLinks.Read(path);
        Assert.NotNull(alone);
        Assert.Equal(1, alone!.Value.Count);
        Assert.NotEqual(alone.Value.Identity, FileLinks.Read(other)!.Value.Identity); // same bytes but a different file

        string second = Path.Combine(_dir, "second-name.bin");
        HardLink(path, second);
        FileLinks.Info? linked = FileLinks.Read(second);
        Assert.Equal(2, linked!.Value.Count);
        Assert.Equal(2, FileLinks.Read(path)!.Value.Count);
        Assert.Equal(alone.Value.Identity, linked.Value.Identity); // two names of a single file

        Assert.Null(FileLinks.Read(Path.Combine(_dir, "missing.bin")));
    }

    /// <summary>When the link count cannot be read (a system without stat), the displaced version is still
    /// overwritten, because the duress wipe depends on it.</summary>
    [Fact]
    public void UnreadableLinkCountStillOverwrites()
    {
        string path = Path.Combine(_dir, "file.bin");
        File.WriteAllBytes(path, [4, 5, 6]);
        byte[] earlier = Enumerable.Repeat((byte)0x5A, 4096).ToArray();
        string previous = AtomicReplace.PreviousPath(path);
        File.WriteAllBytes(previous, earlier);
        string witness = previous + ".witness";
        HardLink(previous, witness);

        using (new LinkCountOverride(null))
        {
            AtomicReplace.DiscardPrevious(path);
        }

        Assert.False(File.Exists(previous));
        Assert.NotEqual(earlier, File.ReadAllBytes(witness));
    }

    /// <summary>A symbolic link at the displaced version's name is removed as a link, and its target is never opened.</summary>
    [Fact]
    public void SymbolicLinkAtPreviousNameIsRemovedAndTargetKept()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // creating a symbolic link needs a privilege on Windows
        }

        string path = Path.Combine(_dir, "file.bin");
        File.WriteAllBytes(path, [4, 5, 6]);
        string precious = Path.Combine(_dir, "precious.bin");
        File.WriteAllBytes(precious, [7, 7, 7, 7]);
        File.CreateSymbolicLink(AtomicReplace.PreviousPath(path), precious);

        AtomicReplace.ShredPrevious(AtomicReplace.PreviousPath(path));
        Assert.Null(new FileInfo(AtomicReplace.PreviousPath(path)).LinkTarget);
        Assert.False(File.Exists(AtomicReplace.PreviousPath(path)));
        Assert.Equal(new byte[] { 7, 7, 7, 7 }, File.ReadAllBytes(precious));
    }

    /// <summary>A dangling link at the displaced version's name is removed too. Left in place, it would keep the name
    /// occupied, and every later write would swap without keeping the old version to overwrite.</summary>
    [Fact]
    public void DanglingLinkAtPreviousNameIsRemoved()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // creating a symbolic link needs a privilege on Windows
        }

        string path = Path.Combine(_dir, "file.bin");
        File.WriteAllBytes(path, [4, 5, 6]);
        string previous = AtomicReplace.PreviousPath(path);
        File.CreateSymbolicLink(previous, Path.Combine(_dir, "gone.bin"));

        AtomicReplace.DiscardPrevious(path);
        Assert.DoesNotContain(Path.GetFileName(previous), Directory.EnumerateFileSystemEntries(_dir).Select(Path.GetFileName));
        Assert.Equal(new byte[] { 4, 5, 6 }, File.ReadAllBytes(path));
    }

    /// <summary>
    /// A duress unlock whose write fails (the temporary name is taken here) still cleans up after an interrupted write.
    /// The leftover second name of the live vault is unlinked, never overwritten, so the vault stays intact and the
    /// wipe remains pending like any wipe that could not be written.
    /// </summary>
    [Fact]
    public void UnwrittenWipeLeavesVaultIntact()
    {
        using (var mp = Pw("main-password-123"))
        using (var dp = Pw("duress-password-456"))
        {
            VaultStore.Create(VaultPath, mp, Wallet("real seed words"), dp, Wallet("decoy seed words", wipe: true), FastArgon);
        }

        byte[] before = File.ReadAllBytes(VaultPath);
        HardLink(VaultPath, AtomicReplace.PreviousPath(VaultPath));
        Directory.CreateDirectory(VaultPath + ".tmp"); // blocks every write
        using (var dp = Pw("duress-password-456"))
        using (OpenVault? decoy = VaultStore.Load(VaultPath).OpenSession(dp))
        {
            Assert.Equal("decoy seed words", decoy!.Profile.Wallets[0].Mnemonic);
        }

        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath)));
        Assert.Equal(before, File.ReadAllBytes(VaultPath));
    }

    // Copies a restore keeps next to the vault (wallets.dat.replaced-*).

    /// <summary>
    /// A restore keeps the replaced vault under a name built from the time to the second, and the swap overwrites
    /// whatever already has that name. A second restore within the same second, or one after an interrupted restore,
    /// therefore has to receive a different name from every copy already kept.
    /// </summary>
    [Fact]
    public void RestoreNeverReusesNameOfKeptCopy()
    {
        var second = new DateTime(2026, 1, 2, 3, 4, 5);
        string plain = VaultPath + ".replaced-20260102-030405";
        Assert.Equal(plain, VaultStore.UnusedReplacedPath(VaultPath, second)); // a free name gets no suffix

        byte[] first = Enumerable.Repeat((byte)0x11, 3000).ToArray();
        File.WriteAllBytes(plain, first);
        Assert.Equal(plain + "-2", VaultStore.UnusedReplacedPath(VaultPath, second));

        byte[] again = Enumerable.Repeat((byte)0x22, 3000).ToArray();
        File.WriteAllBytes(plain + "-2", again);
        string third = VaultStore.UnusedReplacedPath(VaultPath, second);
        Assert.Equal(plain + "-3", third);
        Assert.False(File.Exists(third));

        // The swap a restore performs with that name leaves both kept copies unchanged.
        byte[] live = Enumerable.Repeat((byte)0x33, 3000).ToArray();
        File.WriteAllBytes(VaultPath, live);
        string tmp = VaultPath + ".tmp";
        File.WriteAllBytes(tmp, [9, 9, 9]);
        File.Replace(tmp, VaultPath, third);
        Assert.Equal(first, File.ReadAllBytes(plain));
        Assert.Equal(again, File.ReadAllBytes(plain + "-2"));
        Assert.Equal(live, File.ReadAllBytes(third));
        Assert.Equal(new byte[] { 9, 9, 9 }, File.ReadAllBytes(VaultPath));

        // A folder at the next name counts as taken, and so does a link wherever it points.
        Directory.CreateDirectory(plain + "-4");
        Assert.Equal(plain + "-5", VaultStore.UnusedReplacedPath(VaultPath, second));
        if (!OperatingSystem.IsWindows())
        {
            File.CreateSymbolicLink(plain + "-5", Path.Combine(_dir, "nowhere"));
            Assert.Equal(plain + "-6", VaultStore.UnusedReplacedPath(VaultPath, second));
        }

        // Every kept copy still has a name that the duress wipe searches for.
        string[] found = Directory.GetFiles(_dir, "wallets.dat.replaced-*");
        Assert.Contains(plain, found);
        Assert.Contains(plain + "-2", found);
        Assert.Contains(third, found);

        string now = VaultStore.UnusedReplacedPath(VaultPath);
        Assert.StartsWith(VaultPath + ".replaced-", now, StringComparison.Ordinal);
        Assert.False(File.Exists(now));
    }

    [Fact]
    public void AllNamesForTheSecondTakenTouchesNothing()
    {
        var second = new DateTime(2026, 1, 2, 3, 4, 5);
        string plain = VaultPath + ".replaced-20260102-030405";
        File.WriteAllBytes(plain, [1]);
        for (int n = 2; n <= 999; n++)
        {
            File.WriteAllBytes($"{plain}-{n}", [1]);
        }

        Assert.Throws<IOException>(() => VaultStore.UnusedReplacedPath(VaultPath, second));
        Assert.Equal(999, Directory.GetFiles(_dir, "wallets.dat.replaced-*").Length);
    }

    /// <summary>
    /// The duress wipe overwrites the copies a restore kept. A restore interrupted between its link and its rename
    /// leaves such a name on the live vault, and overwriting through it would destroy the vault, so that name is only
    /// unlinked. A copy that is a separate file is still overwritten, even when it has another name.
    /// </summary>
    [Fact]
    public void ReplacedNameOfLiveVaultIsUnlinked()
    {
        byte[] live = Enumerable.Range(0, 70_000).Select(i => (byte)i).ToArray();
        File.WriteAllBytes(VaultPath, live);
        string sameFile = VaultPath + ".replaced-20260101-000000";
        HardLink(VaultPath, sameFile);

        AtomicReplace.ShredReplacedCopy(sameFile, VaultPath);
        Assert.False(File.Exists(sameFile));
        Assert.Equal(live, File.ReadAllBytes(VaultPath));

        // An earlier vault kept as a separate file with a second name is still overwritten.
        byte[] earlier = Enumerable.Repeat((byte)0x5A, 70_000).ToArray();
        string ownFile = VaultPath + ".replaced-20260101-000001";
        File.WriteAllBytes(ownFile, earlier);
        string witness = Path.Combine(_dir, "witness.bin");
        HardLink(ownFile, witness);
        AtomicReplace.ShredReplacedCopy(ownFile, VaultPath);
        Assert.False(File.Exists(ownFile));
        Assert.NotEqual(earlier, File.ReadAllBytes(witness));
        Assert.Equal(live, File.ReadAllBytes(VaultPath));

        // So is one with a single name, as a completed restore leaves it.
        File.WriteAllBytes(ownFile, earlier);
        AtomicReplace.ShredReplacedCopy(ownFile, VaultPath);
        Assert.False(File.Exists(ownFile));
    }

    /// <summary>
    /// Covers the full path with a vault that has a second name among the kept copies (from an interrupted restore)
    /// and a duress unlock whose write fails because the temporary name is taken. The wipe clears the kept copies
    /// whether or not it could be written, and the vault itself is never overwritten through that name.
    /// </summary>
    [Fact]
    public void UnwrittenWipeLeavesVaultWithKeptNameIntact()
    {
        using (var mp = Pw("main-password-123"))
        using (var dp = Pw("duress-password-456"))
        {
            VaultStore.Create(VaultPath, mp, Wallet("real seed words"), dp, Wallet("decoy seed words", wipe: true), FastArgon);
        }

        byte[] before = File.ReadAllBytes(VaultPath);
        string kept = VaultPath + ".replaced-20260101-000000";
        HardLink(VaultPath, kept);
        Directory.CreateDirectory(VaultPath + ".tmp"); // blocks every write
        using (var dp = Pw("duress-password-456"))
        using (OpenVault? decoy = VaultStore.Load(VaultPath).OpenSession(dp))
        {
            Assert.Equal("decoy seed words", decoy!.Profile.Wallets[0].Mnemonic);
        }

        Assert.False(File.Exists(kept));
        Assert.Equal(before, File.ReadAllBytes(VaultPath));
        using var again = Pw("main-password-123");
        Assert.Null(VaultStore.Load(VaultPath).Unlock(again)); // the unwritten wipe holds for the rest of the run

        // A new process knows nothing of the pending wipe, and the vault file itself was never damaged.
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        Assert.NotNull(VaultStore.Load(VaultPath).Unlock(again));
    }

    [Fact]
    public void MidSwapFailureDuringPasswordChangeCompletesIt()
    {
        using (var initial = Pw("old-password-123"))
        {
            VaultStore.Create(VaultPath, initial, Wallet("real seed words"), argon: FastArgon);
        }

        using var oldPw = Pw("old-password-123");
        using var newPw = Pw("new-password-456");
        using OpenVault? session = VaultStore.Load(VaultPath).OpenSession(oldPw);
        Assert.NotNull(session);

        AtomicReplace.FaultAfterBackupForTesting.Value = (_, path, previous) =>
        {
            // The old vault is left only under the backup name and the new one under its temporary name. On Unix the
            // backup name is already a hard link to the old vault (renaming one link onto the other would do nothing),
            // so the live name is deleted; on Windows the old vault is moved aside, as ReplaceFile does.
            if (File.Exists(previous))
            {
                File.Delete(path);
            }
            else
            {
                File.Move(path, previous);
            }

            throw new IOException("Simulated half-way swap failure (1177: the old vault moved aside, the new one not yet in place)");
        };
        try
        {
            // The new vault is still moved into place, so the change succeeds and the caller agrees with the disk.
            Assert.True(session!.ChangePassword(oldPw, newPw));
        }
        finally
        {
            AtomicReplace.FaultAfterBackupForTesting.Value = null;
        }

        Assert.False(File.Exists(VaultPath + ".tmp"));
        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath))); // the replaced vault is shredded rather than kept

        // The session and the disk both use the new password, so saves keep working and only that password unlocks.
        session!.Profile.Wallets[0].Name = "Renamed after the completed change";
        session.Save();

        using var checkOld = Pw("old-password-123");
        using var checkNew = Pw("new-password-456");
        Assert.Null(VaultStore.Load(VaultPath).Unlock(checkOld));
        UnlockResult? unlocked = VaultStore.Load(VaultPath).Unlock(checkNew);
        Assert.NotNull(unlocked);
        Assert.Equal("Renamed after the completed change", unlocked!.Secrets.Name);
    }

    [Fact]
    public void SwapFailingBeforeAnyMoveKeepsOldFileAndReports()
    {
        File.WriteAllText(VaultPath, "old");
        string written = VaultPath + ".tmp";
        File.WriteAllText(written, "new");
        AtomicReplace.FaultAfterBackupForTesting.Value = (_, _, _) => throw new IOException("Simulated failure before anything moved (1175)");
        try
        {
            if (OperatingSystem.IsWindows())
            {
                // Windows swaps again without keeping the replaced file, and the second swap succeeds.
                AtomicReplace.Replace(written, VaultPath);
            }
            else
            {
                Assert.Throws<IOException>(() => AtomicReplace.Replace(written, VaultPath));
            }
        }
        finally
        {
            AtomicReplace.FaultAfterBackupForTesting.Value = null;
        }

        Assert.Equal(OperatingSystem.IsWindows() ? "new" : "old", File.ReadAllText(VaultPath));
        Assert.False(File.Exists(written));
        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath)));
    }

    [Fact]
    public void LiveVaultSurvivesUnreadableCountOnReplacedName()
    {
        byte[] live = Enumerable.Range(0, 70_000).Select(i => (byte)i).ToArray();
        File.WriteAllBytes(VaultPath, live);
        string sameFile = VaultPath + ".replaced-20260101-000000";
        HardLink(VaultPath, sameFile);

        using (new LinkCountOverride(null))
        {
            AtomicReplace.ShredReplacedCopy(sameFile, VaultPath);
        }

        Assert.False(File.Exists(sameFile));
        Assert.Equal(live, File.ReadAllBytes(VaultPath));
    }
}

/// <summary>
/// Supplies the link count of displaced versions to the swap while it is alive, with null standing for unreadable. A
/// test that observes the overwrite needs it, since only a hard link made beforehand shows what happened to the blocks,
/// and that link is a second name the swap would spare. It affects only the calls of the test that creates it.
/// </summary>
internal sealed class LinkCountOverride : IDisposable
{
    public LinkCountOverride(int? count) => AtomicReplace.LinkCountForTesting.Value = _ => count;

    public void Dispose() => AtomicReplace.LinkCountForTesting.Value = null;
}
