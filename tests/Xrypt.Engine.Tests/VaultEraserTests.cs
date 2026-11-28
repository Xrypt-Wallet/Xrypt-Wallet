using System.Runtime.InteropServices;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks auto-destroy. After too many wrong passwords the vault and every copy the program keeps next to it are
/// destroyed, and nothing else: the settings, the attempt state, the logs, an export elsewhere and a hard-linked copy
/// all remain. The destroy is marked before the first file is removed and completed after the last, and an
/// interrupted run finishes when it is run again.
/// </summary>
public class VaultEraserTests : IDisposable
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private readonly string _root = Directory.CreateTempSubdirectory("xrt-destroy-").FullName;

    public VaultEraserTests()
    {
        Directory.CreateDirectory(DataDir);
        Directory.CreateDirectory(Elsewhere);
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    private string DataDir => Path.Combine(_root, "data");

    private string Elsewhere => Path.Combine(_root, "exports");

    private string VaultPath => Path.Combine(DataDir, "wallets.dat");

    private string SyncPath => ScanCache.PathFor(VaultPath);

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private static WalletCredentials Wallet(string words) => new()
    {
        Network = MoneroNetwork.Stagenet,
        Mnemonic = words,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
    };

    private void CreateVault()
    {
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        VaultStore.Create(VaultPath, main, Wallet("real seed words"), duress, Wallet("decoy seed words"), FastArgon);
    }

    private void StoreCacheEntry()
    {
        using var pw = Pw("main-password-123");
        using OpenVault session = VaultStore.Load(VaultPath).OpenSession(pw) ?? throw new Xunit.Sdk.XunitException("password opened nothing");
        using var files = new WalletFiles(Enumerable.Repeat((byte)0x5A, 1600).ToArray(), Enumerable.Repeat((byte)7, 4096).ToArray(), "5address");
        session.SaveSync([(session.Profile.ActiveWallet!, files)]);
    }

    /// <summary>Creates a vault together with everything the program leaves next to one that was written, restored
    /// twice and synced.</summary>
    private string[] CreateVaultAndLeftovers(bool realSyncCache = false)
    {
        CreateVault();
        if (realSyncCache)
        {
            StoreCacheEntry();
        }
        else
        {
            File.WriteAllBytes(SyncPath, Bytes(0x11, 9000));
        }

        byte[] vault = File.ReadAllBytes(VaultPath);
        string[] others =
        [
            VaultPath + ".tmp",
            AtomicReplace.PreviousPath(VaultPath),
            VaultPath + ".replaced-20261125-101010",
            VaultPath + ".replaced-20261125-101010-2",
            SyncPath + ".tmp",
            AtomicReplace.PreviousPath(SyncPath),
        ];
        foreach (string name in others)
        {
            File.WriteAllBytes(name, vault);
        }

        return [VaultPath, SyncPath, .. others];
    }

    /// <summary>Creates the files that have to survive: those next to the vault that are not part of it, and an export
    /// elsewhere.</summary>
    private Dictionary<string, byte[]> CreateUnrelatedFiles()
    {
        Directory.CreateDirectory(Path.Combine(DataDir, "logs"));
        var files = new Dictionary<string, byte[]>
        {
            [Path.Combine(DataDir, "settings.json")] = "{\"theme\":\"dark\"}"u8.ToArray(),
            [Path.Combine(DataDir, "attempts.json")] = "{\"v\":1,\"failures\":20}"u8.ToArray(),
            [Path.Combine(DataDir, "logs", "xrypt.log")] = "a log line"u8.ToArray(),
            [Path.Combine(DataDir, "notes.txt")] = Bytes(0x42, 3000),
            [Path.Combine(DataDir, "wallets.dat.mine")] = Bytes(0x43, 3000), // resembles a vault name but is not one the program writes
            [Path.Combine(Elsewhere, "export.dat")] = File.Exists(VaultPath) ? File.ReadAllBytes(VaultPath) : Bytes(0x44, 3000),
        };
        foreach ((string path, byte[] bytes) in files)
        {
            File.WriteAllBytes(path, bytes);
        }

        return files;
    }

    private static byte[] Bytes(byte fill, int length) => Enumerable.Repeat(fill, length).ToArray();

    private static void AssertUnchanged(Dictionary<string, byte[]> files)
    {
        foreach ((string path, byte[] bytes) in files)
        {
            Assert.True(File.Exists(path), path + " is gone");
            Assert.Equal(bytes, File.ReadAllBytes(path));
        }
    }

    private static void AssertGone(IEnumerable<string> names)
    {
        foreach (string name in names)
        {
            Assert.False(File.Exists(name), name + " is still there");
        }
    }

    [Fact]
    public void DestroyRemovesVaultAndLeftoversOnly()
    {
        string[] vaultNames = CreateVaultAndLeftovers(realSyncCache: true);
        Assert.Equal(ScanCache.FileBytes, new FileInfo(SyncPath).Length);
        Dictionary<string, byte[]> unrelated = CreateUnrelatedFiles();
        int marked = 0, completed = 0;

        VaultEraser.Destroy(VaultPath, () => marked++, () => completed++);

        AssertGone(vaultNames);
        AssertUnchanged(unrelated);
        Assert.Equal((1, 1), (marked, completed));
        Assert.Equal(new[] { "wallets.dat.mine" }, Directory.EnumerateFiles(DataDir, "wallets.*").Select(Path.GetFileName));
    }

    [Fact]
    public void MarkPrecedesFirstDeletionAndCompleteFollowsLast()
    {
        string[] vaultNames = CreateVaultAndLeftovers();
        var seen = new List<string>();
        int marked = 0, completed = 0;

        VaultEraser.Destroy(
            VaultPath,
            () =>
            {
                marked++;
                Assert.Equal(0, completed);
                Assert.All(vaultNames, name => Assert.True(File.Exists(name), name + " went before the mark"));
                seen.Add("mark");
            },
            () =>
            {
                completed++;
                AssertGone(vaultNames);
                seen.Add("complete");
            });

        Assert.Equal(new[] { "mark", "complete" }, seen);
        Assert.Equal((1, 1), (marked, completed));
    }

    [Fact]
    public void VaultIsOverwrittenBeforeDeletion()
    {
        CreateVault();
        byte[] vault = File.ReadAllBytes(VaultPath);
        string witness = Path.Combine(Elsewhere, "witness.dat");
        HardLink(VaultPath, witness); // shows what happened to the vault's blocks

        // The link is itself a second name, which the destroy would spare, so the test reports a single name, as for a
        // vault nobody has linked.
        using (new LinkCountOverride(1))
        {
            VaultEraser.Destroy(VaultPath, () => { }, () => { });
        }

        Assert.False(File.Exists(VaultPath));
        Assert.Equal(vault.Length, new FileInfo(witness).Length);
        Assert.NotEqual(vault, File.ReadAllBytes(witness));
    }

    [Fact]
    public void HardLinkedCopyKeepsItsBytes()
    {
        CreateVaultAndLeftovers();
        byte[] vault = File.ReadAllBytes(VaultPath);
        string linked = Path.Combine(Elsewhere, "my-copy.dat");
        HardLink(VaultPath, linked);
        byte[] kept = File.ReadAllBytes(VaultPath + ".replaced-20261125-101010");
        string linkedKept = Path.Combine(Elsewhere, "my-earlier-copy.dat");
        HardLink(VaultPath + ".replaced-20261125-101010", linkedKept);

        VaultEraser.Destroy(VaultPath, () => { }, () => { });

        Assert.False(File.Exists(VaultPath));
        Assert.Equal(vault, File.ReadAllBytes(linked));
        Assert.Equal(kept, File.ReadAllBytes(linkedKept));
    }

    [Fact]
    public void ReplacedCopyThatNamesLiveVaultIsRemoved()
    {
        CreateVault();
        string secondName = VaultPath + ".replaced-20261125-101010"; // left by a restore interrupted between link and rename
        HardLink(VaultPath, secondName);

        VaultEraser.Destroy(VaultPath, () => { }, () => { });

        AssertGone([VaultPath, secondName]);
    }

    [Fact]
    public void SecondRunChangesNothing()
    {
        string[] vaultNames = CreateVaultAndLeftovers();
        Dictionary<string, byte[]> unrelated = CreateUnrelatedFiles();
        VaultEraser.Destroy(VaultPath, () => { }, () => { });
        int marked = 0, completed = 0;

        VaultEraser.Destroy(VaultPath, () => marked++, () => completed++);

        AssertGone(vaultNames);
        AssertUnchanged(unrelated);
        Assert.Equal((1, 1), (marked, completed));
    }

    [Fact]
    public void InterruptedRunCompletesOnRerun()
    {
        string[] vaultNames = CreateVaultAndLeftovers();
        Dictionary<string, byte[]> unrelated = CreateUnrelatedFiles();
        int marked = 0, completed = 0, reached = 0;
        VaultEraser.BeforeEachForTesting.Value = _ =>
        {
            if (++reached == 4)
            {
                throw new InvalidOperationException("process killed");
            }
        };
        try
        {
            Assert.Throws<InvalidOperationException>(() => VaultEraser.Destroy(VaultPath, () => marked++, () => completed++));
        }
        finally
        {
            VaultEraser.BeforeEachForTesting.Value = null;
        }

        Assert.Equal((1, 0), (marked, completed));
        Assert.False(File.Exists(VaultPath)); // the first three names are gone
        Assert.Contains(vaultNames, n => File.Exists(n)); // and the rest remain

        VaultEraser.Destroy(VaultPath, () => marked++, () => completed++);

        AssertGone(vaultNames);
        AssertUnchanged(unrelated);
        Assert.Equal((2, 1), (marked, completed));
    }

    [Fact]
    public void SurvivingFileIsNotReportedDestroyed()
    {
        CreateVaultAndLeftovers();
        byte[] vault = File.ReadAllBytes(VaultPath);
        int completed = 0;
        VaultEraser.BeforeEachForTesting.Value = name =>
        {
            if (name == SyncPath)
            {
                File.WriteAllBytes(VaultPath, vault); // simulates a file another program holds open
            }
        };
        try
        {
            Assert.Throws<IOException>(() => VaultEraser.Destroy(VaultPath, () => { }, () => completed++));
        }
        finally
        {
            VaultEraser.BeforeEachForTesting.Value = null;
        }

        Assert.Equal(0, completed);
        VaultEraser.Destroy(VaultPath, () => { }, () => completed++);
        Assert.False(File.Exists(VaultPath));
        Assert.Equal(1, completed);
    }

    [Fact]
    public void UnwritableMarkDoesNotStopDestroy()
    {
        string[] vaultNames = CreateVaultAndLeftovers();
        int completed = 0;

        VaultEraser.Destroy(VaultPath, () => throw new IOException("disk full"), () => completed++);

        AssertGone(vaultNames);
        Assert.Equal(1, completed);
    }

    [Fact]
    public void MissingVaultOrFolderCountsAsDestroyed()
    {
        int completed = 0;
        VaultEraser.Destroy(VaultPath, () => { }, () => completed++);
        VaultEraser.Destroy(Path.Combine(_root, "never-made", "wallets.dat"), () => { }, () => completed++);
        Assert.Equal(2, completed);
        Assert.False(Directory.Exists(Path.Combine(_root, "never-made")));
    }

    [Fact]
    public void SymbolicLinkBesideVaultIsRemovedAsLink()
    {
        CreateVault();
        string target = Path.Combine(Elsewhere, "target.bin");
        byte[] bytes = Bytes(0x77, 5000);
        File.WriteAllBytes(target, bytes);
        string link = VaultPath + ".replaced-20261125-101010";
        try
        {
            File.CreateSymbolicLink(link, target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // Windows without the privilege to create links has nothing to check
        }

        VaultEraser.Destroy(VaultPath, () => { }, () => { });

        Assert.False(File.Exists(link));
        Assert.Null(new FileInfo(link).LinkTarget);
        Assert.Equal(bytes, File.ReadAllBytes(target));
    }

    /// <summary>An interrupted destroy is recorded as pending in the attempt file with its count, which is what a start
    /// acts on, and rerunning it with that limiter completes it and turns auto-destroy off.</summary>
    [Fact]
    public void InterruptedDestroyIsPendingAndCompletesAtNextStart()
    {
        string[] vaultNames = CreateVaultAndLeftovers();
        string state = Path.Combine(DataDir, "attempts.json");
        var guard = new AttemptLimiter(state);
        guard.ConfigureNowForTesting(Slowdown.Off, 7);
        int reached = 0;
        VaultEraser.BeforeEachForTesting.Value = _ =>
        {
            if (++reached == 4)
            {
                throw new InvalidOperationException("process killed");
            }
        };
        try
        {
            Assert.Throws<InvalidOperationException>(() => VaultEraser.Destroy(VaultPath, guard.MarkDestroyPending, guard.CompleteDestroy));
        }
        finally
        {
            VaultEraser.BeforeEachForTesting.Value = null;
        }

        var atStart = new AttemptLimiter(state);
        Assert.True(atStart.DestroyPending);
        Assert.Equal(7, atStart.DestroyAfter); // the count shown in the notice

        VaultEraser.Destroy(VaultPath, atStart.MarkDestroyPending, atStart.CompleteDestroy);

        AssertGone(vaultNames);
        var after = new AttemptLimiter(state);
        Assert.False(after.DestroyPending);
        Assert.Equal(0, after.DestroyAfter);
        Assert.Equal(0, after.Failures);
    }

    /// <summary>A start resumes only a pending destroy and never acts on a stored count. A count at the limit, left by a
    /// crash between the last wrong password and its destroy or between a right one and the reset, keeps the vault.</summary>
    [Fact]
    public void StoredCountAloneNeverDestroysAtStart()
    {
        CreateVault();
        string state = Path.Combine(DataDir, "attempts.json");
        var guard = new AttemptLimiter(state);
        guard.ConfigureNowForTesting(Slowdown.Off, 5);
        CheckVerdict last = CheckVerdict.Right;
        for (int i = 0; i < 5; i++)
        {
            using PinnedSecret pw = Pw("wrong-" + i);
            last = guard.Check(pw, _ => false).Verdict;
        }

        Assert.Equal(CheckVerdict.DestroyDue, last); // the program then stops before destroying

        var atStart = new AttemptLimiter(state);
        Assert.Equal(5, atStart.Failures);
        Assert.False(atStart.DestroyPending);
        Assert.True(File.Exists(VaultPath));
    }

    [Fact]
    public async Task AsyncDestroyBehavesTheSame()
    {
        string[] vaultNames = CreateVaultAndLeftovers();
        int completed = 0;
        await VaultEraser.DestroyAsync(VaultPath, () => { }, () => completed++);
        AssertGone(vaultNames);
        Assert.Equal(1, completed);
    }

    private static void HardLink(string existing, string newName)
    {
        bool linked = OperatingSystem.IsWindows() ? CreateHardLinkW(newName, existing, IntPtr.Zero) : link(existing, newName) == 0;
        Assert.True(linked, "could not create a hard link");
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int link(string existing, string newName);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string newName, string existing, IntPtr securityAttributes);
}
