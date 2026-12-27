using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Tests.Review104;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// A file system keeps the time at which each file was made, written, read and renamed, so a step that only a duress wipe
/// takes, or takes at another place, stays readable in the folder until the next write. These tests record every step in the
/// folder of the vault, name and kind in order, for the main password and for a duress password that wipes, and compare the
/// two lists. The kernel reports the steps (inotify), so one that nobody thought of counts too. Linux only: the calls are the
/// same on Windows and macOS, which have no report in order.
/// </summary>
[Collection(PendingDuressWork.Name)]
public sealed partial class FileStepsTests : IDisposable
{
    private readonly List<string> _vaults = [];

    public void Dispose()
    {
        foreach (string vault in _vaults)
        {
            VaultStore.ForgetPendingDuressWorkForTesting(vault);
            try
            {
                Directory.Delete(Path.GetDirectoryName(vault)!, recursive: true);
            }
            catch (IOException)
            {
                // A temporary folder left behind is harmless.
            }
        }
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)] // a new vault, or the first unlock after a password change: no recovery copy yet
    [InlineData(true, false)]
    [InlineData(false, false)]
    public void AWipingUnlockTakesTheStepsOfANormalOne(bool hasCopy, bool canWrite)
    {
        Compare(
            vault =>
            {
                Use(vault, hasCopy);
                Block(vault, !canWrite);
            },
            (vault, password) => Assert.True(Unlock(vault, password)),
            steps =>
            {
                Assert.Contains("moved to wallets.dat.replaced-recovery", steps);
                Assert.Equal(canWrite, steps.Contains("moved to wallets.dat"));
            });
    }

    [Theory]
    [InlineData(true, true, false)]
    [InlineData(false, true, false)]
    [InlineData(true, false, false)]
    [InlineData(true, true, true)]
    public void AWipingPasswordChangeTakesTheStepsOfANormalOne(bool hasCopy, bool canWrite, bool isCopyHeld)
    {
        Compare(
            vault =>
            {
                Use(vault, hasCopy);
                Block(vault, !canWrite);
            },
            (vault, password) =>
            {
                using PinnedSecret current = PendingDuressWork.Pw(password);
                using PinnedSecret next = PendingDuressWork.Pw("a-new-password-789");
                AttemptLimiter limiter = Limiter(vault);
                if (canWrite && !isCopyHeld)
                {
                    Assert.True(VaultStore.Load(vault).ChangePassword(current, next, limiter).IsRight);
                    return;
                }

                AtomicReplace.CopyHeldForTesting.Value = path => isCopyHeld && path == VaultStore.RecoveryPath(vault);
                Assert.NotNull(Record.Exception(() => VaultStore.Load(vault).ChangePassword(current, next, limiter)));
                AtomicReplace.CopyHeldForTesting.Value = null;
            },
            steps => Assert.Equal(canWrite, steps.Contains("moved to wallets.dat")));
    }

    /// <summary>The restore fails as it begins to write, or with a whole vault under the temporary name, which must not
    /// stay.</summary>
    [Theory]
    [InlineData("damaged", false)]
    [InlineData("missing", false)]
    [InlineData("damaged", true)]
    [InlineData("missing", true)]
    public void AFailedRestoreTakesTheSameStepsWithEitherPassword(string vaultIs, bool isWritten)
    {
        Compare(
            vault =>
            {
                Lose(vault, vaultIs);
                Block(vault, !isWritten);
            },
            (vault, password) =>
            {
                using PinnedSecret pw = PendingDuressWork.Pw(password);
                VaultStore.BeforeCreatePlacedForTesting.Value = _ => throw new IOException("the disk went away");
                Assert.NotNull(Record.Exception(() => VaultStore.RecoverSession(vault, pw, Limiter(vault))));
                VaultStore.BeforeCreatePlacedForTesting.Value = null;
                Assert.False(File.Exists(vault + ".tmp"));
            },
            steps =>
            {
                Assert.Contains("written wallets.dat.replaced-recovery", steps);
                Assert.Equal(vaultIs == "damaged", steps.Contains("written wallets.dat"));
            });
    }

    /// <summary>Over a damaged vault a restore keeps that file under a dated name, and a wipe removes it, as it does every dated
    /// copy. With the vault gone there is none, and nothing tells the two apart.</summary>
    [Fact]
    public void ARestoreOfAMissingVaultTakesTheSameStepsWithEitherPassword()
    {
        Compare(
            vault => Lose(vault, "missing"),
            (vault, password) =>
            {
                using PinnedSecret pw = PendingDuressWork.Pw(password);
                using OpenVault? session = VaultStore.RecoverSession(vault, pw, Limiter(vault)).Session;
                Assert.NotNull(session);
            },
            steps => Assert.Contains("moved to wallets.dat", steps));
    }

    /// <summary>The write of the unlock failed, so the first save of the session carries the wipe.</summary>
    [Fact]
    public void ASaveThatCarriesTheWipeTakesTheStepsOfAnyOther()
    {
        var sessions = new Dictionary<string, OpenVault>();
        try
        {
            Compare(
                vault => Use(vault, hasCopy: true),
                (vault, _) => sessions[vault].Save(),
                steps => Assert.Contains("moved to wallets.dat", steps),
                beforeSteps: (vault, password) =>
                {
                    Block(vault, true);
                    using PinnedSecret pw = PendingDuressWork.Pw(password);
                    sessions[vault] = VaultStore.Load(vault).OpenSession(pw)!;
                    Directory.Delete(vault + ".tmp");
                });
        }
        finally
        {
            foreach (OpenVault session in sessions.Values)
            {
                session.Dispose();
            }
        }
    }

    /// <summary>The recovery copy is replaced while the vault is untouched, and the vault while the copy is whole and new. A stop
    /// at any step of an unlock therefore leaves a whole vault that both passwords open.</summary>
    [Fact]
    public void AnUnlockLeavesAWholeVaultAtEachStep()
    {
        string vault = NewVault();
        Use(vault, hasCopy: true);
        string copy = VaultStore.RecoveryPath(vault);
        byte[] before = File.ReadAllBytes(vault);
        var seen = new List<string>();
        AtomicReplace.CopyHeldForTesting.Value = _ => // the old copy is about to go
        {
            seen.Add(File.ReadAllBytes(vault).SequenceEqual(before) && IsWhole(vault) && IsWhole(copy + ".tmp") ? "copy" : "copy, and no whole vault");
            return false;
        };
        AtomicReplace.FaultAfterBackupForTesting.Value = (written, path, _) => // the vault is about to be replaced
        {
            if (path == vault)
            {
                seen.Add(IsWhole(copy) && File.ReadAllBytes(copy).SequenceEqual(File.ReadAllBytes(written)) ? "vault" : "vault, and no new copy");
            }
        };
        try
        {
            Assert.True(Unlock(vault, PendingDuressWork.Real));
        }
        finally
        {
            AtomicReplace.CopyHeldForTesting.Value = null;
            AtomicReplace.FaultAfterBackupForTesting.Value = null;
        }

        Assert.Equal(["copy", "vault"], seen);

        static bool IsWhole(string file)
        {
            using PinnedSecret main = PendingDuressWork.Pw(PendingDuressWork.Real);
            using PinnedSecret duress = PendingDuressWork.Pw(PendingDuressWork.Duress);
            VaultImage image = VaultImage.Deserialize(File.ReadAllBytes(file));
            using OpenedSlot? one = image.TryOpen(main);
            using OpenedSlot? other = image.TryOpen(duress);
            return one is not null && other is not null;
        }
    }

    /// <summary>Makes two equal vaults, runs <paramref name="act"/> on one with the main password and on the other with the
    /// duress password that wipes, and compares the steps in their folders.</summary>
    private void Compare(Action<string> prepare, Action<string, string> act, Action<string[]> check, Action<string, string>? beforeSteps = null)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        string[] normal = Steps(PendingDuressWork.Real), wiping = Steps(PendingDuressWork.Duress);
        check(normal);
        Assert.Equal(string.Join('\n', normal), string.Join('\n', wiping));

        string[] Steps(string password)
        {
            string vault = NewVault();
            prepare(vault);
            beforeSteps?.Invoke(vault, password);
            using var watch = new FolderWatch(Path.GetDirectoryName(vault)!);
            act(vault, password);
            string[] steps = watch.Read();
            Assert.Equal(password == PendingDuressWork.Real, Holds(vault, PendingDuressWork.Real)); // it wiped, or did not
            return steps;
        }
    }

    /// <summary>Returns whether <paramref name="password"/> still opens the vault, or its copy when the vault cannot be read, for
    /// this process.</summary>
    private static bool Holds(string vault, string password)
    {
        using PinnedSecret pw = PendingDuressWork.Pw(password);
        if (VaultStore.CanRecover(vault))
        {
            return VaultStore.Load(VaultStore.RecoveryPath(vault)).CheckPassword(pw);
        }

        return VaultStore.Load(vault).CheckPassword(pw) || Holds(vault, "a-new-password-789", password);
    }

    /// <summary>After a password change the profile of the main password answers to the new one.</summary>
    private static bool Holds(string vault, string changedTo, string password)
    {
        using PinnedSecret changed = PendingDuressWork.Pw(changedTo);
        using OpenedSlot? slot = VaultImage.Deserialize(File.ReadAllBytes(vault)).TryOpen(changed);
        return password == PendingDuressWork.Real && slot is not null && Encoding.UTF8.GetString(slot.Plaintext.Span).Contains("real seed words", StringComparison.Ordinal);
    }

    private string NewVault()
    {
        string vault = Path.Combine(Directory.CreateTempSubdirectory("xrt-steps-").FullName, "wallets.dat");
        _vaults.Add(vault);
        PendingDuressWork.CreateVault(vault);
        return vault;
    }

    private static AttemptLimiter Limiter(string vault) => new(Path.Combine(Path.GetDirectoryName(vault)!, "attempts.json"));

    /// <summary>One unlock as the lock screen makes it, and the lock after it.</summary>
    private static bool Unlock(string vault, string password)
    {
        VaultStore store = VaultStore.Load(vault);
        using PinnedSecret pw = PendingDuressWork.Pw(password);
        return Limiter(vault).Check(pw, p =>
        {
            using OpenVault? session = store.OpenSession(p);
            return session is not null;
        }).IsRight;
    }

    private static void Use(string vault, bool hasCopy)
    {
        Assert.True(Unlock(vault, PendingDuressWork.Real));
        if (!hasCopy)
        {
            File.Delete(VaultStore.RecoveryPath(vault));
        }
    }

    private static void Lose(string vault, string vaultIs)
    {
        Use(vault, hasCopy: true);
        if (vaultIs == "missing")
        {
            File.Delete(vault);
            return;
        }

        byte[] damaged = File.ReadAllBytes(vault);
        damaged[300_000] ^= 1;
        File.WriteAllBytes(vault, damaged);
    }

    /// <summary>A folder under the temporary name makes every write of the vault fail.</summary>
    private static void Block(string vault, bool blocked)
    {
        if (blocked)
        {
            Directory.CreateDirectory(vault + ".tmp");
        }
    }

    /// <summary>Reads from the kernel what happens to the names in one folder. The events wait in order until they are read, and
    /// one that repeats the last is dropped, so the list does not depend on how fast anything runs. The end of an open file is
    /// left out: it comes late when a process that another test starts has the handle for a moment, and no file keeps it.</summary>
    private sealed partial class FolderWatch : IDisposable
    {
        private const int NonBlocking = 0x800, CloseOnExec = 0x80000, Events = 0x3E7, Overflow = 0x4000;

        private static readonly (uint Bit, string Name)[] Kinds =
        [
            (0x001, "read"), (0x002, "written"), (0x004, "attributes"), (0x020, "opened"), (0x040, "moved from"), (0x080, "moved to"), (0x100, "created"),
            (0x200, "deleted"),
        ];

        private readonly int _fd;

        public FolderWatch(string folder)
        {
            _fd = inotify_init1(NonBlocking | CloseOnExec);
            Assert.True(_fd >= 0 && inotify_add_watch(_fd, folder, Events) >= 0, "the folder cannot be watched");
        }

        public string[] Read()
        {
            var steps = new List<string>();
            byte[] buffer = new byte[1 << 16];
            for (nint length = read(_fd, buffer, buffer.Length); length > 0; length = read(_fd, buffer, buffer.Length))
            {
                for (int at = 0; at < length;)
                {
                    uint mask = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(at + 4));
                    int nameLength = BinaryPrimitives.ReadInt32LittleEndian(buffer.AsSpan(at + 12));
                    string name = Encoding.UTF8.GetString(buffer, at + 16, nameLength).TrimEnd('\0');
                    Assert.True((mask & Overflow) == 0, "events were lost");
                    string step = string.Join('+', Kinds.Where(k => (mask & k.Bit) != 0).Select(k => k.Name)) + " " + Dated().Replace(name, ".replaced-DATE");
                    if (steps.Count == 0 || steps[^1] != step)
                    {
                        steps.Add(step);
                    }

                    at += 16 + nameLength;
                }
            }

            return [.. steps];
        }

        public void Dispose() => _ = close(_fd);

        [GeneratedRegex(@"\.replaced-[0-9]{8}-[0-9]{6}(-[0-9]+)?")]
        private static partial Regex Dated();

        [DllImport("libc")]
        private static extern int inotify_init1(int flags);

        [DllImport("libc")]
        private static extern int inotify_add_watch(int fd, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, uint mask);

        [DllImport("libc")]
        private static extern nint read(int fd, byte[] buffer, nint count);

        [DllImport("libc")]
        private static extern int close(int fd);
    }
}
