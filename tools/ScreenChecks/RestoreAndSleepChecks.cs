using System.Reflection;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks that a restore keeps a vault that a write cut short left under the temporary name only, that the message of a
/// sleep is answered in time whatever write runs, and that a save still waiting at a lock or a sleep is told what became of
/// its change.</summary>
internal static partial class Program
{
    private static void CheckRestoreAndSleep()
    {
        RunCheck(nameof(CheckRestoreKeepsAVaultWithoutItsName), CheckRestoreKeepsAVaultWithoutItsName);
        RunCheck(nameof(CheckRestoreBringsNothingWipedBack), CheckRestoreBringsNothingWipedBack);
        RunCheck(nameof(CheckSleepIsAnsweredDuringAWrite), CheckSleepIsAnsweredDuringAWrite);
        RunCheck(nameof(CheckWaitingSavesAreToldTheOutcome), CheckWaitingSavesAreToldTheOutcome);
        RunCheck(nameof(CheckExportWaitsInTheBackground), CheckExportWaitsInTheBackground);
    }

    // ------------------------------------------------------------------ a vault under the temporary name only

    /// <summary>Makes the vault that a first setup cut short leaves: whole, and under its temporary name only.</summary>
    private static byte[] LeaveVaultWithoutItsName(string path, bool wipes = false)
    {
        CreateKeptVault(path, wipes);
        File.Delete(VaultStore.RecoveryPath(path));
        File.Move(path, path + ".tmp");
        return File.ReadAllBytes(path + ".tmp");
    }

    private static void CheckRestoreKeepsAVaultWithoutItsName() => WithOwnSettings((_, _, root) =>
    {
        var failed = new List<string>();
        string backup = Path.Combine(root, "backup.dat"), damaged = Path.Combine(root, "damaged.dat");
        CreateKeptVault(backup, wipes: false);
        File.WriteAllBytes(damaged, new byte[1000]);
        foreach (string kind in new[] { "good", "damaged", "gone", "held", "the earlier vault held", "the write fails" })
        {
            string path = AppServices.Instance.VaultPath = Path.Combine(Directory.CreateDirectory(Path.Combine(root, kind)).FullName, "wallets.dat");
            byte[] earlier = LeaveVaultWithoutItsName(path);
            AppServices.PrepareDataFolder(Path.GetDirectoryName(path)!, path); // a start leaves it as it is
            var shell = new MainWindowViewModel(new CreateWalletViewModel());
            shell.OpenSettingsCommand.Execute(null); // no vault, so no password is asked for
            if (shell.Current is not SettingsViewModel settings || !File.Exists(path + ".tmp"))
            {
                failed.Add($"{kind}: on {shell.Current.GetType().Name}, still there={File.Exists(path + ".tmp")}");
                continue;
            }

            string source = kind switch { "damaged" => damaged, "gone" => Path.Combine(root, "removed.dat"), _ => backup };
            settings.RestorePickHandler = () =>
            {
                if (kind == "the write fails")
                {
                    Directory.CreateDirectory(VaultStore.RecoveryPath(path)); // cannot be retired, so the vault is not replaced
                }

                return Task.FromResult<string?>(source);
            };
            string? hold = kind switch { "held" => backup, "the earlier vault held" => path + ".tmp", _ => null };
            using (FileStream? held = hold is null ? null : new FileStream(hold, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                Run(settings.RestoreVaultCommand.ExecuteAsync(null), 60);
            }

            if (kind == "good")
            {
                string? kept = VaultStore.KeptCopies(path).SingleOrDefault();
                if (!settings.BackupOk || kept is null || !File.ReadAllBytes(kept).SequenceEqual(earlier) || !OpensKeptVault(kept, KeptMainPw)
                    || !settings.BackupResult.Contains(Path.GetFileName(kept), StringComparison.Ordinal) || !File.ReadAllBytes(path).SequenceEqual(File.ReadAllBytes(backup)))
                {
                    failed.Add($"{kind}: kept='{kept}', '{settings.BackupResult}'");
                }

                continue;
            }

            // The restore did not happen. The earlier vault is where it was, or has its name back.
            string at = kind == "the write fails" ? path : path + ".tmp";
            if (settings.BackupOk || settings.BackupResult.Length == 0 || !File.Exists(at) || !File.ReadAllBytes(at).SequenceEqual(earlier) || settings.VaultExists != File.Exists(path))
            {
                failed.Add($"{kind}: restored={settings.BackupOk}, earlier vault whole={File.Exists(at) && File.ReadAllBytes(at).SequenceEqual(earlier)}, vault shown={settings.VaultExists}, '{settings.BackupResult}'");
            }
        }

        Expect(failed.Count == 0, "Restore beside a vault without its name ok: the vault is kept under a dated name the message gives, and stays whole when the restore fails.",
            "Restore beside a vault without its name: " + string.Join("; ", failed));
    });

    /// <summary>A destroy cut short, and a duress wipe that could not be written yet, can leave a vault under the temporary name
    /// too. The destroy ends before Settings can open, and the wipe reaches the vault before a restore keeps it.</summary>
    private static void CheckRestoreBringsNothingWipedBack() => WithOwnSettings((_, _, root) =>
    {
        string path = AppServices.Instance.VaultPath = Path.Combine(Directory.CreateDirectory(Path.Combine(root, "wipe")).FullName, "wallets.dat");
        string backup = Path.Combine(root, "backup.dat");
        CreateKeptVault(backup, wipes: false);
        CreateKeptVault(path, wipes: true);
        Directory.CreateDirectory(path + ".tmp"); // a folder here makes every write of the vault fail
        using (PinnedSecret duress = PinnedSecret.FromPassword(KeptDuressPw.ToCharArray()))
        {
            VaultStore.Load(path).OpenSession(duress)!.Dispose();
        }

        Directory.Delete(path + ".tmp");
        File.Delete(VaultStore.RecoveryPath(path));
        File.Move(path, path + ".tmp");
        bool waits = VaultStore.PendingDuressWorkForTesting(path).Wipe && OpensAsFile(path + ".tmp", KeptMainPw);
        var settings = new SettingsViewModel(null, null, passwordChecked: true) { RestorePickHandler = () => Task.FromResult<string?>(backup) };
        Run(settings.RestoreVaultCommand.ExecuteAsync(null), 60);
        string? kept = VaultStore.KeptCopies(path).SingleOrDefault();
        bool wiped = settings.BackupOk && kept is not null && !OpensKeptVault(kept, KeptMainPw) && OpensKeptVault(kept, KeptDuressPw);

        path = AppServices.Instance.VaultPath = Path.Combine(Directory.CreateDirectory(Path.Combine(root, "destroy")).FullName, "wallets.dat");
        LeaveVaultWithoutItsName(path);
        AttemptLimiter guard = AppServices.Instance.AttemptLimiter;
        guard.MarkDestroyPending();
        bool held, gone;
        try
        {
            AppServices.PrepareDataFolder(Path.GetDirectoryName(path)!, path);
            var shell = new MainWindowViewModel();
            shell.OpenSettingsCommand.Execute(null);
            held = shell.Current is UnlockViewModel { Held: true } && !shell.SettingsOpen;
            gone = PumpUntil(() => !guard.DestroyPending, 60) && Directory.GetFiles(Path.GetDirectoryName(path)!).Length == 0;
            PumpUntil(() => !shell.Destroying, 30);
        }
        finally
        {
            if (guard.DestroyPending)
            {
                guard.CompleteDestroy();
            }
        }

        Expect(waits && wiped && held && gone, "Restore and wiped vaults ok: a waiting wipe reaches a vault without its name before it is kept, and a destroy cut short ends before Settings open.",
            $"Restore and wiped vaults: waiting={waits}, the kept vault wiped={wiped} ('{settings.BackupResult}'), Settings held={held}, destroyed={gone}");
    });

    /// <summary>Returns whether <paramref name="password"/> opens the bytes at <paramref name="path"/>, whatever waits for the vault.</summary>
    private static bool OpensAsFile(string path, string password)
    {
        using PinnedSecret pw = PinnedSecret.FromPassword(password.ToCharArray());
        using OpenedSlot? opened = VaultImage.Deserialize(File.ReadAllBytes(path)).TryOpen(pw);
        return opened is not null;
    }

    // ------------------------------------------------------------------ writes that run at a sleep

    /// <summary>Lets the writes of the vault stop half way until they are released, as on a slow disk. They end by themselves after
    /// half a minute, so a caller that waits for one shows as late instead of hanging the checks.</summary>
    private sealed class SlowVaultWrites : IDisposable
    {
        private readonly ManualResetEventSlim _go = new();
        private int _begun;
        private volatile bool _gaveUp;

        public SlowVaultWrites() => AtomicReplace.FaultAfterBackupForTesting.Value = (_, _, _) =>
        {
            Interlocked.Increment(ref _begun);
            if (!_go.Wait(TimeSpan.FromSeconds(30)))
            {
                _gaveUp = true;
            }
        };

        /// <summary>Gets whether a write runs and nothing has waited for it so far.</summary>
        public bool StillRuns => Volatile.Read(ref _begun) > 0 && !_gaveUp && !_go.IsSet;

        public bool Begins() => SpinWait.SpinUntil(() => Volatile.Read(ref _begun) > 0, TimeSpan.FromSeconds(30));

        public void Release() => _go.Set();

        public void Dispose()
        {
            _go.Set();
            AtomicReplace.FaultAfterBackupForTesting.Value = null;
        }
    }

    private static string NameOnDisk(string path)
    {
        using OpenVault again = LeftSession(path);
        return again.Profile.Wallets[0].Name;
    }

    private static void CheckSleepIsAnsweredDuringAWrite()
    {
        var failed = new List<string>();
        foreach (bool earlierSave in new[] { true, false })
        {
            string path = LeftVault(LeftSeed(), LeftKey());
            OpenVault session = LeftSession(path);
            var profile = new ProfileViewModel(session);
            var shell = new MainWindowViewModel(new UnlockViewModel());
            shell.AttachProfile(profile);
            Run(profile.SaveAsync(), 60); // what the opening asked to save is written
            string[] held = [session.Profile.Wallets[0].Mnemonic, session.Profile.Wallets[0].EphemeralWalletPassword];
            using (var slow = new SlowVaultWrites())
            {
                Task<string?> earlier = Task.FromResult<string?>(null);
                if (earlierSave)
                {
                    earlier = profile.SaveAsync();
                    slow.Begins();
                }

                session.Profile.Wallets[0].Name = "before sleep";
                shell.LockForSleep();
                bool first = slow.Begins() && slow.StillRuns;
                shell.LockForSleep(); // told twice, by the window message and the registration

                // Six more, without the collection of memory that follows in the shell, show whether each waits a second of its own.
                var repeats = System.Diagnostics.Stopwatch.StartNew();
                for (int i = 0; i < 6; i++)
                {
                    profile.StopForSleep();
                }

                bool second = slow.StillRuns && repeats.Elapsed < TimeSpan.FromSeconds(4);
                Pump(500); // the rest of the lock comes to the closing of the session
                shell.LockForSleep(); // another sleep
                bool third = slow.StillRuns;
                bool keptMeanwhile = !Closed(session) && !Overwritten(held);
                slow.Release();
                Run(earlier, 60);
                bool closed = PumpUntil(() => Closed(session) && Overwritten(held), 60);
                Run(profile.LockAsync(), 60);
                string onDisk = closed ? NameOnDisk(path) : "not closed";
                if (!first || !second || !third || !keptMeanwhile || !closed || onDisk != "before sleep")
                {
                    failed.Add($"earlier save={earlierSave}: answered in time={first}/{second}/{third}, secrets whole while the write runs={keptMeanwhile}, closed after it={closed}, on disk '{onDisk}'");
                }
            }

            Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        }

        Expect(failed.Count == 0, "Sleep during a write ok: it is answered while the write still runs, however often it is told, and the key and the secrets go when the write ends, with the last change on disk.",
            "Sleep during a write: " + string.Join("; ", failed));
    }

    /// <summary>A save whose turn comes after the session closed reports success only when a write that reached the disk carried its
    /// change.</summary>
    private static void CheckWaitingSavesAreToldTheOutcome()
    {
        var failed = new List<string>();
        foreach (string how in new[] { "sleep", "sleep, the write fails", "sleep, the write is slow", "lock, then sleep", "lock" })
        {
            string path = LeftVault(LeftSeed(), LeftKey());
            OpenVault session = LeftSession(path);
            var profile = new ProfileViewModel(session);
            var shell = new MainWindowViewModel(new UnlockViewModel());
            shell.AttachProfile(profile);
            Run(profile.SaveAsync(), 60);
            Task<string?> first, renamed;
            Task? locking = null;
            if (how == "lock")
            {
                // The save before it takes its snapshot after the change was made, and the lock closes the session next.
                using var slow = new SlowVaultWrites();
                first = profile.SaveAsync();
                slow.Begins();
                Task<string?> before = profile.SaveAsync();
                locking = profile.LockAsync();
                Pump(1000);
                renamed = profile.RenameAsync(session.Profile.Wallets[0].Id, "renamed");
                slow.Release();
                Run(before, 60);
            }
            else
            {
                first = profile.SaveAsync();
                renamed = profile.RenameAsync(session.Profile.Wallets[0].Id, "renamed"); // waits, since this thread runs no continuation
                SpinWait.SpinUntil(() => SessionNumber(session, "_lastWritten") == SessionNumber(session, "_lastSnapshot"), TimeSpan.FromSeconds(30)); // the first one is on disk
                switch (how)
                {
                    case "sleep, the write fails":
                        Directory.CreateDirectory(path + ".tmp"); // blocks every write
                        shell.LockForSleep();
                        shell.LockForSleep();
                        Directory.Delete(path + ".tmp");
                        break;
                    case "sleep, the write is slow":
                        using (var slow = new SlowVaultWrites())
                        {
                            shell.LockForSleep();
                            Pump(300);
                            if (renamed.IsCompleted)
                            {
                                failed.Add(how + ": told before the write ended");
                            }
                        }

                        break;
                    case "lock, then sleep":
                        session.Dispose(); // the end of a lock
                        shell.LockForSleep();
                        break;
                    default:
                        shell.LockForSleep();
                        shell.LockForSleep();
                        break;
                }
            }

            Run(first, 60);
            Run(renamed, 60);
            Run(locking ?? profile.LockAsync(), 60);
            PumpUntil(() => Closed(session), 60);
            string onDisk = NameOnDisk(path);
            bool written = onDisk == "renamed", expected = how is not ("sleep, the write fails" or "lock, then sleep");
            if (written != expected || (renamed.Result is null) != written)
            {
                failed.Add($"{how}: told '{renamed.Result ?? "saved"}', on disk '{onDisk}'");
            }

            Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        }

        Expect(failed.Count == 0, "Saves waiting at a lock or a sleep ok: each is told whether its change is on disk.",
            "Saves waiting at a lock or a sleep: " + string.Join("; ", failed));
    }

    /// <summary>An export of the vault waits for a save that is running. It does so in the background, so the screen, and with it the
    /// message of a sleep, goes on meanwhile.</summary>
    private static void CheckExportWaitsInTheBackground() => WithOwnSettings((_, _, root) =>
    {
        string path = LeftVault(LeftSeed(), LeftKey()), copy = Path.Combine(root, "exported.dat");
        AppServices.Instance.VaultPath = path;
        var profile = new ProfileViewModel(LeftSession(path));
        Run(profile.SaveAsync(), 60);
        var settings = new SettingsViewModel(null, null, passwordChecked: true) { ExportPickHandler = _ => Task.FromResult<string?>(copy) };
        bool wentOn;
        Task saving, exporting;
        using (var slow = new SlowVaultWrites())
        {
            saving = profile.SaveAsync();
            slow.Begins();
            exporting = settings.ExportVaultCommand.ExecuteAsync(null);
            Pump(300);
            wentOn = slow.StillRuns && !exporting.IsCompleted;
        }

        Run(saving, 60);
        Run(exporting, 60);
        Run(profile.LockAsync(), 60);
        Expect(wentOn && settings.BackupOk && OpensAsFile(copy, LeftPassword), "Export during a save ok: the screen goes on while the export waits, and the copy is whole.",
            $"Export during a save: the screen went on={wentOn}, exported={settings.BackupOk}, '{settings.BackupResult}'");
        Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
    });

    private static long SessionNumber(OpenVault session, string field) =>
        (long)typeof(OpenVault).GetField(field, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(session)!;
}
