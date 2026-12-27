using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks wrong passwords. The wait and the tries left on the lock screen and the Settings gate share one count,
/// alongside the Wrong passwords card and the slower re-asks inside an open profile.</summary>
internal static partial class Program
{
    /// <summary>Provides a wall clock that moves only when a check moves it.</summary>
    private sealed class CheckClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2030, 3, 14, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;
    }

    /// <summary>Builds a guard of its own (a throwaway attempts.json and a stopped clock) after <paramref name="failures"/>
    /// wrong passwords, for the renders of the screens.</summary>
    private static AttemptLimiter GuardAfter(int failures, Slowdown slowdown, int destroyAfter = 0)
    {
        string dir = Directory.CreateTempSubdirectory("xrt-lockout-").FullName;
        var guard = new AttemptLimiter(Path.Combine(dir, "attempts.json"), new CheckClock());
        guard.ConfigureNowForTesting(Slowdown.Off, destroyAfter); // the failures are recorded with no waits between them
        for (int i = 0; i < failures; i++)
        {
            using PinnedSecret pw = PinnedSecret.FromPassword(("shot-" + i).ToCharArray());
            guard.Begin(pw).Attempt!.Failed();
        }

        guard.ConfigureNowForTesting(slowdown, destroyAfter);
        return guard;
    }

    private static ViewModelBase UnlockWaiting() =>
        new UnlockViewModel(guard: GuardAfter(4, Slowdown.Standard)) { Error = "Wrong password." };

    private static ViewModelBase GateWaiting() =>
        new SettingsGateViewModel(AppServices.Instance.VaultPath, guard: GuardAfter(4, Slowdown.Strict)) { Error = "Wrong password." };

    private static void CheckVaultRecovery(string outDir)
    {
        AppServices app = AppServices.Instance;
        string saved = app.VaultPath;
        string root = Directory.CreateTempSubdirectory("xrypt-recovery-check-").FullName;
        Window? window = null;
        OpenVault? opened = null;
        try
        {
            string path = app.VaultPath = Path.Combine(root, "wallets.dat");
            var guard = new AttemptLimiter(Path.Combine(root, "attempts.json"));
            guard.Configure(Slowdown.Standard, 10);
            const string password = "sample recovery password";
            using var main = PinnedSecret.FromPassword(password.ToCharArray());
            var vault = VaultStore.Create(path, main, new WalletCredentials { Mnemonic = "sample" },
                argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
            vault.Unlock(main);
            byte[] damaged = File.ReadAllBytes(path);
            damaged[20] ^= 1;
            File.WriteAllBytes(path, damaged);

            var vm = new UnlockViewModel(guard: guard);
            vm.Unlocked += session => opened = session;
            window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 1080, Height = 760 };
            window.Show();
            Settle();
            vm.Password.Set(password);
            Run(vm.UnlockCommand.ExecuteAsync(null), 60);
            Settle();
            bool offered = vm.CanRecover && guard.Failures == 0 && !guard.DestroyPending && opened is null
                           && Find<Button>(window, "Unlock.Recover").IsEffectivelyVisible;
            SaveFrame(window, outDir, "unlock-recovery");
            vm.Password.Set(password);
            Run(vm.RecoverCommand.ExecuteAsync(null), 60);
            bool recovered = opened is not null && guard.Failures == 0 && VaultStore.Load(path).CheckPassword(main);
            Expect(offered && recovered, "Damaged vault: recovery offered and unlocked with no penalty.",
                $"Vault recovery: offered={offered}, recovered={recovered}, failures={guard.Failures}");
            opened?.Dispose();
            opened = null;
            window.Close();

            // Damaged, and so is the copy: nothing here can restore it, so the message says how to reach the backups.
            byte[] whole = File.ReadAllBytes(path);
            byte[] copy = File.ReadAllBytes(VaultStore.RecoveryPath(path));
            File.WriteAllBytes(path, damaged);
            File.WriteAllBytes(VaultStore.RecoveryPath(path), damaged);
            var stuck = new UnlockViewModel(guard: guard);
            stuck.Password.Set(password);
            Run(stuck.UnlockCommand.ExecuteAsync(null), 60);
            Expect(!stuck.CanRecover && guard.Failures == 0 && stuck.Error.Contains("move wallets.dat to another folder", StringComparison.Ordinal),
                "Damaged vault without a copy ok: the lock screen says how to get to a backup.", $"Damaged vault without a copy: can recover={stuck.CanRecover}, '{stuck.Error}'");
            File.WriteAllBytes(path, whole);
            File.WriteAllBytes(VaultStore.RecoveryPath(path), copy);

            // The file is gone and its copy is not: the lock screen says so, the password restores it, and a new vault can be
            // set up instead.
            File.Delete(path);
            var missing = new UnlockViewModel(guard: guard);
            missing.Unlocked += session => opened = session;
            bool asked = false;
            missing.NewVaultRequested += () => asked = true;
            foreach (string theme in new[] { AppTheme.Light, AppTheme.Dark })
            {
                AppTheme.Apply(theme);
                window = new MainWindow { DataContext = new MainWindowViewModel(missing), Width = 1080, Height = 760 };
                window.Show();
                Settle();
                SaveFrame(window, outDir, "unlock-missing" + SuffixOf(theme));
                if (theme != AppTheme.Dark)
                {
                    window.Close();
                }
            }

            // Setting up a new vault instead can be taken back: what was typed is discarded, and the copy is still offered.
            var backShell = new MainWindowViewModel(new UnlockViewModel(guard: guard));
            backShell.ShowUnlockForCheck(guard);
            var backWindow = new MainWindow { DataContext = backShell, Width = 1080, Height = 760 };
            backWindow.Show();
            Settle();
            ((UnlockViewModel)backShell.Current).SetUpNewVaultCommand.Execute(null);
            Settle();
            var fresh = backShell.Current as CreateWalletViewModel;
            bool backOffered = fresh is { CanGoBack: true } && Find<Button>(backWindow, "Create.Back") is { IsEffectivelyVisible: true, IsEffectivelyEnabled: true };
            SaveFrame(backWindow, outDir, "create-back");
            bool wentBack = false;
            if (fresh is not null)
            {
                fresh.MainPassword.Set("typed before going back");
                fresh.Busy = true;
                fresh.BackCommand.Execute(null);
                bool stays = ReferenceEquals(backShell.Current, fresh); // a vault being written is finished first
                fresh.Busy = false;
                fresh.BackCommand.Execute(null);
                Settle();
                wentBack = stays && backShell.Current is UnlockViewModel { IsMissing: true, CanRecover: true } && fresh.MainPassword.IsEmpty
                           && Find<Button>(backWindow, "Unlock.Recover").IsEffectivelyVisible && !File.Exists(path) && File.Exists(VaultStore.RecoveryPath(path));
            }

            backWindow.Close();
            app.VaultPath = Path.Combine(root, "first-run", "wallets.dat"); // no vault and no copy of one
            var firstShell = new MainWindowViewModel(new StartupViewModel(preview: true));
            var firstRun = new MainWindow { DataContext = firstShell, Width = 1080, Height = 760 };
            firstRun.Show();
            firstShell.OpenSettingsCommand.Execute(null);
            ((SettingsViewModel)firstShell.Current).CloseCommand.Execute(null); // the shell builds the create screen, as after the splash
            Settle();
            bool noBackOnFirstRun = firstShell.Current is CreateWalletViewModel { CanGoBack: false } && !Find<Button>(firstRun, "Create.Back").IsEffectivelyVisible;
            firstRun.Close();
            firstShell.Current = new NothingShown();
            firstShell.CloseIdleLockedSettings(); // one turn off the create screen ends its idle watch
            app.VaultPath = path;
            Expect(backOffered && wentBack && noBackOnFirstRun, "New vault instead ok: Back returns to the lock screen, which still offers the copy, and a first run has no Back.",
                $"New vault instead: back offered={backOffered}, went back={wentBack}, none on a first run={noBackOnFirstRun}");

            bool shown = missing.IsMissing && Find<Button>(window, "Unlock.Recover").IsEffectivelyVisible && Find<Button>(window, "Unlock.NewVault").IsEffectivelyVisible
                         && missing.RecoverText.StartsWith("Your vault file is missing", StringComparison.Ordinal);
            missing.SetUpNewVaultCommand.Execute(null);
            missing.Password.Set("not the password");
            Run(missing.UnlockCommand.ExecuteAsync(null), 60);
            bool wrongCounts = opened is null && guard.Failures == 1 && missing.IsMissing && !File.Exists(path);
            missing.Password.Set(password);
            Run(missing.UnlockCommand.ExecuteAsync(null), 60); // Enter in the password box does the same as the button
            bool restored = opened is not null && File.Exists(path) && guard.Failures == 1 && VaultStore.Load(path).CheckPassword(main);
            Expect(shown && asked && wrongCounts && restored, "Missing vault ok: the lock screen offers its copy, a wrong password counts, and the right one restores it.",
                $"Missing vault: shown={shown} ('{missing.RecoverText}'), new vault offered={asked}, a wrong password counts={wrongCounts}, restored={restored} ('{missing.Error}', {guard.Failures} failures)");
        }
        finally
        {
            app.VaultPath = saved;
            AppTheme.Apply(AppTheme.Dark);
            opened?.Dispose();
            window?.Close();
            Directory.Delete(root, recursive: true);
        }
    }

    private static void CheckWrongPasswords()
    {
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-lockout-check";
        bool hadVault = File.Exists(vaultPath);
        AttemptLimiter app = AppServices.Instance.AttemptLimiter;
        Window? window = null;
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            static WalletCredentials Secrets(string words) => new()
            {
                Network = MoneroNetwork.Stagenet,
                Mnemonic = words,
                RestoreHeight = 1,
                DaemonAddress = "http://127.0.0.1:38081",
                EphemeralWalletPassword = "secret",
            };
            using (PinnedSecret main = PinnedSecret.FromPassword("main-password-123".ToCharArray()))
            using (PinnedSecret duress = PinnedSecret.FromPassword("duress-password-456".ToCharArray()))
            {
                VaultStore.Create(vaultPath, main, Secrets("real"), duress, Secrets("decoy"), new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            // The lock screen gives three free tries, then the wait turns the field and the button off and says nothing about it.
            var clock = new CheckClock();
            var guard = new AttemptLimiter(Path.Combine(Directory.CreateTempSubdirectory("xrt-lockout-").FullName, "attempts.json"), clock);
            guard.ConfigureNowForTesting(Slowdown.Standard, 5); // the wrong passwords below count toward the destroy
            var unlock = new UnlockViewModel(guard: guard);
            OpenVault? opened = null;
            unlock.Unlocked += s => opened = s;
            window = new MainWindow { DataContext = new MainWindowViewModel(unlock), Width = 1080, Height = 760 };
            window.Show();
            Settle();
            void Type(string password)
            {
                unlock.Password.Set(password);
                Run(unlock.UnlockCommand.ExecuteAsync(null), 60);
                Settle();
            }

            Type("wrong-1");
            Type("wrong-1"); // the lock screen keeps nothing of a refused password, so a repeat counts again
            bool freeTries = unlock.Error == "Wrong password." && !unlock.IsWaiting && unlock.CanType && guard.Failures == 2;
            bool repeatCounts = guard.Failures == 2;
            Type("wrong-3");
            SecretTextBox box = Find<SecretTextBox>(window, "Unlock.Password");
            bool Says(string words) => window.GetVisualDescendants().OfType<TextBlock>()
                .Any(t => t.IsEffectivelyVisible && (t.Text ?? string.Empty).Contains(words, StringComparison.OrdinalIgnoreCase));
            bool silent = !Says("try again") && !Says("tries left") && !Says("too many") && !Says("destroy");
            bool waits = unlock.Error == "Wrong password." && unlock.IsWaiting && !unlock.CanType
                         && !box.IsEnabled && !Find<Button>(window, "Unlock.Submit").IsEnabled && silent;
            unlock.Password.Set("typed-anyway");
            Run(unlock.UnlockCommand.ExecuteAsync(null)); // Enter during the wait checks and counts nothing
            bool refusedDuringWait = guard.Failures == 3;
            unlock.Password.Clear();
            clock.Now += TimeSpan.FromSeconds(2);
            unlock.RefreshGuard();
            Settle();
            bool stillWaits = unlock.IsWaiting && !box.IsEnabled && !Says("try again");
            clock.Now += TimeSpan.FromSeconds(3);
            unlock.RefreshGuard();
            Settle();
            bool backAndFocused = !unlock.IsWaiting && unlock.CanType && box.IsEnabled
                                  && ReferenceEquals(window.FocusManager?.GetFocusedElement(), box);

            // The Settings gate counts with the lock screen in its own words, and an error that is not a wrong password does not count.
            var gate = new SettingsGateViewModel(vaultPath, guard: guard);
            gate.Password.Set("wrong-4");
            Run(gate.OpenCommand.ExecuteAsync(null), 60);
            bool gateCounts = gate.Error == "Wrong password." && gate.IsWaiting && !gate.CanType && guard.Failures == 4;
            clock.Now += TimeSpan.FromSeconds(10);
            var noVault = new SettingsGateViewModel(Path.Combine(Path.GetTempPath(), "no-vault-for-lockout.dat"), guard: guard);
            noVault.Password.Set("wrong-5");
            Run(noVault.OpenCommand.ExecuteAsync(null));
            bool errorUncounted = noVault.Error.StartsWith("The password could not be checked", StringComparison.Ordinal) && guard.Failures == 4 && !noVault.IsWaiting;

            // A count that cannot be written blocks every check, and both screens say so plainly.
            string blockedDir = Directory.CreateTempSubdirectory("xrt-lockout-").FullName;
            Directory.CreateDirectory(Path.Combine(blockedDir, "attempts.json.tmp"));
            var blockedGuard = new AttemptLimiter(Path.Combine(blockedDir, "attempts.json"), clock);
            var blockedUnlock = new UnlockViewModel(guard: blockedGuard);
            blockedUnlock.Password.Set("main-password-123");
            Run(blockedUnlock.UnlockCommand.ExecuteAsync(null), 60);
            var blockedGate = new SettingsGateViewModel(vaultPath, guard: blockedGuard);
            blockedGate.Password.Set("main-password-123");
            Run(blockedGate.OpenCommand.ExecuteAsync(null), 60);
            bool plainWhenUnsaved = blockedUnlock.Error == "The vault could not be opened." && opened is null
                                    && blockedGate.Error == "The vault could not be opened." && blockedGuard.Failures == 0;
            Expect(plainWhenUnsaved,
                "Wrong passwords ok: a count that cannot be saved refuses the check, in plain words on the lock screen and the gate.",
                $"Wrong passwords, count unsaved: '{blockedUnlock.Error}' / '{blockedGate.Error}', opened={opened is not null}, failures={blockedGuard.Failures}");

            // With auto-destroy on and one try left before it, nothing on the screen says so.
            guard.ConfigureNowForTesting(Slowdown.Off, 5);
            unlock.RefreshGuard();
            Settle();
            bool noCountShown = silent && guard.TriesLeft() == 1 && !Says("tries left") && !Says("destroy");
            Type("wrong-5"); // reaches the count; with no destroy wired here it is a wrong password like any other
            bool dueIsWrongForNow = unlock.Error == "Wrong password." && opened is null && File.Exists(vaultPath) && !Says("destroy");

            // The right password opens the vault and leaves the count as it was, since the count fades with time instead.
            Type("duress-password-456");
            bool rightKeeps = opened is not null && guard.Failures == 5;
            opened?.Dispose();

            Expect(freeTries && repeatCounts && waits && refusedDuringWait && stillWaits && backAndFocused && gateCounts && errorUncounted
                   && noCountShown && dueIsWrongForNow && rightKeeps,
                "Wrong passwords ok: 3 free tries, a repeat counts again, then a silent wait turns the field and button off and returns the focus; the gate shares the count in its own words; an error does not count; no count or destroy is ever shown.",
                $"Wrong passwords: free={freeTries}, repeat counts={repeatCounts}, waits={waits} ('{unlock.Error}'), refused during wait={refusedDuringWait}, still waits={stillWaits}, " +
                $"back and focused={backAndFocused}, gate counts={gateCounts} ('{gate.Error}' {guard.Failures}), error uncounted={errorUncounted} ('{noVault.Error}'), " +
                $"no count shown={noCountShown}, due is wrong for now={dueIsWrongForNow}, right keeps the count={rightKeeps} ({guard.Failures})");
            window.Close();
            window = null;

            // The card in Settings says of a repeated password what the lock screen did with it above.
            window = ShowSettings(new SettingsViewModel { Section = SettingsSection.Security });
            string repeated = window.GetVisualDescendants().OfType<Xrypt.App.Controls.HelpNote>().Single(n => n.InfoId == "Settings.Lockout.Slowdown.Info").Detail ?? string.Empty;
            Expect(repeatCounts && repeated.Contains("the same incorrect password typed again counts again", StringComparison.Ordinal) && !repeated.Contains("counts once", StringComparison.Ordinal),
                "Wrong passwords card ok: its note says that the same password typed again counts again, as the lock screen does.",
                $"Wrong passwords card: a repeat counts={repeatCounts}, the note says '{repeated}'");
            window.Close();
            window = null;

            // Inside an open profile, re-asks slow down like the lock screen and leave the count of the app untouched.
            app.Configure(Slowdown.Standard, 5);
            int appBefore = app.Failures;
            using (PinnedSecret main = PinnedSecret.FromPassword("main-password-123".ToCharArray()))
            using (OpenVault session = VaultStore.Load(vaultPath).OpenSession(main)!)
            {
                var profile = new ProfileViewModel(session);
                PasswordCheck last = default;
                for (int i = 0; i < 3; i++)
                {
                    Task<PasswordCheck> check = profile.CheckPasswordAsync(("in-session-" + i).ToCharArray());
                    Run(check, 60);
                    last = check.Result;
                }

                string third = WrongPasswords.Refusal("Wrong password.", last);
                Task<PasswordCheck> fourth = profile.CheckPasswordAsync("in-session-3".ToCharArray());
                Run(fourth);
                string waiting = WrongPasswords.Refusal("Wrong password.", fourth.Result);
                bool sessionSlows = last.Verdict == CheckVerdict.Wrong && third == "Wrong password. You can try again in 5 s."
                                    && fourth.Result.Verdict == CheckVerdict.Waiting && waiting.StartsWith("Too many wrong passwords in a row. You can try again in ", StringComparison.Ordinal);
                // The count of the lock screen fades by one every DecayStep, and a step can fall between the two reads, so
                // the check is that these re-asks did not raise it, not that it stayed equal.
                int appAfter = app.Failures;
                bool appUntouched = appAfter <= appBefore;
                Expect(sessionSlows && appUntouched,
                    "Re-asks in an open profile ok: wrong ones wait as on the lock screen, never count toward a destroy, and leave the count of the lock screen alone.",
                    $"Re-asks in an open profile: slows={sessionSlows} ('{third}', '{waiting}'), app count not raised={appUntouched} ({appBefore} -> {appAfter})");
                Run(profile.LockAsync()); // left open, its idle lock would clear the fields of a later check
            }

            // The choices on the card wait for Save and go to attempts.json instead of settings.json.
            app.ConfigureNowForTesting(Slowdown.Standard, 0);
            var vm = new SettingsViewModel { Section = SettingsSection.Security };
            bool startsClean = !vm.SecurityDirty && vm.LockoutSlowdown == (int)Slowdown.Standard;
            vm.LockoutSlowdown = (int)Slowdown.Strict;
            bool dirty = vm.SecurityDirty && vm.CanSave && app.Slowdown == Slowdown.Standard;
            Run(vm.SaveCommand.ExecuteAsync(null));
            string lockoutJson = File.ReadAllText(Path.Combine(AppServices.Instance.DataDirectory, "attempts.json"));
            bool saved = app.Slowdown == Slowdown.Strict && !vm.SecurityDirty
                         && lockoutJson.Contains("\"slowdown\":\"strict\"", StringComparison.Ordinal)
                         && !File.ReadAllText(AppServices.Instance.SettingsPath).Contains("slowdown", StringComparison.OrdinalIgnoreCase);
            Expect(startsClean && dirty && saved,
                "Wrong passwords card ok: Slow down waits for Save, then goes to attempts.json instead of settings.json.",
                $"Wrong passwords card: starts clean={startsClean}, dirty={dirty}, saved={saved} ('{vm.SavedMessage}', {lockoutJson})");

            // When attempts.json cannot be written, the rest of Save still completes and the card stays unsaved.
            string lockoutTmp = Path.Combine(AppServices.Instance.DataDirectory, "attempts.json.tmp");
            bool historyBefore = AppServices.Instance.Settings.HistoryDetailed;
            int layoutEvents = 0;
            void OnLayout() => layoutEvents++;
            AppServices.Instance.HistoryLayoutChanged += OnLayout;
            try
            {
                Directory.CreateDirectory(lockoutTmp);
                vm.LockoutSlowdown = (int)Slowdown.Off;
                vm.HistoryDetailed = !historyBefore;
                Run(vm.SaveCommand.ExecuteAsync(null));
                bool restSaved = AppServices.Instance.Settings.HistoryDetailed == !historyBefore && layoutEvents == 1;
                bool cardUnsaved = vm.SavedMessage == SettingsViewModel.LockoutNotSaved && !vm.SavedMessageOk
                                   && vm.LockoutDirty && vm.SecurityDirty && app.Slowdown == Slowdown.Strict;
                Directory.Delete(lockoutTmp);
                Run(vm.SaveCommand.ExecuteAsync(null));
                bool retried = !vm.LockoutDirty && vm.SavedMessage != SettingsViewModel.LockoutNotSaved;
                Expect(restSaved && cardUnsaved && retried,
                    "Wrong passwords card ok: when attempts.json cannot be written the rest of Save completes, the card stays unsaved and says so, and a second Save writes it.",
                    $"Wrong passwords card, write failed: rest saved={restSaved} ({layoutEvents} layout events), card unsaved={cardUnsaved} ('{vm.SavedMessage}'), retried={retried}");

                // Off counts as a step down, so it waits 24 hours, the card says until when, and Cancel keeps Strict.
                bool stepDownWaits = app.Slowdown == Slowdown.Strict && app.Pending?.Slowdown == Slowdown.Off && vm.HasLockoutPending
                             && vm.LockoutPendingText.StartsWith("Slow down set to Off applies from ", StringComparison.Ordinal)
                             && vm.LockoutSlowdown == (int)Slowdown.Off;
                string pendingLine = vm.LockoutPendingText;
                vm.CancelLockoutPendingCommand.Execute(null);
                bool canceled = app.Pending is null && app.Slowdown == Slowdown.Strict && !vm.HasLockoutPending
                                 && vm.LockoutSlowdown == (int)Slowdown.Strict && !vm.LockoutDirty;
                Expect(stepDownWaits && canceled,
                    "Wrong passwords card ok: lowering the slowdown waits 24 hours, shown with its time, and Cancel keeps it as it is.",
                    $"Wrong passwords card, step down: waits={stepDownWaits} ('{pendingLine}', in force {app.Slowdown}), canceled={canceled}");
            }
            finally
            {
                AppServices.Instance.HistoryLayoutChanged -= OnLayout;
                if (Directory.Exists(lockoutTmp))
                {
                    Directory.Delete(lockoutTmp);
                }

                vm.HistoryDetailed = historyBefore;
                Run(vm.SaveCommand.ExecuteAsync(null));
            }
        }
        finally
        {
            window?.Close();
            app.ConfigureNowForTesting(Slowdown.Off, 0); // the state the remaining checks expect
            try
            {
                if (hadVault)
                {
                    File.Move(aside, vaultPath, overwrite: true);
                }
                else if (File.Exists(vaultPath))
                {
                    File.Delete(vaultPath);
                }
            }
            catch (IOException)
            {
            }
        }
    }
}
