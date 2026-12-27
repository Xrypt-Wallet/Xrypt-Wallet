using Xrypt.App.ViewModels;
using Xrypt.App;
using Xrypt.Engine.Files;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks that a due destroy cannot be bypassed. Back on the Settings gate during the check that reaches the
/// count, Settings opened from the lock screen guessing with a count of their own, a count changed after the question,
/// and the note of a waiting request on a held lock screen.</summary>
internal static partial class Program
{
    /// <summary>
    /// Checks that Back on the Settings gate is off while a password is checked and while a destroy is due. Pressed during
    /// the check that reaches the count it does nothing and the destroy runs (the gate holds, then a plain Create your
    /// vault follows). Pressed afterwards it still does nothing, so no lock screen takes passwords while the vault goes.
    /// </summary>
    private static void CheckGateBackCannotDropADestroy()
    {
        var failed = new List<string>();
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-gate-back-check";
        bool hadVault = File.Exists(vaultPath);
        AttemptLimiter app = AppServices.Instance.AttemptLimiter;
        Slowdown slowdownWas = app.Slowdown;
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            CreateCheckVault(vaultPath);
            app.VaultCreated(); // the count begins at 0
            app.ConfigureNowForTesting(Slowdown.Off, 5);
            var shell = new MainWindowViewModel(new UnlockViewModel());
            shell.OpenSettingsCommand.Execute(null);
            var gate = (SettingsGateViewModel)shell.Current;
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            string during = "not run";
            shell.Destroy = async (path, mark, complete) =>
            {
                during = $"{shell.Current.GetType().Name} held={shell.Current is SettingsGateViewModel { Held: true, CanType: false, CanGoBack: false }}";
                await release.Task; // the destroy runs while Back is pressed again further down
                await VaultEraser.DestroyAsync(path, mark, complete);
            };

            for (int i = 1; i <= 4; i++)
            {
                gate.Password.Set("gate-back-wrong-" + i);
                Run(gate.OpenCommand.ExecuteAsync(null), 60);
            }

            bool backBefore = gate.CanGoBack && gate.BackCommand.CanExecute(null);
            gate.Password.Set("gate-back-wrong-5");
            Task check = gate.OpenCommand.ExecuteAsync(null);
            bool offWhileChecking = gate.Busy && !gate.CanGoBack && !gate.BackCommand.CanExecute(null);
            gate.BackCommand.Execute(null); // a direct call presses it anyway, and nothing happens
            bool stayedOnGate = ReferenceEquals(shell.Current, gate);
            Run(check, 60);
            bool destroyStarted = WaitFor(() => during != "not run", 10);

            gate.BackCommand.Execute(null); // pressed again while the vault goes
            bool heldAfter = ReferenceEquals(shell.Current, gate) && gate is { Held: true, CanGoBack: false } && !shell.ShowsSettingsButton;
            shell.OpenSettingsCommand.Execute(null);
            bool noGate = ReferenceEquals(shell.Current, gate);
            release.SetResult();
            bool created = WaitFor(() => shell.Current is CreateWalletViewModel);
            bool gone = !File.Exists(vaultPath) && app is { DestroyAfter: 0, DestroyPending: false, Failures: 0 };
            if (!backBefore || !offWhileChecking || !stayedOnGate || !destroyStarted || during != "SettingsGateViewModel held=True"
                || !heldAfter || !noGate || !created || !gone)
            {
                failed.Add($"back on={backBefore}, off while checking={offWhileChecking}, stayed={stayedOnGate}, destroy ran={destroyStarted} ({during}), " +
                           $"held after={heldAfter}, gear refused={noGate}, Create={created} ({shell.Current.GetType().Name}), gone and reset={gone} ({app.Failures})");
            }

            EndIdleWatch(shell);
        }
        finally
        {
            app.ConfigureNowForTesting(slowdownWas, 0);
            RestoreCheckVault(vaultPath, aside, hadVault);
        }

        Expect(failed.Count == 0,
            "Gate Back ok: the button is off during a password check and while a destroy is due; pressed during the check that reaches the count, the destroy still runs behind a held gate and a plain Create follows.",
            "Gate Back: " + string.Join("; ", failed));
    }

    /// <summary>Checks that Settings opened from the lock screen, with no profile, count their password checks together
    /// with the lock screen. A wrong current password for Change password is written before the check, survives a new
    /// Settings screen and a new guard on the same file, and the one that reaches the count destroys the vault through
    /// the shell (a held lock screen, then Create).</summary>
    private static void CheckLockedSettingsCountWithTheLockScreen()
    {
        var failed = new List<string>();
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-locked-settings-check";
        bool hadVault = File.Exists(vaultPath);
        AttemptLimiter app = AppServices.Instance.AttemptLimiter;
        Slowdown slowdownWas = app.Slowdown;
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            CreateCheckVault(vaultPath);

            void WrongChange(SettingsViewModel vm, string current)
            {
                vm.CurrentPassword.Set(current);
                vm.NewPassword.Set("violet-harbor-quantum-58");
                vm.NewPasswordConfirm.Set("violet-harbor-quantum-58");
                Run(vm.ChangePasswordCommand.ExecuteAsync(null), 60);
            }

            // The count belongs to the file, so a new screen and a new guard on it continue from it.
            string state = Path.Combine(Directory.CreateTempSubdirectory("xrt-locked-settings-").FullName, "attempts.json");
            var guard = new AttemptLimiter(state);
            guard.ConfigureNowForTesting(Slowdown.Off, 5);
            var first = new SettingsViewModel(null, null, passwordChecked: true, lockedGuard: guard);
            AttemptLimiter? due = null;
            first.DestroyDue += g => due = g;
            WrongChange(first, "locked-wrong-1");
            WrongChange(first, "locked-wrong-2");
            bool counted = guard.Failures == 2 && new AttemptLimiter(state).Failures == 2 && first.ChangePasswordResult == "Wrong password.";
            var second = new SettingsViewModel(null, null, passwordChecked: true, lockedGuard: new AttemptLimiter(state));
            second.DestroyDue += g => due = g;
            WrongChange(second, "locked-wrong-3");
            WrongChange(second, "locked-wrong-4");
            bool notYet = due is null && new AttemptLimiter(state).Failures == 4;
            WrongChange(second, "locked-wrong-5");
            bool raised = due is not null && File.Exists(vaultPath); // raised, and the shell does the destroy
            if (!counted || !notYet || !raised)
            {
                failed.Add($"persisted: counted={counted} ({guard.Failures}, '{first.ChangePasswordResult}'), four kept it={notYet}, fifth raised DestroyDue={raised}");
            }

            // Through the shell with the guard of the app, first the gate with the right password, then Settings and wrong guesses.
            app.VaultCreated();
            app.ConfigureNowForTesting(Slowdown.Off, 5);
            var shell = new MainWindowViewModel(new UnlockViewModel());
            shell.OpenSettingsCommand.Execute(null);
            var gate = (SettingsGateViewModel)shell.Current;
            gate.Password.Set("duress-password-456");
            Run(gate.OpenCommand.ExecuteAsync(null), 60);
            var settings = shell.Current as SettingsViewModel;
            string during = "not run";
            shell.Destroy = async (path, mark, complete) =>
            {
                during = $"{shell.Current.GetType().Name} held={shell.Current is UnlockViewModel { Held: true, CanType: false }}, settings open={shell.SettingsOpen}";
                await VaultEraser.DestroyAsync(path, mark, complete);
            };
            for (int i = 1; i <= 5 && settings is not null && ReferenceEquals(shell.Current, settings); i++)
            {
                WrongChange(settings, "shell-locked-wrong-" + i);
            }

            bool created = WaitFor(() => shell.Current is CreateWalletViewModel);
            if (settings is null || !created || during != "UnlockViewModel held=True, settings open=False" || File.Exists(vaultPath)
                || app.DestroyPending || app.Failures != 0)
            {
                failed.Add($"shell: Settings={settings is not null}, Create={created} ({shell.Current.GetType().Name}), during the destroy {during}, vault there={File.Exists(vaultPath)}");
            }

            EndIdleWatch(shell);
        }
        finally
        {
            app.ConfigureNowForTesting(slowdownWas, 0);
            RestoreCheckVault(vaultPath, aside, hadVault);
        }

        Expect(failed.Count == 0,
            "Locked Settings ok: Change password there counts with the guard of the lock screen, written and kept across screens, and the fifth wrong one destroys the vault through a held lock screen.",
            "Locked Settings: " + string.Join("; ", failed));
    }

    /// <summary>Checks a count changed after the question. Auto-destroy is turned on for 20 and the box set to 37 before
    /// Save, so Save asks again with 37; Cancel there switches it off and saves nothing; turned on again and changed to
    /// 42, Save asks with 42 and saves it.</summary>
    private static void CheckDestroyCountAskedAgainWhenChanged()
    {
        var failed = new List<string>();
        AttemptLimiter app = AppServices.Instance.AttemptLimiter;
        Slowdown slowdownWas = app.Slowdown;
        try
        {
            app.ConfigureNowForTesting(Slowdown.Standard, 0);
            var vm = new SettingsViewModel { Section = SettingsSection.Security };
            vm.LockoutDestroyOn = true;
            bool asked20 = vm.DestroyConfirm is { IsOpen: true, DestroyAfter: 20 };
            vm.DestroyConfirm.TurnOnCommand.Execute(null);
            Settle();
            vm.LockoutDestroyCount = 37;

            Task save = vm.SaveCommand.ExecuteAsync(null);
            Settle();
            bool asked37 = vm.DestroyConfirm is { IsOpen: true, DestroyAfter: 37 } && app.DestroyAfter == 0;
            vm.DestroyConfirm.CancelCommand.Execute(null);
            Run(save);
            bool canceled = !vm.LockoutDestroyOn && app.DestroyAfter == 0 && vm.SavedMessage == "Automatic destroy stayed off. No change was saved.";

            vm.LockoutDestroyOn = true;
            vm.DestroyConfirm.TurnOnCommand.Execute(null);
            Settle();
            // Switched on again, the box keeps 37 and the question names 37; a count changed after that is asked again.
            vm.LockoutDestroyCount = 42;
            save = vm.SaveCommand.ExecuteAsync(null);
            Settle();
            bool askedAgain = vm.DestroyConfirm is { IsOpen: true, DestroyAfter: 42 };
            vm.DestroyConfirm.TurnOnCommand.Execute(null);
            Run(save);
            bool saved37 = app.DestroyAfter == 42 && !vm.LockoutDirty;
            if (!asked20 || !asked37 || !canceled || !askedAgain || !saved37)
            {
                failed.Add($"asked 20={asked20}, asked 37 at Save={asked37}, Cancel saved nothing={canceled} ('{vm.SavedMessage}'), asked again={askedAgain}, saved 37={saved37} ({app.DestroyAfter})");
            }
        }
        finally
        {
            app.ConfigureNowForTesting(slowdownWas, 0);
        }

        Expect(failed.Count == 0,
            "Destroy count ok: a count changed after the question is asked again at Save with the count that is saved; Cancel saves nothing.",
            "Destroy count: " + string.Join("; ", failed));
    }

    /// <summary>Checks that a held lock screen (a destroy due or running) hides the note of a payment request waiting for
    /// an unlock that will not come.</summary>
    private static void CheckHeldLockScreenHidesTheWaitingRequest()
    {
        var unlock = new UnlockViewModel { PendingRequestNote = "A payment request is waiting." };
        bool shown = unlock.HasPendingRequest;
        unlock.Held = true;
        bool hidden = !unlock.HasPendingRequest;
        Expect(shown && hidden,
            "Held lock screen ok: the note of the waiting payment request is hidden while the screen is held.",
            $"Held lock screen: note shown before={shown}, hidden while held={hidden}");
    }
}
