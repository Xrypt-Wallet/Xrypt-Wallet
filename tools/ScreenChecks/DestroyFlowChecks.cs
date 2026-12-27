using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks auto-destroy at work. The switch on the Wrong passwords card, the wrong password that reaches the count
/// (on the lock screen and the Settings gate) ending silently on a plain Create your vault, and a vault file in use
/// (held, retried, failing closed).</summary>
internal static partial class Program
{
    /// <summary>Checks the destroy switch on the Wrong passwords card. Switching it on asks, with the suggested count of
    /// 20; Esc there switches it back off and leaves Settings open; Turn on keeps it on and shows the count box; Save then
    /// takes a password of the vault; switching it off asks nothing. Renders the card with it on in both themes.</summary>
    private static void CheckDestroyControls(string outDir)
    {
        var failed = new List<string>();
        try
        {
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                string name = "settings-lockout-destroy-" + theme.ToLowerInvariant();
                var vm = new SettingsViewModel { Section = SettingsSection.Security };
                var shell = new MainWindowViewModel(vm);
                var window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
                window.Show();
                Settle();
                try
                {
                    var toggle = Find<ToggleSwitch>(window, "Settings.Lockout.DestroyToggle");
                    if (vm.LockoutDestroyOn || toggle.IsChecked == true || Find<NumericUpDown>(window, "Settings.Lockout.DestroyCount").IsEffectivelyVisible)
                    {
                        failed.Add($"{name}: on before it was switched on");
                    }

                    vm.LockoutDestroyOn = true;
                    Settle();
                    if (!vm.DestroyConfirm.IsOpen || vm.DestroyConfirm.DestroyAfter != 20 || vm.LockoutDestroyCount != 20)
                    {
                        failed.Add($"{name}: switching on did not ask with 20 (asked={vm.DestroyConfirm.IsOpen}, {vm.DestroyConfirm.DestroyAfter}, box {vm.LockoutDestroyCount})");
                    }

                    Press(window, PhysicalKey.Escape);
                    Settle();
                    if (vm.LockoutDestroyOn || vm.DestroyConfirm.IsOpen || !ReferenceEquals(shell.Current, vm) || vm.LockoutDirty)
                    {
                        failed.Add($"{name}: Esc on the question left it on={vm.LockoutDestroyOn}, asking={vm.DestroyConfirm.IsOpen}, Settings open={ReferenceEquals(shell.Current, vm)}");
                    }

                    vm.LockoutDestroyOn = true;
                    Settle();
                    Invoke(Find<Button>(window, "Settings.Lockout.DestroyConfirm.TurnOn"));
                    Settle();
                    if (!vm.LockoutDestroyOn || vm.LockoutDestroyAfter != 20 || !vm.LockoutDirty || !vm.CanSave
                        || !Find<NumericUpDown>(window, "Settings.Lockout.DestroyCount").IsEffectivelyVisible)
                    {
                        failed.Add($"{name}: Turn on did not keep it on with its count (on={vm.LockoutDestroyOn}, after={vm.LockoutDestroyAfter}, dirty={vm.LockoutDirty})");
                    }

                    bool hadVault = vm.VaultExists;
                    vm.VaultExists = true; // the same as with a vault on this computer
                    bool asksPassword = vm.SaveNeedsPassword
                                        && vm.ConfirmReason.StartsWith("Changing when the vault gets destroyed needs", StringComparison.Ordinal);
                    vm.LockoutDestroyCount = 37;
                    bool countCounts = vm.LockoutDestroyAfter == 37 && vm.SaveNeedsPassword && !vm.DestroyConfirm.IsOpen;
                    vm.LockoutDestroyCount = 20;
                    vm.VaultExists = hadVault;
                    if (!asksPassword || !countCounts)
                    {
                        failed.Add($"{name}: Save asks for the password={asksPassword} ('{vm.ConfirmReason}'), another count too={countCounts}");
                    }

                    ScrollToNamed(window, "Settings.LockoutCard", above: 40);
                    Settle();
                    SaveFrame(window, outDir, name);
                    CheckAccessibleNames(name, window);

                    vm.LockoutDestroyOn = false;
                    Settle();
                    if (vm.DestroyConfirm.IsOpen || vm.LockoutDestroyAfter != 0 || vm.LockoutDirty)
                    {
                        failed.Add($"{name}: switching off asked, or left a change (asking={vm.DestroyConfirm.IsOpen}, dirty={vm.LockoutDirty})");
                    }
                }
                finally
                {
                    window.Close();
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0,
            "Destroy controls ok: switching on asks with 20, Esc switches it off and Settings stay, Turn on shows the count and Save takes a password, and switching off asks nothing, in both themes.",
            "Destroy controls: " + string.Join("; ", failed));
    }

    private static WalletCredentials DestroyCheckSecrets(string words) => new()
    {
        Network = MoneroNetwork.Stagenet,
        Mnemonic = words,
        RestoreHeight = 1,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = "secret",
    };

    /// <summary>Creates a real vault at <paramref name="vaultPath"/>, inside the throwaway profile.</summary>
    private static void CreateCheckVault(string vaultPath)
    {
        using PinnedSecret main = PinnedSecret.FromPassword("main-password-123".ToCharArray());
        using PinnedSecret duress = PinnedSecret.FromPassword("duress-password-456".ToCharArray());
        VaultStore.Create(vaultPath, main, DestroyCheckSecrets("real"), duress, DestroyCheckSecrets("decoy"), new VaultCipher.Argon2Parameters(19_456, 2, 1));
    }

    /// <summary>Runs the work of the UI thread until <paramref name="done"/> holds or the time runs out.</summary>
    private static bool WaitFor(Func<bool> done, int seconds = 30)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (!done() && sw.Elapsed < TimeSpan.FromSeconds(seconds))
        {
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
            Thread.Sleep(10);
        }

        return done();
    }

    /// <summary>
    /// Checks that the wrong password that reaches the count is silent, on the lock screen and on the Settings gate.
    /// The screen says what any wrong password says, with its box off and no Settings button while the vault and its
    /// copies go, and then shows a plain Create your vault with nothing about what happened; the count and the setting
    /// are reset. The check uses a real vault in the throwaway profile (one already there is set aside and restored);
    /// the lock screen counts with a guard of its own and the gate with the guard of the app, restored afterwards.
    /// </summary>
    private static void CheckDestroyFromTheLockScreen(string outDir)
    {
        var failed = new List<string>();
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-destroy-check";
        bool hadVault = File.Exists(vaultPath);
        AttemptLimiter app = AppServices.Instance.AttemptLimiter;
        Slowdown slowdownWas = app.Slowdown;
        Window? window = null;
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            // The lock screen.
            CreateCheckVault(vaultPath);
            string kept = vaultPath + ".replaced-20261125-101010";
            File.WriteAllBytes(kept, File.ReadAllBytes(vaultPath));
            var guard = new AttemptLimiter(Path.Combine(Directory.CreateTempSubdirectory("xrt-destroy-").FullName, "attempts.json"));
            guard.ConfigureNowForTesting(Slowdown.Off, 5);
            var shell = new MainWindowViewModel(new UnlockViewModel(guard: guard));
            shell.ShowUnlockForCheck(guard);
            var unlock = (UnlockViewModel)shell.Current;
            string during = "not run";
            shell.Destroy = async (path, mark, complete) =>
            {
                during = $"held={unlock.Held && !unlock.CanType}, said='{unlock.Error}', on screen={ReferenceEquals(shell.Current, unlock)}, gear={shell.ShowsSettingsButton}";
                await VaultEraser.DestroyAsync(path, mark, complete);
            };
            window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
            window.Show();
            Settle();
            for (int i = 1; i <= 4; i++)
            {
                unlock.Password.Set("destroy-wrong-" + i);
                Run(unlock.UnlockCommand.ExecuteAsync(null), 60);
            }

            bool fourKept = shell.Current is UnlockViewModel && File.Exists(vaultPath) && unlock.Error == "Wrong password.";
            unlock.Password.Set("destroy-wrong-5");
            Run(unlock.UnlockCommand.ExecuteAsync(null), 60);
            bool reachedCreate = WaitFor(() => shell.Current is CreateWalletViewModel);
            Settle();
            const string Silent = "held=True, said='Wrong password.', on screen=True, gear=False";
            string[] words = TextsUnder(window).ToArray();
            bool plain = !words.Any(w => w.Contains("was destroyed", StringComparison.OrdinalIgnoreCase)) && shell.ShowsSettingsButton;
            bool gone = !File.Exists(vaultPath) && !File.Exists(kept);
            bool reset = guard is { DestroyAfter: 0, DestroyPending: false, Failures: 0 };
            if (!fourKept || !reachedCreate || during != Silent || !plain || !gone || !reset)
            {
                failed.Add($"lock screen: four kept it={fourKept}, Create={reachedCreate}, during the destroy {during}, plain Create={plain}, files gone={gone}, guard reset={reset}");
            }

            SaveFrame(window, outDir, "destroyed-after-unlock");
            CheckAccessibleNames("destroyed-after-unlock", window);
            window.Close();
            window = null;
            EndIdleWatch(shell);

            // The Settings gate, another way to guess, counting with the guard of the app.
            CreateCheckVault(vaultPath);
            app.ConfigureNowForTesting(Slowdown.Off, 5);
            var shell2 = new MainWindowViewModel(new UnlockViewModel());
            shell2.OpenSettingsCommand.Execute(null);
            var gate = shell2.Current as SettingsGateViewModel;
            string gateDuring = "not run";
            shell2.Destroy = async (path, mark, complete) =>
            {
                gateDuring = $"held={gate is { Held: true, CanType: false }}, said='{gate?.Error}', gear={shell2.ShowsSettingsButton}";
                await VaultEraser.DestroyAsync(path, mark, complete);
            };
            for (int i = 1; i <= 10 && gate is { Held: false } && ReferenceEquals(shell2.Current, gate); i++)
            {
                gate.Password.Set("gate-destroy-wrong-" + i);
                Run(gate.OpenCommand.ExecuteAsync(null), 60);
            }

            bool gateCreate = WaitFor(() => shell2.Current is CreateWalletViewModel);
            if (!gateCreate || gateDuring != "held=True, said='Wrong password.', gear=False" || shell2.SettingsOpen
                || File.Exists(vaultPath) || app.DestroyAfter != 0 || app.DestroyPending)
            {
                failed.Add($"gate: Create={gateCreate} ({shell2.Current.GetType().Name}), during the destroy {gateDuring}, Settings open={shell2.SettingsOpen}, vault there={File.Exists(vaultPath)}, setting={app.DestroyAfter}");
            }

            EndIdleWatch(shell2);
        }
        finally
        {
            window?.Close();
            app.ConfigureNowForTesting(slowdownWas, 0);
            RestoreCheckVault(vaultPath, aside, hadVault);
        }

        Expect(failed.Count == 0,
            "Destroy from the lock screen ok: the fifth wrong password on the lock screen or the Settings gate reads like any wrong one, holds the box and hides Settings while the vault and its copies go, then a plain Create your vault follows with the count and the setting reset.",
            "Destroy from the lock screen: " + string.Join("; ", failed));
    }

    private static void RestoreCheckVault(string vaultPath, string aside, bool hadVault)
    {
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

    /// <summary>Checks that a vault file in use fails closed and silently. The lock screen keeps its box off and shows no
    /// Settings button (the gear opens no gate), nothing more is said, and the destroy stays pending (the next start tries
    /// again) and is retried after the retry time; once the file is free, a plain Create your vault follows. Renders both
    /// themes.</summary>
    private static void CheckDestroyInUse(string outDir)
    {
        var failed = new List<string>();
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-in-use-check";
        bool hadVault = File.Exists(vaultPath);
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                string name = "destroy-in-use-" + theme.ToLowerInvariant();
                CreateCheckVault(vaultPath);
                var guard = new AttemptLimiter(Path.Combine(Directory.CreateTempSubdirectory("xrt-destroy-").FullName, "attempts.json"));
                guard.ConfigureNowForTesting(Slowdown.Off, 5);
                var shell = new MainWindowViewModel(new UnlockViewModel(guard: guard)) { DestroyRetry = TimeSpan.FromMilliseconds(300) };
                shell.ShowUnlockForCheck(guard);
                var unlock = (UnlockViewModel)shell.Current;
                bool inUse = true;
                int tries = 0;
                shell.Destroy = (path, mark, complete) =>
                {
                    tries++;
                    mark();
                    return inUse ? Task.FromException(new IOException("in use")) : VaultEraser.DestroyAsync(path, mark, complete);
                };
                var window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
                window.Show();
                Settle();
                try
                {
                    for (int i = 1; i <= 5; i++)
                    {
                        unlock.Password.Set("in-use-wrong-" + i);
                        Run(unlock.UnlockCommand.ExecuteAsync(null), 60);
                    }

                    bool retried = WaitFor(() => tries >= 2, 10);
                    Settle();
                    var held = shell.Current as UnlockViewModel;
                    string[] words = TextsUnder(window).ToArray();
                    bool silent = held is { Held: true, CanType: false, Error: "Wrong password." }
                                  && !words.Any(w => w.Contains("destroy", StringComparison.OrdinalIgnoreCase) || w.Contains("in use", StringComparison.OrdinalIgnoreCase));
                    if (!retried || !silent || !shell.Destroying || shell.ShowsSettingsButton || !guard.DestroyPending || !File.Exists(vaultPath))
                    {
                        failed.Add($"{name}: tried again={retried} ({tries}), silent and held={silent}, pending={guard.DestroyPending}, gear={shell.ShowsSettingsButton}");
                    }

                    SaveFrame(window, outDir, name);
                    CheckAccessibleNames(name, window);
                    shell.OpenSettingsCommand.Execute(null);
                    if (!ReferenceEquals(shell.Current, held) || shell.SettingsOpen)
                    {
                        failed.Add($"{name}: the gear opened {shell.Current.GetType().Name} while the destroy waits");
                    }

                    inUse = false; // the other program released the file
                    if (!WaitFor(() => shell.Current is CreateWalletViewModel, 10) || File.Exists(vaultPath) || guard.DestroyPending || shell.Destroying)
                    {
                        failed.Add($"{name}: once free, no Create (on {shell.Current.GetType().Name}, vault there={File.Exists(vaultPath)}, pending={guard.DestroyPending})");
                    }
                }
                finally
                {
                    window.Close();
                    EndIdleWatch(shell);
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
            RestoreCheckVault(vaultPath, aside, hadVault);
        }

        Expect(failed.Count == 0,
            "Destroy in use ok: the lock screen holds its box, adds nothing and hides Settings while the destroy stays pending and retries, then a plain Create follows once the file is free, in both themes.",
            "Destroy in use: " + string.Join("; ", failed));
    }
}
