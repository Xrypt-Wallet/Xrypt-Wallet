using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Avalonia.Controls;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Tor;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks of the review of 1.1.1 about Settings and the program's own requests: bridges left in the panel, a route
/// changed under a download, a save that works on one copy and puts everything back when it fails, vault tasks that outlive
/// their screen, and nodes with a certificate of their own.</summary>
internal static partial class Program
{
    private static void CheckReview112Settings(string outDir)
    {
        RunCheck(nameof(CheckSaveTakesTheBridges), CheckSaveTakesTheBridges);
        RunCheck(nameof(CheckFirstRunBridgesBeforeTheInstall), () => CheckFirstRunBridgesBeforeTheInstall(outDir));
        RunCheck(nameof(CheckRouteChangeEndsRequests), CheckRouteChangeEndsRequests);
        RunCheck(nameof(CheckSaveWorksOnOneCopy), CheckSaveWorksOnOneCopy);
        RunCheck(nameof(CheckFailedSavePutsEverythingBack), CheckFailedSavePutsEverythingBack);
        RunCheck(nameof(CheckUnlockWaitsForAPasswordChange), CheckUnlockWaitsForAPasswordChange);
        RunCheck(nameof(CheckVaultTasksEndWithTheirSettings), CheckVaultTasksEndWithTheirSettings);
        RunCheck(nameof(CheckBackupsWhileAWipeWaits), CheckBackupsWhileAWipeWaits);
        RunCheck(nameof(CheckAddWalletUnderSettingsIsScrubbed), CheckAddWalletUnderSettingsIsScrubbed);
        RunCheck(nameof(CheckNewVaultAfterEverythingWasLost), CheckNewVaultAfterEverythingWasLost);
        RunCheck(nameof(CheckNodesWithTheirOwnCertificate), CheckNodesWithTheirOwnCertificate);
    }

    /// <summary>Runs <paramref name="check"/> with the settings, their file, the vault path and tor as it finds them, and puts all
    /// of it back. A stand-in takes the place of tor and records whether each start went through bridges.</summary>
    private static void WithOwnSettings(Action<AppSettings, List<bool>, string> check)
    {
        AppServices app = AppServices.Instance;
        AppSettings s = app.Settings;
        Func<string, string, int, int[], TorProcess> newProcess = app.Tor.NewProcess;
        string path = app.SettingsPath, vault = app.VaultPath;
        string? fileWas = File.Exists(path) ? File.ReadAllText(path) : null;
        string root = Directory.CreateTempSubdirectory("xrypt-settings-check-").FullName;
        Action putBack = s.Remember();
        var starts = new List<bool>();
        app.Tor.NewProcess = (_, _, _, _) =>
        {
            starts.Add(app.Tor.ThroughBridges);
            throw new IOException("no tor in the checks");
        };
        try
        {
            (s.StayOffline, s.UseBuiltInTor, s.ProxyAddress, s.TorBinaryPath, s.TorBridgeMode, s.TorBridges, s.WalletRpcBinaryPath) =
                (false, false, string.Empty, string.Empty, string.Empty, [], string.Empty);
            check(s, starts, root);
        }
        finally
        {
            app.BridgePanelHoldsTor = null;
            TorSettles();
            app.Tor.NewProcess = newProcess;
            app.Tor.ShowForPreview(TorState.Off);
            app.VaultPath = vault;
            s.ConfirmReview();
            putBack();
            AppTheme.Apply(AppTheme.Dark);
            RemoveSampleTor();
            if (Directory.Exists(path + ".tmp"))
            {
                Directory.Delete(path + ".tmp");
            }

            File.Delete(path);
            if (fileWas is not null)
            {
                File.WriteAllText(path, fileWas);
            }

            VaultStore.ForgetPendingDuressWorkForTesting(Path.Combine(root, "wallets.dat"));
            Directory.Delete(root, recursive: true);
            if (Directory.Exists(root + "-exports"))
            {
                Directory.Delete(root + "-exports", recursive: true);
            }
        }
    }

    /// <summary>Waits until a start of Tor that was asked for has ended.</summary>
    private static void TorSettles()
    {
        TorController tor = AppServices.Instance.Tor;
        Pump(300);
        Finished(Task.Run(async () =>
        {
            for (int i = 0; i < 500 && tor.IsStarting; i++)
            {
                await Task.Delay(20);
            }
        }), 15);
        Settle();
    }

    /// <summary>Save takes bridges left in the panel with the route, in one write and before Tor starts, and refuses lines that do
    /// not pass. Until then they count as unsaved, and neither Test nor a start of Tor goes on without them.</summary>
    private static void CheckSaveTakesTheBridges() => WithOwnSettings((s, starts, _) =>
    {
        var failed = new List<string>();
        string path = AppServices.Instance.SettingsPath;
        PlaceSampleTor(true);
        var vm = new SettingsViewModel { Section = SettingsSection.Network, DefaultDaemonAddress = "http://node.example:18089" };
        Run(vm.SaveCommand.ExecuteAsync(null));
        Window window = ShowSettings(vm);
        bool closed = false;
        vm.Closed += () => closed = true;
        try
        {
            vm.NetworkMode = 1;
            vm.Bridges.ModeIndex = 4;
            vm.Bridges.PastedText = "Bridge  192.0.2.30:9001";
            Settle();
            Run(vm.TestDaemonCommand.ExecuteAsync(null), 60);
            TorSettles();
            if (vm.DaemonTestOk || !vm.DaemonTestResult.Contains("Press Use these bridges or Save changes first", StringComparison.Ordinal) || starts.Count > 0)
            {
                failed.Add($"Test: '{vm.DaemonTestResult}', starts [{string.Join(",", starts)}]");
            }

            vm.Bridges.PastedText = "obfs4 192.0.2.10:443";
            Run(vm.SaveCommand.ExecuteAsync(null));
            TorSettles();
            if (vm.SavedMessageOk || !vm.SavedMessage.StartsWith("Line 1: obfs4 needs cert=", StringComparison.Ordinal) || !vm.SavedMessage.EndsWith("Not saved.", StringComparison.Ordinal)
                || s.UseBuiltInTor || starts.Count > 0)
            {
                failed.Add($"a bad line: '{vm.SavedMessage}', Tor on={s.UseBuiltInTor}, starts [{string.Join(",", starts)}]");
            }

            vm.Bridges.PastedText = "Bridge  192.0.2.30:9001";
            Directory.CreateDirectory(path + ".tmp"); // no file can take this place
            Run(vm.SaveCommand.ExecuteAsync(null));
            Directory.Delete(path + ".tmp");
            TorSettles();
            if (s.UseBuiltInTor || s.TorBridgeMode.Length > 0 || s.TorBridges.Count > 0 || starts.Count > 0 || !vm.NetworkDirty)
            {
                failed.Add($"a failed save: Tor on={s.UseBuiltInTor}, bridges '{s.TorBridgeMode}', starts [{string.Join(",", starts)}], unsaved={vm.NetworkDirty}");
            }

            Run(vm.SaveCommand.ExecuteAsync(null));
            TorSettles();
            AppSettings file = AppSettings.Load(path);
            if (!vm.SavedMessageOk || file is not { UseBuiltInTor: true, TorBridgeMode: TorBridgeConfig.Custom } || !file.TorBridges.SequenceEqual(["192.0.2.30:9001"])
                || vm.Bridges.PastedText != "192.0.2.30:9001" || vm.IsDirty || !starts.SequenceEqual([true]))
            {
                failed.Add($"saved: '{vm.SavedMessage}', file on Tor={file.UseBuiltInTor} with '{file.TorBridgeMode}' [{string.Join("|", file.TorBridges)}], unsaved={vm.IsDirty}, starts [{string.Join(",", starts)}]");
            }

            // On the route that is saved already, a changed choice alone is unsaved work, and Save restarts Tor with it.
            vm.Bridges.ModeIndex = 1;
            Settle();
            bool unsaved = vm.NetworkDirty && vm.CanSave;
            vm.CloseCommand.Execute(null);
            bool warned = vm.CloseWarned && !closed;
            Run(vm.RestartTorCommand.ExecuteAsync(null));
            Task<string> asked = AppServices.Instance.Tor.EnsureStartedAsync(); // as a download or a wallet asks for Tor
            Finished(asked, 15);
            TorSettles();
            bool held = starts.Count == 1 && asked.Exception?.InnerException is TorNotReadyException { Message: var why } && why == vm.Bridges.Result;
            Run(vm.SaveCommand.ExecuteAsync(null));
            TorSettles();
            if (!unsaved || !warned || !held || s.TorBridgeMode != TorBridgeConfig.Obfs4 || !starts.SequenceEqual([true, true]) || vm.IsDirty)
            {
                failed.Add($"another type: unsaved={unsaved}, Close warned={warned}, Tor held={held} ('{vm.Bridges.Result}'), then '{s.TorBridgeMode}', starts [{string.Join(",", starts)}], unsaved={vm.IsDirty}");
            }

            // Left behind, the panel holds nothing back.
            vm.Bridges.ModeIndex = 0;
            vm.Leave();
            Finished(AppServices.Instance.Tor.EnsureStartedAsync(), 15);
            TorSettles();
            if (!starts.SequenceEqual([true, true, true]))
            {
                failed.Add($"after Settings: starts [{string.Join(",", starts)}]");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0, "Bridges and Save ok: Save checks and keeps the bridges left in the panel, and Tor never starts without them.",
            "Bridges and Save: " + string.Join("; ", failed));
    });

    /// <summary>On a first run the bridges can be chosen before Tor is installed, and Tor then starts through them. A choice that
    /// was only picked holds Tor back.</summary>
    private static void CheckFirstRunBridgesBeforeTheInstall(string outDir) => WithOwnSettings((s, starts, _) =>
    {
        var failed = new List<string>();
        AppServices app = AppServices.Instance;
        app.VaultPath = Path.Combine(Path.GetDirectoryName(app.VaultPath)!, "no-vault-here.dat");
        s.UseBuiltInTor = true;
        StartupViewModel startup = StartupNeedsBackend();
        BridgeChoiceViewModel bridges = startup.Route.Bridges;
        if (app.Tor.ResolveBinary().Length > 0)
        {
            Console.WriteLine("First run bridges: a tor is on PATH here, so the panel before the install is not checked.");
            return;
        }

        var window = new MainWindow { DataContext = new MainWindowViewModel(startup), Width = 1080, Height = 760 };
        window.Show();
        Settle();
        try
        {
            ScrollToNamed(window, "FirstRun.Bridges", above: 200);
            Settle();
            if (!OnScreen(window, "FirstRun.Bridges") || !OnScreen(window, "FirstRun.TorInstall") || !bridges.Choices.All(c => c.Available))
            {
                failed.Add($"before the install: bridges shown={OnScreen(window, "FirstRun.Bridges")}, install shown={OnScreen(window, "FirstRun.TorInstall")}");
            }

            SaveFrame(window, outDir, "first-run-bridges-before-install");
            CheckAccessibleNames("first-run-bridges-before-install", window);

            // Picked, not pressed: the Tor that is there now does not start.
            bridges.ModeIndex = 1;
            PlaceSampleTor(true);
            Task<string> early = app.Tor.EnsureStartedAsync();
            Finished(early, 15);
            TorSettles();
            if (starts.Count > 0 || early.Exception?.InnerException is not TorNotReadyException || !app.Tor.StatusText.Contains("Press Use these bridges first", StringComparison.Ordinal))
            {
                failed.Add($"picked only: starts [{string.Join(",", starts)}], '{app.Tor.StatusText}'");
            }

            RemoveSampleTor();
            app.Tor.ShowForPreview(TorState.Off);
            bridges.ApplyCommand.Execute(null);
            if (!bridges.ResultOk || !bridges.Result.Contains("once it is installed", StringComparison.Ordinal) || s.TorBridgeMode != TorBridgeConfig.Obfs4 || app.Tor.State != TorState.Off)
            {
                failed.Add($"pressed before the install: '{bridges.Result}', saved '{s.TorBridgeMode}', Tor {app.Tor.State}");
            }

            PlaceSampleTor(true);
            Finished(app.Tor.EnsureStartedAsync(), 15); // as the end of the install does
            TorSettles();
            if (!starts.SequenceEqual([true]))
            {
                failed.Add($"installed: starts [{string.Join(",", starts)}]");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0, "First run bridges ok: they can be chosen before Tor is installed, and its first start goes through them.",
            "First run bridges: " + string.Join("; ", failed));
    });

    /// <summary>Accepts connections as a SOCKS proxy that never answers, and tells whether the other side gave them up.</summary>
    private sealed class SilentProxy : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly List<Socket> _taken = [];

        public SilentProxy() => _listener.Start();

        public string Address => $"127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

        public int Taken
        {
            get
            {
                while (_listener.Pending())
                {
                    _taken.Add(_listener.AcceptSocket());
                }

                return _taken.Count;
            }
        }

        /// <summary>Gets how many of the connections are still held by the program.</summary>
        public int Open => _taken.Count(IsOpen);

        private static bool IsOpen(Socket socket)
        {
            try
            {
                byte[] rest = new byte[256];
                while (socket.Poll(0, SelectMode.SelectRead))
                {
                    if (socket.Receive(rest) == 0)
                    {
                        return false;
                    }
                }

                return true;
            }
            catch (SocketException)
            {
                return false;
            }
        }

        public void Dispose()
        {
            _taken.ForEach(socket => socket.Dispose());
            _listener.Stop();
        }
    }

    /// <summary>Saving another route ends the downloads, the check for updates and the price request that are under way, while
    /// their proxy has not answered yet: none goes on by the route of before. The download of Tor goes on when built-in Tor is
    /// chosen. The route choice of the first run does the same.</summary>
    private static void CheckRouteChangeEndsRequests() => WithOwnSettings((s, _, _) =>
    {
        var failed = new List<string>();
        AppServices app = AppServices.Instance;
        PlaceSampleTor(true);
        foreach ((string name, int mode) in new[] { ("another proxy", 2), ("built-in Tor", 1), ("Direct", 0), ("No connection", 3), ("first run, Tor", -1) })
        {
            using var first = new SilentProxy();
            using var second = new SilentProxy();
            (s.StayOffline, s.UseBuiltInTor, s.ProxyAddress) = (false, false, first.Address);
            (s.FiatRatesEnabled, s.FiatProvider, s.FiatCurrency) = (true, "kraken", "USD");
            app.Rates.Reset();
            var vm = new SettingsViewModel();
            var route = new RouteChoiceViewModel(offered: true);
            Task check = vm.CheckForUpdatesCommand.ExecuteAsync(null);
            Task rate = app.Rates.TickAsync(eligible: true, CancellationToken.None);
            Task backend = vm.Setup.InstallCommand.ExecuteAsync(null);
            Task torInstall = vm.TorSetup.InstallCommand.ExecuteAsync(null);
            Reached(() => first.Taken == 4);
            int asked = first.Taken;

            if (mode == -1)
            {
                route.RouteMode = 1;
            }
            else
            {
                vm.NetworkMode = mode;
                vm.ProxyAddress = mode == 2 ? second.Address : vm.ProxyAddress;
                Run(vm.SaveCommand.ExecuteAsync(null));
            }

            int stay = mode is 1 or -1 ? 1 : 0; // the download of Tor
            bool ended = Reached(() => first.Open == stay) && Finished(Task.WhenAll(check, rate, backend), 10);
            Pump(300);
            bool torRight = vm.TorSetup.Installing == (stay == 1);
            if (asked != 4 || !ended || !torRight || first.Taken != 4 || second.Taken != 0
                || !vm.UpdateText.StartsWith("The check was canceled", StringComparison.Ordinal) || vm.Setup.ResultText != "Canceled. Nothing was installed.")
            {
                failed.Add($"{name}: asked {asked}, still connected {first.Open} of {stay}, Tor download under way={vm.TorSetup.Installing}, asked again {first.Taken - asked}, " +
                           $"over the new proxy {second.Taken}, check '{vm.UpdateText}', install '{vm.Setup.ResultText}'");
            }

            vm.TorSetup.CancelCommand.Execute(null);
            Finished(torInstall, 10);
            TorSettles();
        }

        Expect(failed.Count == 0, "Route change ok: what the program had under way over the old route ends, and only the download of Tor goes on when Tor is chosen.",
            "Route change: " + string.Join("; ", failed));
    });

    /// <summary>Waits for <paramref name="done"/>, for less than the five seconds .NET goes on connecting for a request that was
    /// canceled. The limit is a timer of this process too, so a busy computer delays both alike.</summary>
    private static bool Reached(Func<bool> done)
    {
        Task limit = Task.Delay(4_500);
        while (!done() && !limit.IsCompleted)
        {
            Pump(20);
        }

        Pump(20);
        return done();
    }

    /// <summary>What is changed on screen while Save checks the password is not saved unchecked: the save goes by the form as it
    /// was at the press, and the later changes stay unsaved.</summary>
    private static void CheckSaveWorksOnOneCopy() => WithOwnSettings((s, starts, root) =>
    {
        AppServices app = AppServices.Instance;
        app.VaultPath = Path.Combine(root, "wallets.dat");
        CreateKeptVault(app.VaultPath, wipes: false);
        s.UseBuiltInTor = true;
        app.SaveSettings();
        var lastLock = new TaskCompletionSource(); // the password check waits for it
        var vm = new SettingsViewModel(null, lastLock.Task, lockedGuard: new AttemptLimiter(Path.Combine(root, "attempts.json")));
        string chosen = Path.Combine(root, "chosen", "monero-wallet-rpc"), later = Path.Combine(root, "later", "monero-wallet-rpc");
        int minutes = s.AutoLockMinutes;
        vm.WalletRpcBinaryPath = chosen;
        vm.ConfirmPassword.Set(KeptMainPw);
        Task save = vm.SaveCommand.ExecuteAsync(null);
        Pump(100);
        bool waiting = !save.IsCompleted && vm.Busy;
        vm.NetworkMode = 2; // with no address typed yet
        vm.WalletRpcBinaryPath = later;
        vm.AutoLockMinutes = minutes + 7;
        vm.DefaultDaemonAddress = "not a node";
        vm.KeepSyncProgress = !vm.KeepSyncProgress;
        lastLock.SetResult();
        Run(save, 60);
        AppSettings file = AppSettings.Load(app.SettingsPath);
        bool kept = new[] { s, file }.All(v => v is { UseBuiltInTor: true, ProxyAddress: "" } && v.WalletRpcBinaryPath == chosen && v.AutoLockMinutes == minutes
                                               && v.DefaultDaemonAddress != "not a node" && v.KeepSyncProgress != vm.KeepSyncProgress);
        bool shown = vm.IsDirty && vm.NetworkMode == 2 && vm.WalletRpcBinaryPath == later && vm.AutoLockMinutes == minutes + 7;
        Expect(waiting && kept && shown, "Save under change ok: it saves what was checked, and what changed meanwhile stays unsaved.",
            $"Save under change: waiting={waiting}, '{vm.SavedMessage}', Tor={s.UseBuiltInTor}, proxy '{s.ProxyAddress}', program '{s.WalletRpcBinaryPath}', lock after {s.AutoLockMinutes}, " +
            $"node '{s.DefaultDaemonAddress}', the changes stay on screen={shown}");
    });

    /// <summary>A save that cannot write settings.json leaves every value of this run as the file has it, and the form unsaved.</summary>
    private static void CheckFailedSavePutsEverythingBack() => WithOwnSettings((s, _, _) =>
    {
        AppServices app = AppServices.Instance;
        string path = app.SettingsPath;
        string program = Path.Combine(Path.GetDirectoryName(path)!, "own-backend-check");
        File.WriteAllText(program, "own");
        try
        {
            app.SaveSettings();
            string before = JsonSerializer.Serialize(s), file = File.ReadAllText(path);
            var vm = new SettingsViewModel(null, null, passwordChecked: true)
            {
                WalletRpcBinaryPath = program,
                TorBinaryPath = program,
                DefaultDaemonAddress = "http://node.example:18089",
                NetworkIndex = (s.DefaultNetworkIndex + 1) % 3,
                AutoRefreshSeconds = s.AutoRefreshSeconds + 5,
                AutoLockMinutes = 0,
                KeepSyncProgress = !s.KeepSyncProgress,
                LockWhenSystemLocks = !s.LockWhenSystemLocks,
                ThemeMode = 5,
                HistoryDetailed = !s.HistoryDetailed,
                CompanionSavesSiteNames = !s.CompanionSavesSiteNames,
                FiatRatesEnabled = true,
                FiatProviderIndex = 1,
                NetworkMode = 2,
                ProxyAddress = "127.0.0.1:9150",
            };
            vm.EnhancedSecurity = vm.EnhancedSecuritySupported && !s.EnhancedSecurity;
            bool closed = false;
            vm.Closed += () => closed = true;
            Directory.CreateDirectory(path + ".tmp"); // no file can take this place
            Run(vm.SaveCommand.ExecuteAsync(null));
            Directory.Delete(path + ".tmp");
            string after = JsonSerializer.Serialize(s);
            bool unsaved = vm is { BackendDirty: true, NetworkDirty: true, SecurityDirty: true, CompanionDirty: true, AppearanceDirty: true, CanSave: true };
            vm.CloseCommand.Execute(null);
            bool warned = !closed && vm.CloseWarned;
            app.SaveSettings(); // of something else, such as hiding the amounts
            bool clean = File.ReadAllText(path) == file;
            Run(vm.SaveCommand.ExecuteAsync(null));
            AppSettings saved = AppSettings.Load(path);
            bool second = vm.SavedMessage.StartsWith("Settings are saved", StringComparison.Ordinal) && saved.ProxyAddress == "127.0.0.1:9150" && saved.WalletRpcBinaryPath == program
                          && saved.PinnedPrograms.ContainsKey(program) && !vm.IsDirty;
            Expect(after == before && unsaved && warned && clean && second, "Failed save ok: every value is put back, and the form stays unsaved until a save works.",
                $"Failed save: put back={after == before} ({after} instead of {before}), unsaved={unsaved}, Close warned={warned}, the next save of something else wrote nothing of it={clean}, " +
                $"saved again={second} ('{vm.SavedMessage}')");
        }
        finally
        {
            File.Delete(program);
        }
    });

    private static bool OpensKeptVault(string path, string password)
    {
        using PinnedSecret pw = PinnedSecret.FromPassword(password.ToCharArray());
        return VaultStore.Load(path).CheckPassword(pw);
    }

    /// <summary>Settings are not left while they change the password. When a lock of the system takes them away, the next unlock
    /// waits for the change, whichever password is typed, and so does it for an unlock that the lock left behind.</summary>
    private static void CheckUnlockWaitsForAPasswordChange() => WithOwnSettings((_, _, root) =>
    {
        const string NextPw = "kept-copies-next-3";
        var failed = new List<string>();
        var looks = new List<string>();
        foreach (string typed in new[] { KeptMainPw, NextPw, KeptDuressPw, "not a password" })
        {
            string path = AppServices.Instance.VaultPath = Path.Combine(Directory.CreateDirectory(Path.Combine(root, "v" + looks.Count)).FullName, "wallets.dat");
            CreateKeptVault(path, wipes: false);
            var hold = new TaskCompletionSource(); // the change has begun and is not done until this is
            var settings = new SettingsViewModel(null, hold.Task, passwordChecked: true);
            var shell = new MainWindowViewModel(settings) { SettingsOpen = true };
            bool closed = false;
            settings.Closed += () => closed = true;
            settings.CurrentPassword.Set(KeptMainPw);
            settings.NewPassword.Set(NextPw);
            settings.NewPasswordConfirm.Set(NextPw);
            Task change = settings.ChangePasswordCommand.ExecuteAsync(null);
            Pump(50);
            settings.CloseCommand.Execute(null);
            settings.CloseCommand.Execute(null);
            if (closed || !settings.SavedMessage.StartsWith("Wait for the task under way", StringComparison.Ordinal))
            {
                failed.Add($"Close during the change: closed={closed}, '{settings.SavedMessage}'");
            }

            shell.LockForSystem();
            if (shell.Current is not UnlockViewModel unlock)
            {
                failed.Add("the lock left " + shell.Current.GetType().Name);
                continue;
            }

            unlock.Password.Set(typed);
            Task unlocking = unlock.UnlockCommand.ExecuteAsync(null);
            Pump(700);
            looks.Add($"{unlock.Busy}/{unlock.CanType}/{unlock.Error}/{ReferenceEquals(shell.Current, unlock)}");
            hold.SetResult();
            Run(change, 60);
            Run(unlocking, 60);
            Settle();
            bool opened = shell.Current is WalletViewModel;
            if (!settings.ChangePasswordOk || opened != typed is NextPw or KeptDuressPw || !OpensKeptVault(path, NextPw) || OpensKeptVault(path, KeptMainPw))
            {
                failed.Add($"'{typed}': '{settings.ChangePasswordResult}', opened={opened}, afterwards the new password opens={OpensKeptVault(path, NextPw)}, the old one={OpensKeptVault(path, KeptMainPw)}");
            }

            if (shell.Current is WalletViewModel wallet)
            {
                Run(wallet.LockCommand.ExecuteAsync(null), 60);
            }
        }

        if (looks.Distinct().Count() != 1 || looks[0] != "True/False//True")
        {
            failed.Add("while it waits the lock screen shows [" + string.Join("] [", looks) + "]");
        }

        // An unlock that was under way as the system locked.
        AppServices.Instance.VaultPath = Path.Combine(root, "wallets.dat");
        CreateKeptVault(AppServices.Instance.VaultPath, wipes: false);
        var held = new TaskCompletionSource();
        var left = new UnlockViewModel(held.Task);
        var leftShell = new MainWindowViewModel(left);
        left.Password.Set(KeptMainPw);
        Task leftUnlock = left.UnlockCommand.ExecuteAsync(null);
        Pump(50);
        leftShell.LockForSystem();
        var next = (UnlockViewModel)leftShell.Current;
        next.Password.Set(KeptMainPw);
        Task nextUnlock = next.UnlockCommand.ExecuteAsync(null);
        Pump(700);
        bool waits = next.Busy && ReferenceEquals(leftShell.Current, next) && !ReferenceEquals(next, left);
        held.SetResult();
        Run(leftUnlock, 60);
        Run(nextUnlock, 60);
        Settle();
        if (!waits || leftShell.Current is not WalletViewModel openedLast)
        {
            failed.Add($"an unlock left behind: the next one waited={waits}, now on {leftShell.Current.GetType().Name}");
        }
        else
        {
            Run(openedLast.LockCommand.ExecuteAsync(null), 60);
        }

        Expect(failed.Count == 0, "Password change and unlock ok: Settings are not left meanwhile, and the next unlock waits for the change, the same for every password.",
            "Password change and unlock: " + string.Join("; ", failed));
    });

    /// <summary>A restore, an export and the deletion of kept copies do nothing once their Settings are gone, whether a dialog or
    /// the last save of a lock kept them waiting. The deletion waits for that save.</summary>
    private static void CheckVaultTasksEndWithTheirSettings() => WithOwnSettings((_, _, root) =>
    {
        var failed = new List<string>();
        string path = AppServices.Instance.VaultPath = Path.Combine(root, "wallets.dat");
        CreateKeptVault(path, wipes: false);
        string backup = Path.Combine(root, "backup.dat"), exported = Path.Combine(Directory.CreateDirectory(root + "-exports").FullName, "exported.dat"), kept = path + ".replaced-20260102-030405";
        File.Copy(path, backup);
        using (PinnedSecret main = PinnedSecret.FromPassword(KeptMainPw.ToCharArray()))
        {
            VaultStore.Load(path).Unlock(main); // written again, so it differs from the backup
        }

        File.Copy(backup, kept);
        byte[] vault = File.ReadAllBytes(path);
        foreach (bool dialogFirst in new[] { true, false })
        {
            foreach (string task in new[] { "restore", "export", "delete" })
            {
                var closing = new TaskCompletionSource();
                var dialog = new TaskCompletionSource<string?>();
                var settings = new SettingsViewModel(null, closing.Task, passwordChecked: true)
                {
                    RestorePickHandler = () => dialog.Task,
                    ExportPickHandler = _ => dialog.Task,
                };
                var shell = new MainWindowViewModel(settings) { SettingsOpen = true };
                Task work = task switch
                {
                    "restore" => settings.RestoreVaultCommand.ExecuteAsync(null),
                    "export" => settings.ExportVaultCommand.ExecuteAsync(null),
                    _ => settings.DeleteKeptCopiesCommand.ExecuteAsync(null),
                };
                Settle();
                void Answer()
                {
                    dialog.TrySetResult(task == "restore" ? backup : exported);
                    if (task == "delete")
                    {
                        settings.DestroyConfirm.TurnOnCommand.Execute(null);
                    }

                    Pump(100);
                }

                if (dialogFirst)
                {
                    Answer();
                    shell.LockForSystem();
                    closing.SetResult();
                }
                else
                {
                    shell.LockForSystem();
                    closing.SetResult();
                    Answer();
                }

                Run(work, 60);
                if (shell.Current is not UnlockViewModel || !File.ReadAllBytes(path).SequenceEqual(vault) || File.Exists(exported) || !VaultStore.KeptCopies(path).SequenceEqual([kept]) || settings.BackupOk)
                {
                    failed.Add($"{task}, {(dialogFirst ? "waiting for the last save" : "dialog open")} at the lock: '{settings.BackupResult}', vault changed={!File.ReadAllBytes(path).SequenceEqual(vault)}, " +
                               $"exported={File.Exists(exported)}, copies {VaultStore.KeptCopies(path).Count}");
                }
            }
        }

        // An open dialog does not keep the user in Settings.
        var open = new TaskCompletionSource<string?>();
        var left = new SettingsViewModel(null, null, passwordChecked: true) { RestorePickHandler = () => open.Task };
        bool closed = false;
        left.Closed += () => closed = true;
        _ = left.RestoreVaultCommand.ExecuteAsync(null);
        left.CloseCommand.Execute(null);
        open.SetResult(null);
        if (!closed)
        {
            failed.Add("Close was refused while only the file dialog was open");
        }

        // With Settings still there, the deletion waits for the last save, which may be writing the vault, and then goes on.
        var saving = new TaskCompletionSource();
        var there = new SettingsViewModel(null, saving.Task, passwordChecked: true);
        Task deleting = there.DeleteKeptCopiesCommand.ExecuteAsync(null);
        Settle();
        there.DestroyConfirm.TurnOnCommand.Execute(null);
        Pump(500);
        bool waited = File.Exists(kept) && !deleting.IsCompleted;
        saving.SetResult();
        Run(deleting, 60);
        if (!waited || File.Exists(kept) || !there.BackupOk)
        {
            failed.Add($"deletion: waited for the last save={waited}, gone={!File.Exists(kept)}, '{there.BackupResult}'");
        }

        Expect(failed.Count == 0, "Vault tasks ok: a restore, an export and the deletion of kept copies stop when their Settings are gone, and the deletion waits for the last save of a lock.",
            "Vault tasks: " + string.Join("; ", failed));
    });

    /// <summary>While the wipe of a duress unlock waits to be written, an exported backup does not hold the wiped profile, and a
    /// restore writes the wipe before it keeps the vault, or stops.</summary>
    private static void CheckBackupsWhileAWipeWaits() => WithOwnSettings((_, _, root) =>
    {
        string path = AppServices.Instance.VaultPath = Path.Combine(root, "wallets.dat");
        string elsewhere = Directory.CreateDirectory(Path.Combine(root, "elsewhere")).FullName, other = Path.Combine(elsewhere, "wallets.dat");
        string exported = Path.Combine(Directory.CreateDirectory(root + "-exports").FullName, "exported.dat"); // never beside or below the vault
        CreateKeptVault(path, wipes: true);
        CreateKeptVault(other, wipes: false);
        Directory.CreateDirectory(path + ".tmp"); // a folder here makes every write of the vault fail
        using (PinnedSecret duress = PinnedSecret.FromPassword(KeptDuressPw.ToCharArray()))
        {
            VaultStore.Load(path).OpenSession(duress)!.Dispose();
        }

        bool waits = VaultStore.PendingDuressWorkForTesting(path).Wipe;
        byte[] vault = File.ReadAllBytes(path);
        var settings = new SettingsViewModel(null, null, passwordChecked: true)
        {
            ExportPickHandler = _ => Task.FromResult<string?>(exported),
            RestorePickHandler = () => Task.FromResult<string?>(other),
        };
        Run(settings.ExportVaultCommand.ExecuteAsync(null), 60);
        bool clean = settings.BackupOk && !OpensKeptVault(exported, KeptMainPw) && OpensKeptVault(exported, KeptDuressPw);
        Run(settings.RestoreVaultCommand.ExecuteAsync(null), 60);
        bool refused = !settings.BackupOk && File.ReadAllBytes(path).SequenceEqual(vault) && VaultStore.KeptCopies(path).Count == 0;
        Directory.Delete(path + ".tmp");
        Run(settings.RestoreVaultCommand.ExecuteAsync(null), 60);
        string? kept = VaultStore.KeptCopies(path).SingleOrDefault();
        bool wiped = settings.BackupOk && kept is not null && !OpensKeptVault(kept, KeptMainPw) && OpensKeptVault(kept, KeptDuressPw) && OpensKeptVault(path, KeptMainPw);
        Expect(waits && clean && refused && wiped, "Backups and a waiting wipe ok: neither an exported backup nor the vault a restore keeps holds the wiped profile.",
            $"Backups and a waiting wipe: waiting={waits}, export clean={clean}, restore refused while it cannot be written={refused}, the kept vault wiped={wiped} ('{settings.BackupResult}')");
    });

    /// <summary>The form of another wallet that waits under Settings is scrubbed when the program locks, by the system or by the
    /// idle time.</summary>
    private static void CheckAddWalletUnderSettingsIsScrubbed()
    {
        var failed = new List<string>();
        foreach (bool bySystem in new[] { true, false })
        {
            WalletViewModel wallet = Wallet();
            var shell = new MainWindowViewModel(wallet);
            shell.AttachProfile(wallet.Profile);
            var add = new AddWalletViewModel(wallet.Profile) { Mode = 1, ImportMnemonic = SampleSeed, ImportSeedOffset = "offset words" };
            shell.Current = add;
            shell.OpenSettingsCommand.Execute(null);
            bool under = shell.Current is SettingsViewModel && add.ImportMnemonic == SampleSeed;
            if (bySystem)
            {
                shell.ScrubUiSecretsForLock(closeLockedSettings: true); // what a lock of the system does first
            }
            else
            {
                Run(wallet.Profile.LockAsync(), 60);
            }

            if (!under || add.ImportMnemonic.Length > 0 || add.ImportSeedOffset.Length > 0)
            {
                failed.Add($"by the system={bySystem}: waited under Settings={under}, seed left={add.ImportMnemonic.Length > 0}, offset left={add.ImportSeedOffset.Length > 0}");
            }
        }

        Expect(failed.Count == 0, "Add wallet under Settings ok: a lock scrubs the form.", "Add wallet under Settings: " + string.Join("; ", failed));
    }

    /// <summary>With settings.json and the vault both gone and the vault's copy left, a new vault can be set up without its
    /// password: its first wallet is made without a node, and Settings then open without that password, to be reviewed.</summary>
    private static void CheckNewVaultAfterEverythingWasLost() => WithOwnSettings((s, starts, root) =>
    {
        const string Remote = "https://node.example:18089";
        AppServices app = AppServices.Instance;
        string path = app.VaultPath = Path.Combine(root, "wallets.dat");
        CreateKeptVault(path, wipes: false);
        KeyValuePair<string, string>[] pins = [.. s.PinnedPrograms];
        s.PinnedPrograms.Clear(); // lost with the rest
        using var onPath = new WalletRpcOnPath(root);
        s.RequireReview("settings.json is missing, so the way Xrypt connects (Tor, proxy) is unknown.");
        (s.RouteUnknown, s.BridgesUnknown) = (true, true);
        Task<Xrypt.Engine.Rpc.MoneroWalletService> beside = app.CreateHelperServiceAsync(Remote, CancellationToken.None);
        bool held = Finished(beside, 15) && beside.Exception?.InnerException is TorNotReadyException; // Settings are one password away
        bool refused = !onPath.MayRun();
        File.Delete(path);
        bool runs = onPath.MayRun() && s.PinnedPrograms.Count == 0;

        var shell = new MainWindowViewModel(new UnlockViewModel());
        shell.ShowUnlockForCheck(new AttemptLimiter(Path.Combine(root, "attempts.json")));
        ((UnlockViewModel)shell.Current).SetUpNewVaultCommand.Execute(null);
        var create = shell.Current as CreateWalletViewModel;
        Task<Xrypt.Engine.Rpc.MoneroWalletService> helper = app.CreateHelperServiceAsync(Remote, CancellationToken.None);
        bool made = Finished(helper, 15) && helper.IsCompletedSuccessfully && helper.Result.IsOffline;
        string? seedProblem = onPath.MakeSeed(app, Remote);
        if (create is not null)
        {
            Run(create.SealVaultAsync(new WalletCredentials { Network = MoneroNetwork.Stagenet, Mnemonic = "words", DaemonAddress = Remote, EphemeralWalletPassword = "secret" },
                null, "a-new-vault-password-1".ToCharArray(), null), 120);
        }

        bool settingsOpen = false, ended = false;
        if (shell.Current is UnlockViewModel unlock)
        {
            unlock.Password.Set("a-new-vault-password-1");
            refused &= !onPath.MayRun(); // Settings open with the new password now, and the review comes first
            Run(unlock.UnlockCommand.ExecuteAsync(null), 60);
            var wallet = shell.Current as WalletViewModel;
            shell.OpenSettingsCommand.Execute(null);
            if (shell.Current is SettingsViewModel settings)
            {
                settingsOpen = settings.CanSave && settings.NetworkMode == 1 && s.NeedsReview;
                Run(settings.SaveCommand.ExecuteAsync(null));
                TorSettles();
                ended = !s.NeedsReview && s.BridgesUnknown && starts.Count == 0 && onPath.MayRun() && s.PinnedPrograms.Count == 1;
            }

            if (wallet is not null)
            {
                Run(wallet.LockCommand.ExecuteAsync(null), 60);
            }
        }

        s.PinnedPrograms.Clear();
        foreach ((string program, string hash) in pins)
        {
            s.PinnedPrograms[program] = hash;
        }

        Expect(held && create is not null && made && refused && runs && seedProblem is null && settingsOpen && ended && VaultStore.KeptCopies(path).Count == 1,
            "Lost settings and vault ok: a new vault is set up without the lost one's password, and leads to the review in Settings.",
            $"Lost settings and vault: node held beside a vault={held}, create screen={create is not null}, made without a node={made}, monero-wallet-rpc on PATH refused beside a vault={refused}, " +
            $"runs without one={runs}, seed: {seedProblem ?? "made"}, Settings to review={settingsOpen}, " +
            $"review ended, the program recorded and Tor waits for bridges={ended}, copies kept {VaultStore.KeptCopies(path).Count}");
    });

    /// <summary>Puts a stand-in for monero-wallet-rpc on PATH, where it is found when none was chosen or installed. A real one, where
    /// PATH had it, starts for <see cref="MakeSeed"/>.</summary>
    private sealed class WalletRpcOnPath : IDisposable
    {
        private readonly string? _path = Environment.GetEnvironmentVariable("PATH");
        private readonly string _standIn;

        public WalletRpcOnPath(string root)
        {
            string folder = Directory.CreateDirectory(Path.Combine(root, "bin")).FullName;
            _standIn = Path.Combine(folder, ExecutableLocator.WalletRpcFileName);
            File.WriteAllText(_standIn, "#!/bin/sh");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(_standIn, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            Environment.SetEnvironmentVariable("PATH", folder);
        }

        public bool MayRun() => AppServices.Instance.WalletRpcBinaryPath == _standIn && ReleaseVerifier.Policy!.PinnedHash(_standIn) == ReleaseVerifier.Sha256Hex(_standIn);

        /// <summary>Returns what kept the real program from making a seed, or null.</summary>
        public string? MakeSeed(AppServices app, string daemon)
        {
            string? standIn = Environment.GetEnvironmentVariable("PATH");
            Environment.SetEnvironmentVariable("PATH", _path);
            try
            {
                if (app.WalletRpcBinaryPath.Length == 0)
                {
                    Console.WriteLine("  (monero-wallet-rpc is not on PATH, so no seed was made)");
                    return null;
                }

                Task<string> made = Task.Run(async () =>
                {
                    await using MoneroWalletService service = await app.CreateHelperServiceAsync(daemon, CancellationToken.None);
                    return (await service.GenerateNewWalletAsync(MoneroNetwork.Stagenet, daemon)).Mnemonic;
                });
                return !Finished(made, 120) ? "not finished" : made.IsCompletedSuccessfully ? (made.Result.Split(' ').Length == 25 ? null : "no seed") : made.Exception!.InnerException!.Message;
            }
            finally
            {
                Environment.SetEnvironmentVariable("PATH", standIn);
            }
        }

        public void Dispose() => Environment.SetEnvironmentVariable("PATH", _path);
    }

    /// <summary>Stands in for the user's SOCKS proxy and for every node behind it: it answers TLS with a certificate no authority
    /// vouches for, and get_info with a height.</summary>
    private sealed class SelfSignedNode : IDisposable
    {
        public const ulong Height = 3_300_000;

        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly X509Certificate2 _certificate;
        private int _handshakes;

        public SelfSignedNode()
        {
            using RSA key = RSA.Create(2048);
            var request = new CertificateRequest("CN=node.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using X509Certificate2 made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            _certificate = X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null); // Windows serves TLS only with a loaded key
            _listener.Start();
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    TcpClient client = await _listener.AcceptTcpClientAsync();
                    _ = Task.Run(() => ServeAsync(client));
                }
            });
        }

        public string Address => $"127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

        public int Handshakes => Volatile.Read(ref _handshakes);

        private async Task ServeAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    NetworkStream stream = client.GetStream();
                    await stream.ReadExactlyAsync(new byte[8]);
                    var one = new byte[1];
                    for (int texts = 0; texts < 2;) // the user id, then the name of the node
                    {
                        await stream.ReadExactlyAsync(one);
                        texts += one[0] == 0 ? 1 : 0;
                    }

                    await stream.WriteAsync(new byte[] { 0, 0x5A, 0, 0, 0, 0, 0, 0 });
                    await using var tls = new SslStream(stream);
                    Interlocked.Increment(ref _handshakes);
                    await tls.AuthenticateAsServerAsync(_certificate);
                    if (await tls.ReadAsync(new byte[4096]) > 0)
                    {
                        string body = $"{{\"height\":{Height},\"target_height\":{Height},\"synchronized\":true}}";
                        await tls.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}"));
                        await tls.FlushAsync();
                    }
                }
                catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException or System.Security.Authentication.AuthenticationException)
                {
                    // the program ended the connection
                }
            }
        }

        public void Dispose()
        {
            _listener.Stop();
            _certificate.Dispose();
        }
    }

    /// <summary>A node with a certificate of its own gives the height a new wallet starts from. Test and the startup screen take it
    /// for what it is: an .onion node like any other, and one elsewhere as a node that answers and is not confirmed.</summary>
    private static void CheckNodesWithTheirOwnCertificate() => WithOwnSettings((s, _, _) =>
    {
        const string Onion = "https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089", Clearnet = "https://node.example:18089";
        using var node = new SelfSignedNode();
        s.ProxyAddress = node.Address;
        var failed = new List<string>();
        foreach (string address in new[] { Onion, Clearnet })
        {
            Task<(ulong Tip, bool NodeSyncing)> create = new CreateWalletViewModel().GetTipHeightAsync(address);
            Task<(ulong Tip, bool NodeSyncing)> add = AddWalletViewModel.GetTipHeightAsync(address, CancellationToken.None);
            Run(Task.WhenAll(create, add), 60);
            if (create.Result.Tip != SelfSignedNode.Height || add.Result.Tip != SelfSignedNode.Height)
            {
                failed.Add($"{address}: heights {create.Result.Tip} and {add.Result.Tip}");
            }

            var settings = new SettingsViewModel { DefaultDaemonAddress = address };
            Run(settings.TestDaemonCommand.ExecuteAsync(null), 60);
            var startup = new StartupViewModel(preview: true);
            int before = node.Handshakes;
            Run(startup.ReachNodeAsync(address, node.Address), 60);
            bool said = address == Onion
                ? settings.DaemonTestOk && settings.DaemonTestResult.Contains("3300000", StringComparison.Ordinal) && startup.Detail.StartsWith("Node answered", StringComparison.Ordinal)
                : !settings.DaemonTestOk && settings.DaemonTestResult.StartsWith("The node answers with a certificate that no authority confirms", StringComparison.Ordinal)
                  && startup.Detail.EndsWith("answers with a certificate that no authority confirms.", StringComparison.Ordinal);
            if (!said || node.Handshakes != before + (address == Onion ? 1 : 2)) // one question, and one more that reads the certificate nobody confirms
            {
                failed.Add($"{address}: Test '{settings.DaemonTestResult}', startup '{startup.Detail}' after {node.Handshakes - before} tries");
            }
        }

        Expect(failed.Count == 0, "Own certificates ok: such a node gives a new wallet its height, and Test and the startup screen say what is true of it.",
            "Own certificates: " + string.Join("; ", failed));
    });
}
