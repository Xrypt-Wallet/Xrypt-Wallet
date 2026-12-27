using System.Net;
using System.Net.Sockets;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks what happens when Settings open over a screen that is still at work (the startup splash, a new vault being
/// written, a wallet being added), what a missing vault file changes, and the names of the shortcuts.</summary>
internal static partial class Program
{
    private static void CheckSetupFlows(string outDir)
    {
        CheckSplashEndsUnderSettings();
        CheckMissingVaultKeepsTheRoute(outDir);
        CheckMissingVaultKeepsAPaymentLink();
        CheckNoSettingsWhileTheVaultIsWritten();
        CheckWalletAddedUnderSettings();
        CheckUnsavedBackendChoice();
        CheckShortcutNames();
    }

    /// <summary>The splash asks the node over the route it read at the start. Settings opened over it can change that route, so
    /// the splash asks nothing more.</summary>
    private static void CheckSplashEndsUnderSettings()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the wallet backend of this check is a shell script
        }

        AppServices app = AppServices.Instance;
        AppSettings settings = app.Settings;
        string vault = app.VaultPath;
        (bool Offline, bool Tor, string Proxy, string Rpc, string Node) before =
            (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress, settings.WalletRpcBinaryPath, settings.DefaultDaemonAddress);
        string root = Directory.CreateTempSubdirectory("xrtsplash_").FullName;
        string rpc = StubWalletRpc(root);
        var node = new TcpListener(IPAddress.Loopback, 0);
        node.Start();
        int asked = 0;
        _ = AnswerNothingAsync(node, () => Interlocked.Increment(ref asked));
        try
        {
            app.VaultPath = Path.Combine(root, "wallets.dat");
            app.PinProgram(rpc);
            (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress, settings.WalletRpcBinaryPath) = (false, false, string.Empty, rpc);
            settings.DefaultDaemonAddress = $"http://127.0.0.1:{((IPEndPoint)node.LocalEndpoint).Port}";

            var shell = new MainWindowViewModel();
            bool reached = PumpUntil(() => Volatile.Read(ref asked) > 0, 30) && shell.Current is StartupViewModel;
            shell.OpenSettingsCommand.Execute(null);
            Pump(300); // a request already on its way arrives
            int atSettings = Volatile.Read(ref asked);
            var open = shell.Current as SettingsViewModel;
            if (open is not null)
            {
                open.NetworkMode = 3;
                Run(open.SaveCommand.ExecuteAsync(null));
            }

            Pump(4000); // the splash waits 1.5 s between two tries
            int after = Volatile.Read(ref asked) - atSettings;
            bool stays = ReferenceEquals(shell.Current, open);
            open?.CloseCommand.Execute(null);
            bool goesOn = shell.Current is CreateWalletViewModel;
            EndIdleWatch(shell);
            Expect(reached && settings.StayOffline && after == 0 && stays && goesOn,
                "Splash ok: it asks the node nothing more once Settings open over it, and closing them goes on to the next screen.",
                $"Splash under Settings: node asked first={reached}, No connection saved={settings.StayOffline}, asked again after it {after} times, Settings stay={stays}, next screen after them={goesOn}");
        }
        finally
        {
            node.Stop();
            (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress, settings.WalletRpcBinaryPath, settings.DefaultDaemonAddress) = before;
            settings.PinnedPrograms.Remove(rpc);
            app.SaveSettings();
            app.VaultPath = vault;
            Directory.Delete(root, recursive: true);
        }
    }

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static string StubWalletRpc(string folder)
    {
        string bin = Path.Combine(folder, "monero-wallet-rpc");
        File.WriteAllText(bin, "#!/bin/sh\necho \"Monero 'Fluorine Fermi' (v0.18.4.0-release)\"\n");
        File.SetUnixFileMode(bin, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return bin;
    }

    /// <summary>Takes each connection, counts it and closes it, as a node that is down behind an open port.</summary>
    private static async Task AnswerNothingAsync(TcpListener node, Action connected)
    {
        try
        {
            while (true)
            {
                using TcpClient client = await node.AcceptTcpClientAsync().ConfigureAwait(false);
                connected();
            }
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException or InvalidOperationException)
        {
            // the check is over
        }
    }

    /// <summary>One turn of the idle watch off the create screen, and off Settings opened from the lock screen, stops its timer,
    /// which would otherwise clear every secret field of the process ten minutes later, in whichever check runs then.</summary>
    private static void EndIdleWatch(MainWindowViewModel shell)
    {
        shell.Current = new NothingShown();
        shell.CloseIdleLockedSettings();
    }

    /// <summary>Runs <paramref name="check"/> on a folder of its own, where the vault file is gone and its copy is not.</summary>
    private static void WithMissingVault(Action<string, AttemptLimiter> check)
    {
        AppServices app = AppServices.Instance;
        string saved = app.VaultPath;
        string root = Directory.CreateTempSubdirectory("xrtmissing_").FullName;
        try
        {
            string path = app.VaultPath = Path.Combine(root, "wallets.dat");
            using (PinnedSecret main = PinnedSecret.FromPassword("sample recovery password".ToCharArray()))
            {
                VaultStore.Create(path, main, new WalletCredentials { Mnemonic = "sample" }, argon: new VaultCipher.Argon2Parameters(19_456, 2, 1)).Unlock(main);
            }

            File.Delete(path);
            check(path, new AttemptLimiter(Path.Combine(root, "attempts.json")));
        }
        finally
        {
            app.VaultPath = saved;
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>While a copy of a missing vault is here, the route is not offered without the password: not on the create screen
    /// opened from its lock screen, and not on the startup setup card. A new vault made there still saves the route.</summary>
    private static void CheckMissingVaultKeepsTheRoute(string outDir)
    {
        AppServices app = AppServices.Instance;
        AppSettings settings = app.Settings;
        (bool Tor, string Proxy) before = (settings.UseBuiltInTor, settings.ProxyAddress);
        string? kept = File.Exists(app.SettingsPath) ? File.ReadAllText(app.SettingsPath) : null;
        try
        {
            WithMissingVault((path, guard) =>
            {
                (settings.UseBuiltInTor, settings.ProxyAddress) = (true, string.Empty);
                var shell = new MainWindowViewModel(new UnlockViewModel(guard: guard));
                shell.ShowUnlockForCheck(guard);
                var window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
                window.Show();
                Settle();
                bool hidden;
                bool cardHidden;
                bool unchanged;
                bool written;
                try
                {
                    ((UnlockViewModel)shell.Current).SetUpNewVaultCommand.Execute(null);
                    Settle();
                    var create = (CreateWalletViewModel)shell.Current;
                    SaveFrame(window, outDir, "create-missing-vault");
                    hidden = create is { CanGoBack: true, Route.Offered: false } && FindIn<RadioButton>(window, "FirstRun.Direct") is not { IsEffectivelyVisible: true };
                    create.Route.RouteMode = 0;
                    unchanged = settings.UseBuiltInTor;

                    shell.Current = StartupNeedsBackend();
                    Settle();
                    cardHidden = Visible(window, "Startup.BackendSetup") && !Visible(window, "FirstRun.Direct");

                    File.Delete(app.SettingsPath);
                    Task seal = create.SealVaultAsync(new WalletCredentials { Mnemonic = "sample" }, null, "a long sample password".ToCharArray(), null);
                    Run(seal, 120);
                    AppSettings next = AppSettings.LoadForStart(app.SettingsPath, vaultExists: true);
                    written = File.Exists(path) && next is { UseBuiltInTor: true, NeedsReview: false };
                }
                finally
                {
                    window.Close();
                    EndIdleWatch(shell);
                }

                Expect(hidden && unchanged && cardHidden && written,
                    "Missing vault route ok: neither the create screen nor the setup card offers a route while a copy of the vault is here, and a new vault keeps the one in use.",
                    $"Missing vault route: not on the create screen={hidden}, a choice changes nothing={unchanged}, not on the setup card={cardHidden}, saved with a new vault={written}");
            });
        }
        finally
        {
            (settings.UseBuiltInTor, settings.ProxyAddress) = before;
            File.Delete(app.SettingsPath);
            if (kept is not null)
            {
                File.WriteAllText(app.SettingsPath, kept);
            }
        }
    }

    /// <summary>A monero: link opened while the vault file is missing waits for the unlock that restores its copy, as with the
    /// vault in place, and the Browser link is told that Xrypt is locked.</summary>
    private static void CheckMissingVaultKeepsAPaymentLink() => WithMissingVault((_, guard) =>
    {
        var shell = new MainWindowViewModel(new UnlockViewModel(guard: guard));
        shell.ShowUnlockForCheck(guard);
        PaymentOffer offer = shell.OfferPayment(new OutsidePayment("monero:" + SampleAddress('4', 3) + "?tx_amount=0.5", CompanionCaller.Link, string.Empty));
        string note = ((UnlockViewModel)shell.Current).PendingRequestNote;
        string state = shell.StatusForCompanion().State;
        Task<CompanionAddress> address = shell.AddressForCompanionAsync(CompanionCaller.Chrome, string.Empty, "https://shop.example");
        Run(address);
        Expect(offer == PaymentOffer.AfterUnlock && note.StartsWith("A payment request is waiting", StringComparison.Ordinal) && state == "locked"
               && address.Result.Error?.Code == CompanionErrors.Locked,
            "Missing vault link ok: a payment link waits for the unlock, and the browser is told that Xrypt is locked.",
            $"Missing vault link: offer={offer}, lock screen says '{note}', state for the browser={state}, address refused with '{address.Result.Error?.Code}'");
    });

    /// <summary>Settings do not open while the first vault is written, because the lock screen that follows would take their
    /// place. The button is there again on the lock screen, and works.</summary>
    private static void CheckNoSettingsWhileTheVaultIsWritten()
    {
        AppServices app = AppServices.Instance;
        string saved = app.VaultPath;
        string root = Directory.CreateTempSubdirectory("xrtwriting_").FullName;
        var shell = new MainWindowViewModel(new StartupViewModel(preview: true));
        var window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
        try
        {
            app.VaultPath = Path.Combine(root, "wallets.dat");
            window.Show();
            shell.OpenSettingsCommand.Execute(null);
            ((SettingsViewModel)shell.Current).CloseCommand.Execute(null); // the shell builds the create screen, as after the splash
            Settle();
            var create = (CreateWalletViewModel)shell.Current;
            Button gear = Find<Button>(window, "Shell.Settings");
            bool there = gear.IsEffectivelyVisible;
            Task seal = create.SealVaultAsync(new WalletCredentials { Mnemonic = "sample" }, null, "a long sample password".ToCharArray(), null);
            bool under = !seal.IsCompleted && !gear.IsEffectivelyVisible;
            shell.OpenSettingsCommand.Execute(null);
            under &= ReferenceEquals(shell.Current, create) && !shell.SettingsOpen;
            Run(seal, 120);
            Settle();
            bool back = shell.Current is UnlockViewModel && gear.IsEffectivelyVisible;
            shell.OpenSettingsCommand.Execute(null);
            bool works = shell.Current is SettingsGateViewModel;
            Expect(there && under && back && works,
                "Vault being written ok: Settings wait for it, and their button is on the lock screen that follows.",
                $"Vault being written: button before={there}, Settings wait={under}, button on the lock screen={back}, it opens the gate={works} ({shell.Current.GetType().Name})");
        }
        finally
        {
            window.Close();
            EndIdleWatch(shell);
            app.VaultPath = saved;
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>A wallet whose adding finishes while Settings are open is on screen when they close, and not the emptied form,
    /// which asks for another wallet. A form that added nothing comes back as it was.</summary>
    private static void CheckWalletAddedUnderSettings()
    {
        ProfileViewModel profile = ProfileViewModel.ForPreview(SampleProfile());
        var shell = new MainWindowViewModel(new UnlockViewModel());
        shell.AttachProfile(profile);
        profile.AddWalletCommand.Execute(null);
        var idle = (AddWalletViewModel)shell.Current;
        idle.Name = "Typed before Settings";
        shell.OpenSettingsCommand.Execute(null);
        ((SettingsViewModel)shell.Current).CloseCommand.Execute(null);
        bool kept = ReferenceEquals(shell.Current, idle) && idle.Name == "Typed before Settings";

        int count = profile.Profile.Wallets.Count;
        idle.DaemonAddress = "http://127.0.0.1:9";
        idle.ShowGeneratedForCheck(SampleSeed, 100);
        idle.SeedBackedUp = true;
        Task adding = idle.AddCommand.ExecuteAsync(null);
        bool under = !adding.IsCompleted;
        shell.OpenSettingsCommand.Execute(null);
        Run(adding, 60);
        bool settingsStay = shell.Current is SettingsViewModel && profile.Profile.Wallets.Count == count + 1;
        ((SettingsViewModel)shell.Current).CloseCommand.Execute(null);
        bool shown = shell.Current is WalletViewModel wallet && ReferenceEquals(wallet, profile.Active) && wallet.WalletId == profile.Profile.Wallets[^1].Id;
        Expect(kept && under && settingsStay && shown,
            "Add under Settings ok: a wallet added while Settings are open is on screen when they close, and an unfinished form comes back.",
            $"Add under Settings: unfinished form kept={kept}, still adding when Settings opened={under}, added behind them={settingsStay} ('{idle.Error}'), on screen after them={shown} ({shell.Current.GetType().Name})");
    }

    /// <summary>When settings.json cannot be written, a monero-wallet-rpc that was installed or picked on the setup card is still
    /// in use, so the card says that and not that the install or the test failed, and stays to be read.</summary>
    private static void CheckUnsavedBackendChoice()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the wallet backend of this check is a shell script
        }

        AppServices app = AppServices.Instance;
        string path = app.SettingsPath, aside = path + ".aside", vault = app.VaultPath, rpcBefore = app.Settings.WalletRpcBinaryPath;
        string root = Directory.CreateTempSubdirectory("xrtunsaved_").FullName;
        string rpc = StubWalletRpc(root);
        bool had = File.Exists(path);
        if (had)
        {
            File.Move(path, aside);
        }

        Directory.CreateDirectory(path); // no file can take this place
        StartupViewModel? startup = null;
        try
        {
            app.VaultPath = Path.Combine(root, "wallets.dat");
            app.Settings.WalletRpcBinaryPath = Path.Combine(root, "nothing-here");
            startup = new StartupViewModel { BrowseHandler = () => Task.FromResult<string?>(rpc) };
            bool asks = PumpUntil(() => startup.NeedsBackend, 30);

            const string Unsaved = "It is in use now, but the choice could not be saved for the next start: ";
            Run(startup.ChooseOwnCopyCommand.ExecuteAsync(null));
            string picked = startup.ChooseResult;
            bool pickedInUse = picked.StartsWith(Unsaved, StringComparison.Ordinal) && app.Settings.WalletRpcBinaryPath == rpc;

            app.Settings.WalletRpcBinaryPath = Path.Combine(root, "nothing-here");
            startup.Setup.Use(new InstalledWalletRpc(rpc, "0.18.4.0", "Monero 'Fluorine Fermi' (v0.18.4.0-release)"));
            string installed = startup.Setup.ResultText;
            bool installedInUse = startup.Setup.Succeeded && installed.Contains(" is installed. ", StringComparison.Ordinal)
                                  && installed.Contains(Unsaved, StringComparison.Ordinal) && app.Settings.WalletRpcBinaryPath == rpc;
            Pump(2600); // a saved install goes on after 2 s
            bool stays = startup.NeedsBackend;
            Expect(asks && pickedInUse && installedInUse && stays,
                "Unsaved backend ok: the setup card says that the program is in use and only its choice was not saved.",
                $"Unsaved backend: card shown={asks}, picked in use={pickedInUse} ('{picked}'), installed in use={installedInUse} ('{installed}'), the card stays={stays}");
        }
        finally
        {
            startup?.Leave();
            app.Settings.WalletRpcBinaryPath = rpcBefore;
            app.Settings.PinnedPrograms.Remove(rpc);
            app.VaultPath = vault;
            Directory.Delete(path, recursive: true);
            if (had)
            {
                File.Move(aside, path);
            }

            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>Every text that names a shortcut names the key of the system: on macOS only Cmd works.</summary>
    private static void CheckShortcutNames()
    {
        string word = Shortcuts.Command;
        var wrong = new List<string>();
        int named = 0;
        try
        {
            Shortcuts.Command = "Cmd";
            foreach (ViewModelBase screen in new ViewModelBase[] { new UnlockViewModel(), Wallet(), AddWalletNew(), new SettingsViewModel() })
            {
                var window = new MainWindow { DataContext = new MainWindowViewModel(screen), Width = 1080, Height = 760 };
                window.Show();
                Settle();
                foreach (Control control in window.GetVisualDescendants().OfType<Control>())
                {
                    foreach (string text in new[] { (control as TextBlock)?.Text, ToolTip.GetTip(control) as string, Avalonia.Automation.AutomationProperties.GetAcceleratorKey(control) }.OfType<string>())
                    {
                        named += text.Contains("Cmd+", StringComparison.Ordinal) ? 1 : 0;
                        if (text.Contains("Ctrl", StringComparison.Ordinal))
                        {
                            wrong.Add($"{screen.GetType().Name}: '{text}'");
                        }
                    }
                }

                window.Close();
            }
        }
        finally
        {
            Shortcuts.Command = word;
        }

        // The lock line, the tooltips of Refresh, Lock and the amounts, and the tooltip and accelerator of six tabs.
        Expect(wrong.Count == 0 && named == 16,
            "Shortcut names ok: with Cmd as the key, no screen names Ctrl.",
            $"Shortcut names: {named} texts name Cmd (expected 16); still Ctrl: {string.Join(", ", wrong)}");
    }
}
