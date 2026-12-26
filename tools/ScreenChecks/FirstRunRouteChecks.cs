using Avalonia;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the route of a first run. A new install starts on the built-in Tor, says so and offers Direct; an
/// existing settings file keeps its choice; and only the Tor download goes direct, which it states.</summary>
internal static partial class Program
{
    /// <summary>Records whether the throwaway profile, with no settings and no vault, started on the built-in Tor. It is read before any check.</summary>
    private static bool FreshProfileOnTor;

    private static void CheckFirstRunRoute(string outDir)
    {
        var failed = new List<string>();
        if (!FreshProfileOnTor)
        {
            failed.Add("a profile with no settings and no vault did not start on the built-in Tor");
        }

        CheckWhatAStartReads(failed);

        AppSettings app = AppServices.Instance.Settings;
        TorController tor = AppServices.Instance.Tor;
        Func<string, string, int, int[], Xrypt.Engine.Tor.TorProcess> newProcess = tor.NewProcess;
        tor.NewProcess = (_, _, _, _) => throw new IOException("no tor in the checks"); // no real tor runs, whatever is on PATH
        (bool torWas, string proxyWas) = (app.UseBuiltInTor, app.ProxyAddress);
        try
        {
            if (VaultStore.Exists(AppServices.Instance.VaultPath))
            {
                failed.Add("the profile has a vault already, so no first run can be shown");
            }

            (app.UseBuiltInTor, app.ProxyAddress) = (true, string.Empty); // the state of a new install
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                string name = theme.ToLowerInvariant();

                // The setup card, shown before monero-wallet-rpc is installed, puts the route ahead of the download that uses it.
                StartupViewModel startup = StartupNeedsBackend();
                var w1 = new MainWindow { DataContext = new MainWindowViewModel(startup), Width = 1080, Height = 760 };
                w1.Show();
                Settle();
                try
                {
                    // The first task, Download & install for Tor, is in the first view. With Direct chosen the install
                    // button of monero-wallet-rpc is, which CheckInstallButtonIsInView covers.
                    ScrollViewer viewer = w1.GetVisualDescendants().OfType<StartupView>().First().GetVisualDescendants().OfType<ScrollViewer>().First();
                    Button torInstall = Find<Button>(w1, "Tor.Install");
                    Rect box = new Rect(torInstall.Bounds.Size).TransformToAABB(torInstall.TransformToVisual(viewer)!.Value);
                    if (!torInstall.IsEffectivelyVisible || box.Top < 0 || box.Bottom > viewer.Bounds.Height)
                    {
                        failed.Add($"{name}: Tor's Download & install at {box.Top:F0}-{box.Bottom:F0} in a {viewer.Bounds.Height:F0} px view");
                    }

                    ScrollToNamed(w1, "Startup.Route", above: 40);
                    Settle();
                    RouteOnScreen(w1, "setup card, " + name, failed);
                    SaveFrame(w1, outDir, "first-run-startup-" + name);
                    CheckAccessibleNames("first-run-startup-" + name, w1);
                    if (theme == AppTheme.Dark)
                    {
                        ChooseThroughTheButtons(w1, startup, failed);
                    }
                }
                finally
                {
                    w1.Close();
                }

                // Create your vault offers the same choice in its first section.
                var create = (CreateWalletViewModel)CreateVault();
                var w2 = new MainWindow { DataContext = new MainWindowViewModel(create), Width = 1080, Height = 760 };
                w2.Show();
                Settle();
                try
                {
                    ScrollToNamed(w2, "Create.Route", above: 120);
                    Settle();
                    RouteOnScreen(w2, "Create your vault, " + name, failed);
                    SaveFrame(w2, outDir, "first-run-create-" + name);
                    CheckAccessibleNames("first-run-create-" + name, w2);
                }
                finally
                {
                    w2.Close();
                }
            }

            CheckRouteSavedWithTheVault(failed);
            CheckSeedCheckSaysTorFirst(failed);

            // With a vault on this computer nothing is offered; Settings change the route, behind the password.
            if (new RouteChoiceViewModel(offered: false) is { Offered: true } or { CanChoose: true } or { NeedsTorInstall: true })
            {
                failed.Add("the route was offered with a vault on this computer");
            }

            // While Tor is chosen and not connected nothing goes direct except the Tor download, which says so.
            (app.UseBuiltInTor, app.ProxyAddress) = (true, string.Empty);
            bool remoteHeld = HeldBack(AppServices.Instance.GetNetworkProxyAsync("http://node.example.org:18089"));
            bool walletHeld = HeldBack(AppServices.Instance.GetWalletProxyAsync("http://node.example.org:18089"));
            bool downloadHeld = HeldBack(AppServices.Instance.GetNetworkProxyAsync(null)); // the download of monero-wallet-rpc

            // A name that only Tor or I2P knows is not looked up by any other route.
            const string Onion = "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18081";
            bool i2pHeld = Refused("http://node.example.i2p:18081");
            (app.UseBuiltInTor, app.ProxyAddress) = (false, string.Empty);
            bool onionHeld = Refused(Onion) && Refused("http://node.example.i2p:18081");
            (app.UseBuiltInTor, app.ProxyAddress) = (false, "127.0.0.1:9150");
            Task<string?> own = AppServices.Instance.GetNetworkProxyAsync(Onion);
            bool ownProxy = Finished(own, 10) && own.IsCompletedSuccessfully && own.Result == "127.0.0.1:9150";
            (app.UseBuiltInTor, app.ProxyAddress) = (true, string.Empty);
            if (!(i2pHeld && onionHeld && ownProxy))
            {
                failed.Add($".i2p held on Tor={i2pHeld}, .onion and .i2p held on Direct={onionHeld}, an own proxy reaches both={ownProxy}");
            }

            Task<string?> local = AppServices.Instance.GetNetworkProxyAsync("http://127.0.0.1:38081");
            bool localDirect = Finished(local, 10) && local.IsCompletedSuccessfully && local.Result is null; // stays on this machine
            bool badge = AppServices.Instance.DescribeRoute("http://node.example.org:18089") == "Tor";
            bool rpcNote = new WalletRpcSetupViewModel().RouteNote.Contains("built-in Tor", StringComparison.Ordinal);
            bool torNote = new TorSetupViewModel().RouteNote.Contains("directly to torproject.org", StringComparison.Ordinal);
            if (!(remoteHeld && walletHeld && downloadHeld && localDirect && badge && rpcNote && torNote))
            {
                failed.Add($"on Tor, not connected: remote held={remoteHeld}, wallet held={walletHeld}, download held={downloadHeld}, " +
                           $"local node direct={localDirect}, badge Tor={badge}, wallet-rpc download via Tor={rpcNote}, Tor download disclosed={torNote}");
            }
        }
        finally
        {
            tor.NewProcess = newProcess;
            tor.ShowForPreview(TorState.Off);
            (app.UseBuiltInTor, app.ProxyAddress) = (torWas, proxyWas);
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0,
            "First run ok: a new install starts on the built-in Tor; its setup card and Create your vault show Tor chosen and Direct as the alternative in both themes, with the Tor install as the one direct download; an existing settings file keeps its route.",
            "First run: " + string.Join("; ", failed));
    }

    /// <summary>Checks what a start reads. No file and no vault is a new install, on Tor; an existing file is kept as it is,
    /// Direct included, and never written; a missing file beside a vault, or an unreadable one, waits for Settings.</summary>
    private static void CheckWhatAStartReads(List<string> failed)
    {
        string dir = Directory.CreateTempSubdirectory("xrtroute_").FullName;
        try
        {
            string path = Path.Combine(dir, "settings.json");
            AppSettings fresh = AppSettings.LoadForStart(path, vaultExists: false);
            if (!fresh.UseBuiltInTor || fresh.NeedsReview || File.Exists(path))
            {
                failed.Add($"new install: Tor={fresh.UseBuiltInTor}, review={fresh.NeedsReview}, file written={File.Exists(path)}");
            }

            AppSettings beside = AppSettings.LoadForStart(path, vaultExists: true);
            if (beside.UseBuiltInTor || !beside.NeedsReview)
            {
                failed.Add($"missing beside a vault: Tor={beside.UseBuiltInTor}, review={beside.NeedsReview}");
            }

            File.WriteAllText(path, "null"); // unreadable, so closed until Settings are saved, and not switched to Tor
            AppSettings damaged = AppSettings.LoadForStart(path, vaultExists: false);
            if (damaged.UseBuiltInTor || !damaged.NeedsReview)
            {
                failed.Add($"unreadable file: Tor={damaged.UseBuiltInTor}, review={damaged.NeedsReview}");
            }

            File.Delete(path + ".bad");
            const string Older = "{ \"AutoLockMinutes\": 20 }"; // a file without the key reads as Direct
            File.WriteAllText(path, Older);
            AppSettings older = AppSettings.LoadForStart(path, vaultExists: false);
            if (older.UseBuiltInTor || older.NeedsReview || older.AutoLockMinutes != 20 || File.ReadAllText(path) != Older)
            {
                failed.Add($"a file without the route: Tor={older.UseBuiltInTor}, review={older.NeedsReview}");
            }

            const string Direct = "{ \"UseBuiltInTor\": false, \"ProxyAddress\": \"\", \"AutoLockMinutes\": 15 }";
            File.WriteAllText(path, Direct);
            foreach (bool vault in new[] { false, true })
            {
                AppSettings kept = AppSettings.LoadForStart(path, vault);
                if (kept.UseBuiltInTor || kept.NeedsReview || kept.AutoLockMinutes != 15 || File.ReadAllText(path) != Direct)
                {
                    failed.Add($"Direct saved (vault={vault}): Tor={kept.UseBuiltInTor}, review={kept.NeedsReview}, file kept={File.ReadAllText(path) == Direct}");
                }
            }

            File.WriteAllText(path, "{ \"UseBuiltInTor\": true }");
            if (!AppSettings.LoadForStart(path, vaultExists: true).UseBuiltInTor)
            {
                failed.Add("Tor saved was not kept");
            }
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>Checks that the route left as offered (Tor, untouched) is saved when the vault is created, so a start right
    /// after finds the vault and its settings on Tor, without waiting for Settings.</summary>
    private static void CheckRouteSavedWithTheVault(List<string> failed)
    {
        AppSettings app = AppServices.Instance.Settings;
        string path = AppServices.Instance.SettingsPath;
        string? kept = File.Exists(path) ? File.ReadAllText(path) : null;
        string dir = Directory.CreateTempSubdirectory("xrtseal_").FullName;
        try
        {
            File.Delete(path); // what a first run leaves when nothing was clicked
            (app.UseBuiltInTor, app.ProxyAddress) = (true, string.Empty);
            var create = (CreateWalletViewModel)CreateVault();
            string vault = Path.Combine(dir, "wallets.dat");
            create.VaultPathForCheck = vault;
            var main = new Xrypt.Engine.Vault.WalletCredentials { Network = Xrypt.Engine.Vault.MoneroNetwork.Stagenet, Mnemonic = "words", DaemonAddress = "http://127.0.0.1:38081" };
            Task seal = create.SealVaultAsync(main, null, "first-run-password-1".ToCharArray(), null);
            bool sealedIn = Finished(seal, 120) && seal.IsCompletedSuccessfully && VaultStore.Exists(vault);
            AppSettings next = AppSettings.LoadForStart(path, vaultExists: true); // the next start, straight after
            if (!sealedIn || !File.Exists(path) || !next.UseBuiltInTor || next.NeedsReview)
            {
                failed.Add($"route with the vault: sealed={sealedIn}, settings written={File.Exists(path)}, next start on Tor={next.UseBuiltInTor}, waiting for Settings={next.NeedsReview}");
            }
        }
        finally
        {
            if (kept is null)
            {
                File.Delete(path);
            }
            else
            {
                File.WriteAllText(path, kept);
            }

            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>Checks that an imported seed checked while Tor is chosen and not connected reports that Tor blocked the
    /// check, and never that the seed is invalid.</summary>
    private static void CheckSeedCheckSaysTorFirst(List<string> failed)
    {
        AppSettings app = AppServices.Instance.Settings;
        (app.UseBuiltInTor, app.ProxyAddress) = (true, string.Empty);
        var create = (CreateWalletViewModel)CreateVault();
        var seed = new Xrypt.Engine.Vault.WalletCredentials { Network = Xrypt.Engine.Vault.MoneroNetwork.Stagenet, Mnemonic = "words", DaemonAddress = "http://node.example.org:38081" };
        Task<(bool ok, string? address)> check = create.ValidateImportedSeedAddressAsync(seed, "seed", CancellationToken.None);
        bool done = Finished(check, 60) && check.IsCompletedSuccessfully && !check.Result.ok;
        string said = create.Error ?? string.Empty;
        if (!done || !said.StartsWith("Tor is not installed or connected yet, so the seed cannot be checked.", StringComparison.Ordinal)
            || said.Contains("does not look valid", StringComparison.Ordinal))
        {
            failed.Add($"seed check with Tor down: refused={done}, said '{said}'");
        }
    }

    /// <summary>Checks Tor chosen, Direct as the alternative with its one sentence, and the install that goes direct and says so.</summary>
    private static void RouteOnScreen(Window window, string where, List<string> failed)
    {
        RadioButton torChoice = Find<RadioButton>(window, "FirstRun.Tor");
        RadioButton direct = Find<RadioButton>(window, "FirstRun.Direct");
        Control install = Find<Control>(window, "FirstRun.TorInstall");
        string directSays = Find<TextBlock>(window, "FirstRun.DirectMeans") is { IsEffectivelyVisible: true } caption ? caption.Text ?? string.Empty : string.Empty;
        string installSays = string.Join(" ", install.GetVisualDescendants().OfType<TextBlock>().Where(t => t.IsEffectivelyVisible).Select(t => t.Text));
        if (torChoice.IsChecked != true || direct.IsChecked != false || !torChoice.IsEffectivelyVisible || !direct.IsEffectivelyVisible)
        {
            failed.Add($"{where}: Tor checked={torChoice.IsChecked}, Direct checked={direct.IsChecked}, shown={torChoice.IsEffectivelyVisible && direct.IsEffectivelyVisible}");
        }

        if (!directSays.Contains("the node sees your IP", StringComparison.Ordinal))
        {
            failed.Add($"{where}: what Direct means: '{directSays}'");
        }

        if (!install.IsEffectivelyVisible || !installSays.Contains("direct download from torproject.org", StringComparison.Ordinal)
            || !OnScreen(window, "Tor.Install"))
        {
            failed.Add($"{where}: the Tor install shown={install.IsEffectivelyVisible}, says '{installSays}'");
        }
    }

    /// <summary>Checks that choosing with the buttons saves the choice at once, and that the download note beside it follows.</summary>
    private static void ChooseThroughTheButtons(Window window, StartupViewModel startup, List<string> failed)
    {
        AppSettings app = AppServices.Instance.Settings;
        string path = AppServices.Instance.SettingsPath;
        Find<RadioButton>(window, "FirstRun.Direct").IsChecked = true;
        Settle();
        bool direct = !app.UseBuiltInTor && startup.Route.RouteMode == 0 && File.Exists(path)
                      && File.ReadAllText(path).Contains("\"UseBuiltInTor\": false", StringComparison.Ordinal)
                      && startup.Setup.RouteNote.Contains("getmonero.org directly", StringComparison.Ordinal)
                      && !OnScreen(window, "FirstRun.TorInstall");
        Find<RadioButton>(window, "FirstRun.Tor").IsChecked = true;
        Settle();
        bool back = app.UseBuiltInTor && startup.Route.RouteMode == 1
                    && File.ReadAllText(path).Contains("\"UseBuiltInTor\": true", StringComparison.Ordinal)
                    && startup.Setup.RouteNote.Contains("built-in Tor", StringComparison.Ordinal)
                    && OnScreen(window, "FirstRun.TorInstall");
        if (!direct || !back)
        {
            failed.Add($"choosing: Direct saved and said={direct}, Tor again saved and said={back}");
        }
    }

    /// <summary>Returns whether the node may not be contacted by the chosen route.</summary>
    private static bool Refused(string node) =>
        Finished(AppServices.Instance.GetNetworkProxyAsync(node), 30) && AppServices.Instance.GetNetworkProxyAsync(node).IsFaulted
        && AppServices.Instance.NodeRouteProblem(node) is { Length: > 0 };

    /// <summary>Returns whether the route was refused (<see cref="TorNotReadyException"/>), meaning nothing was sent at all.</summary>
    private static bool HeldBack(Task<string?> task) =>
        Finished(task, 30) && task.IsFaulted && task.Exception?.InnerException is TorNotReadyException;
}
