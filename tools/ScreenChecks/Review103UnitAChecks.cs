using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Behaviour checks for the node and route findings of the 1.0.3 review (unit A).</summary>
internal static partial class Program
{
    private static void CheckReview103UnitA()
    {
        var failed = new List<string>();
        CheckUnverifiedTlsNodeIsNotSilent(failed);
        CheckNoNodeSwitchWhileStarting(failed);
        CheckLiveSwitchRechecksPaymentAfterSave(failed);
        CheckReviewStartsFromTor(failed);
        CheckDamagedFileKeptBeforeReviewSave(failed);
        CheckUnfrozenListedCoinStopsAPayment(failed);
        CheckSeedOnlyHereNotice(failed);
        Expect(failed.Count == 0,
            "Review 1.0.3 unit A ok: an https node whose certificate the check refuses is not counted as silent; no node switch while the wallet starts; a live switch rechecks a payment after the save; a settings review starts from Tor; a file damaged after start is kept as .bad before a save replaces it; a frozen coin the backend holds unfrozen stops a payment; a stored passphrase with an emoji gets a closable notice in Backup in place of \"restores anywhere\".",
            "Review 1.0.3 unit A: " + string.Join("; ", failed));
    }

    /// <summary>S1-02: the wallet backend accepts any certificate of an https node, while the program's own node check
    /// verifies it, so a self-signed node that syncs well must not read as silent and move the wallet to a backup.</summary>
    private static void CheckUnverifiedTlsNodeIsNotSilent(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) =
            NodeWallet(NodeSeth);
        nodes[NodeSeth] = () => Answer("stagenet");
        var tls = new InvalidOperationException("The TLS connection to the node could not be verified.",
            new HttpRequestException("ssl", new System.Security.Authentication.AuthenticationException("RemoteCertificateChainErrors")));
        vm.ProbeNodeForCheck = (address, _) => nodes.TryGetValue(address, out Func<DaemonProbe>? answer)
            ? Task.FromResult(answer())
            : Task.FromException<DaemonProbe>(tls);
        NodeGoesQuiet(vm, advance, 5);
        if (switched.Count != 0 || secrets.DaemonAddress != NodeStart || vm.FailoverDue)
        {
            failed.Add($"an unverified-TLS node was treated as silent (moved to {string.Join(",", switched)})");
        }
    }

    /// <summary>S1-03: a node chosen while the wallet is still starting would be saved but not used, and the checks of
    /// it would take the route decided for the old node, so the switch is refused until the start ends.</summary>
    private static void CheckNoNodeSwitchWhileStarting(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, _) = NodeWallet();
        nodes[NodeSeth] = () => Answer("stagenet");
        int restarts = 0;
        vm.RestartForCheck = () =>
        {
            restarts++;
            return Task.CompletedTask;
        };
        var starting = new TaskCompletionSource();
        vm.ShowStartingForCheck(starting.Task);
        vm.OpenManageCommand.Execute(null);
        vm.NodeAddress = NodeSeth;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool held = secrets.DaemonAddress == NodeStart && switched.Count == 0 && restarts == 0 && vm.ManageNoticeIsError
                    && vm.ManageNotice.Contains("still starting", StringComparison.Ordinal);

        starting.SetResult();
        vm.NodeAddress = NodeSeth;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool movedAfter = secrets.DaemonAddress == NodeSeth && switched.Count + restarts == 1;
        if (!held || !movedAfter)
        {
            failed.Add($"switch while starting: held={held}, moved once started={movedAfter} '{vm.ManageNotice}'");
        }
    }

    /// <summary>S1-06: a route the settings file did not give holds the default, which means Direct; the review screen
    /// starts from built-in Tor instead, so a plain Save does not turn a Tor user into a direct one. A route the file
    /// stated, Direct included, is shown as it was, also under review.</summary>
    private static void CheckReviewStartsFromTor(List<string> failed)
    {
        AppSettings settings = AppServices.Instance.Settings;
        (bool tor, string proxy) = (settings.UseBuiltInTor, settings.ProxyAddress);
        string dir = Directory.CreateTempSubdirectory("xrt-s106-").FullName;
        try
        {
            // Each case: the file, whether a vault is beside it, and whether the review screen should start on Tor.
            (string Name, string? Json, bool Vault, bool Tor)[] cases =
            [
                ("explicit Direct kept in review", "{\"UseBuiltInTor\": false, \"ProxyAddress\": \"\", \"ReviewPending\": \"A check.\"}", false, false),
                ("explicit Direct with a lost value", "{\"UseBuiltInTor\": false, \"ProxyAddress\": \"\", \"AutoLockMinutes\": \"ten\"}", false, false),
                ("route missing from the file", "{\"AutoLockMinutes\": \"ten\"}", false, true),
                ("route of the wrong type", "{\"UseBuiltInTor\": \"true\", \"ProxyAddress\": \"\"}", false, true),
                ("damaged file", "{ not json", false, true),
                ("file missing beside a vault", null, true, true),
            ];
            foreach ((string name, string? json, bool vault, bool wantTor) in cases)
            {
                string path = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".json");
                if (json is not null)
                {
                    File.WriteAllText(path, json);
                }

                AppSettings read = AppSettings.LoadForStart(path, vault);
                settings.UseBuiltInTor = read.UseBuiltInTor;
                settings.ProxyAddress = read.ProxyAddress;
                settings.RequireReview("A check: " + name + ".");
                settings.RouteUnknown = read.RouteUnknown;
                int mode = new SettingsViewModel().NetworkMode;
                if (!read.NeedsReview || mode != (wantTor ? 1 : 0))
                {
                    failed.Add($"{name}: review={read.NeedsReview}, route unknown={read.RouteUnknown}, screen starts on mode {mode}");
                }

                settings.ConfirmReview();
            }

            settings.UseBuiltInTor = false;
            settings.ProxyAddress = string.Empty;
            if (new SettingsViewModel().NetworkMode != 0)
            {
                failed.Add("Direct read well does not show Direct");
            }
        }
        finally
        {
            settings.ConfirmReview();
            (settings.UseBuiltInTor, settings.ProxyAddress) = (tor, proxy);
            AppSettings.Load(Path.Combine(dir, "none.json")); // clears the recovered notice the cases left
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>S1-07: a file that became damaged after the start is kept as settings.json.bad before a save during the
    /// review replaces it, and a different damaged copy already kept is never overwritten.</summary>
    private static void CheckDamagedFileKeptBeforeReviewSave(List<string> failed)
    {
        string dir = Directory.CreateTempSubdirectory("xrt-s107-").FullName;
        try
        {
            string path = Path.Combine(dir, "settings.json");
            File.WriteAllText(path, "{ \"UseBuiltInTor\": true }");
            AppSettings s = AppSettings.Load(path);
            s.RequireReview("A check.");
            const string Damaged = "{\"UseBuiltInTor\":tr";
            File.WriteAllText(path, Damaged); // edited by hand while the program runs
            s.WindowWidth = 700;
            s.Save(path);
            bool kept = File.Exists(path + ".bad") && File.ReadAllText(path + ".bad") == Damaged;

            const string Other = "{\"ProxyAddress\":";
            File.WriteAllText(path, Other);
            s.Save(path);
            bool notOverwritten = File.ReadAllText(path + ".bad") == Damaged && File.ReadAllText(path) == Other;
            if (!kept || !notOverwritten)
            {
                failed.Add($"damaged settings: kept as .bad={kept}, other damage left alone={notOverwritten}");
            }
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>S2-05: a listed coin that the backend holds but did not freeze stops a payment, while one the scan never
    /// found does not.</summary>
    private static void CheckUnfrozenListedCoinStopsAPayment(List<string> failed)
    {
        const string A = "aa", B = "bb";
        OwnedOutput Coin(string keyImage, bool frozen) => new() { KeyImage = keyImage, Frozen = frozen };
        bool stops = WalletViewModel.ListedCoinLeftUnfrozen([A, B], [Coin(A, true), Coin(B, false)]);
        bool notFound = !WalletViewModel.ListedCoinLeftUnfrozen([A, B], [Coin(A, true), Coin("cc", false)]);
        bool allFrozen = !WalletViewModel.ListedCoinLeftUnfrozen([A], [Coin(A, true)]);
        if (!stops || !notFound || !allFrozen)
        {
            failed.Add($"frozen coins: present and unfrozen stops={stops}, never found passes={notFound}, all frozen passes={allFrozen}");
        }
    }

    /// <summary>S1-13: a payment opened for review while the vault saves a live switch keeps its node.</summary>
    private static void CheckLiveSwitchRechecksPaymentAfterSave(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, _) = NodeWallet();
        nodes[NodeSeth] = () => Answer("stagenet");

        // The backend already takes the route SethForPrivacy needs, so the switch is live (set_daemon), not a restart.
        string route = Xrypt.App.AppServices.Instance.DescribeRoute(NodeSeth);
        vm.ShowRouteForPreview(route, proxy: WalletViewModel.IsProxiedRoute(route) ? "127.0.0.1:9050" : null);
        int restarts = 0;
        vm.RestartForCheck = () =>
        {
            restarts++;
            return Task.CompletedTask;
        };
        int saves = 0;
        vm.SaveForCheck = () =>
        {
            if (saves++ == 0)
            {
                vm.ShowSendConfirm = true; // Review is pressed while the vault seals the change
            }

            return Task.FromResult<string?>(null);
        };
        vm.OpenManageCommand.Execute(null);
        vm.NodeAddress = NodeSeth;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        vm.ShowSendConfirm = false;
        bool held = secrets.DaemonAddress == NodeStart && switched.Count == 0 && restarts == 0 && saves == 2 && vm.ManageNoticeIsError;

        // Without a review the same switch goes through live, so the check above did take the live path.
        saves = 2;
        vm.NodeAddress = NodeSeth;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool live = secrets.DaemonAddress == NodeSeth && switched.SequenceEqual([NodeSeth]) && restarts == 0;
        if (!held || !live)
        {
            failed.Add($"live switch during a review: held={held}, live otherwise={live}, saves={saves} '{vm.ManageNotice}'");
        }
    }

    /// <summary>S3-01: a seed passphrase with a character above U+FFFF, stored by Xrypt 1.0.2 or earlier, restores a
    /// different wallet in other Monero software. Backup says so in a notice that can be closed, and its note no longer
    /// says the seed restores the wallet anywhere; a wallet without such a passphrase keeps the usual note.</summary>
    private static void CheckSeedOnlyHereNotice(List<string> failed)
    {
        foreach (bool astral in new[] { true, false })
        {
            WalletProfile profile = SampleProfile();
            profile.Wallets[0].SeedOffset = astral ? "lantern " + char.ConvertFromUtf32(0x1F511) : "lantern";
            WalletViewModel vm = Fill(ProfileViewModel.ForPreview(profile).Start());
            Avalonia.Controls.Window window = ShowWallet(vm);
            try
            {
                vm.OpenManageCommand.Execute(null);
                Settle();
                ShowManageSection(vm, 2);
                Avalonia.Controls.Border? notice = FindIn<Avalonia.Controls.Border>(window, "Manage.SeedOnlyHere");
                Xrypt.App.Controls.HelpNote? note = Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(window)
                    .OfType<Xrypt.App.Controls.HelpNote>().FirstOrDefault(n => n.InfoId == "Manage.Backup.Info");
                bool shown = notice is { IsEffectivelyVisible: true };
                string summary = note?.Summary ?? string.Empty;
                string detail = note?.Detail ?? string.Empty;
                if (astral)
                {
                    Avalonia.Controls.Button? close = notice is null ? null : CloseButtons.CloseButtonOf(notice);
                    close?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Avalonia.Controls.Button.ClickEvent));
                    Pump(100);
                    bool closed = notice is { IsVisible: false };
                    if (!shown || close is null || !closed || !summary.Contains("only in Xrypt", StringComparison.Ordinal)
                        || detail.Contains("Any Monero wallet", StringComparison.Ordinal) || !detail.Contains("Move the funds to a new wallet", StringComparison.Ordinal))
                    {
                        failed.Add($"emoji passphrase: notice shown={shown}, closable={close is not null}, closed={closed}, note '{summary}' / '{detail}'");
                    }
                }
                else if (shown || summary.Contains("only in Xrypt", StringComparison.Ordinal) || !detail.Contains("Any Monero wallet can restore this wallet from the seed and its passphrase", StringComparison.Ordinal))
                {
                    failed.Add($"plain passphrase: notice shown={shown}, note '{summary}' / '{detail}'");
                }
            }
            finally
            {
                window.Close();
            }
        }
    }
}
