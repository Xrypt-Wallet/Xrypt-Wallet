using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Threading;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks of the review of 1.0.10: results that belong to what is typed, the notes of the CSV file, History after a
/// lock ends, the height in a seed backup, input that postpones the idle lock, and what No connection means for an open wallet, a download and a failed save.</summary>
internal static partial class Program
{
    private static void CheckReview110()
    {
        CheckToolsResultsGoWithTheirFields();
        CheckNotesNeverStartAFormula();
        CheckHistoryNoticesALockThatEnded();
        CheckOpenWalletKeepsItsNodeOnNoConnection();
        CheckFailedSaveKeepsTheRoute();
        CheckNoProgramBesideTheAppIsUsed();
        CheckBackupsHoldTheHeightOfTheirSeed();
        CheckInputInEveryWindowCounts();
        CheckFailedSaveKeepsTheReview();
        CheckSignerGoesByTheVault();
        CheckInstallsEndWithoutAConnection();
        CheckNodesThatNeedAnotherRoute();
        CheckLateToolsAnswersAreDropped();
    }

    /// <summary>An open wallet on Direct never moves to a node with an .onion name, by hand or on its own, since the backend
    /// would look the name up in DNS. Secure wallet, Add wallet and the seed check of the first run name the reason.</summary>
    private static void CheckNodesThatNeedAnotherRoute()
    {
        const string Onion = "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:38081";
        AppSettings settings = AppServices.Instance.Settings;
        (bool Offline, bool Tor, string Proxy) before = (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress);
        try
        {
            (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress) = (false, false, string.Empty);
            string why = AppServices.Instance.NodeRouteProblem(Onion)!;
            (WalletViewModel vm, var secrets, var nodes, List<string> switched, Func<long> advance) = NodeWallet(Onion, NodeSeth);
            nodes[NodeSeth] = () => Answer("stagenet");
            vm.OpenManageCommand.Execute(null);
            vm.NodeAddress = Onion;
            Run(vm.ApplyNodeCommand.ExecuteAsync(null));
            bool byHand = switched.Count == 0 && secrets.DaemonAddress == NodeStart && vm.ManageNoticeIsError && vm.ManageNotice.Contains(why, StringComparison.Ordinal);

            // The real way to a node, which refuses before it connects.
            var asked = new List<string>();
            vm.ProbeNodeForCheck = async (address, ct) =>
            {
                if (address != Onion)
                {
                    return nodes[address]();
                }

                try
                {
                    return await vm.ProbeNodeAsync(address, NodeTrust.For(address, null, false), ct, startTor: false);
                }
                catch (Exception ex)
                {
                    asked.Add(ex.GetType().Name);
                    throw;
                }
            };
            NodeGoesQuiet(vm, advance, 4);
            Run(vm.FailOverAsync());
            Expect(byHand && asked.Distinct().SequenceEqual([nameof(NodeNeedsRouteException)]) && switched.Distinct().SequenceEqual([NodeSeth]),
                "Node routes ok: an open wallet on Direct never moves to an .onion node, and the next backup is tried instead.",
                $"Node routes: refused by hand={byHand} ('{vm.ManageNotice}'), asked [{string.Join(", ", asked)}], switched [{string.Join(", ", switched)}]");

            var said = new List<string>();
            foreach (int mode in new[] { 0, 2 })
            {
                ProfileViewModel profile = SecureDemoProfile();
                profile.SecureBase()!.DaemonAddress = Onion;
                var sheet = new SecureWalletViewModel(profile) { RestoreMode = mode };
                sheet.Passphrase.Set("rainy day lantern 9");
                sheet.PassphraseConfirm.Set("rainy day lantern 9");
                Run(sheet.OpenCommand.ExecuteAsync(null), 60);
                said.Add(sheet.Error);
                sheet.CancelCommand.Execute(null);
            }

            AddWalletViewModel add = AddWalletNew();
            add.Mode = 1;
            add.ImportMnemonic = SampleSeed;
            add.Name = "Imported";
            add.DaemonAddress = Onion;
            Run(add.AddCommand.ExecuteAsync(null), 60);
            said.Add(add.Error);

            var first = new CreateWalletViewModel();
            WalletCredentials seed = SampleProfile().Wallets[0];
            seed.DaemonAddress = Onion;
            Run(first.ValidateImportedSeedAddressAsync(seed, "seed", CancellationToken.None), 60);
            said.Add(first.Error);
            Expect(said.All(s => s == why), "Node routes ok: every sheet says why the node cannot be used.", $"Node routes: said [{string.Join("] [", said)}]");
        }
        finally
        {
            (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress) = before;
        }
    }

    /// <summary>An answer that arrives after the fields it was asked with have changed is not shown, and a proof of reserves goes
    /// with its account.</summary>
    private static void CheckLateToolsAnswersAreDropped()
    {
        WalletViewModel vm = Wallet();
        (vm.VerifyTxId, vm.VerifyTxKey, vm.VerifyAddress) = (SampleTxId(1), SampleTxId(2), SampleAddress('5', 40));
        (vm.CheckMessage, vm.CheckMessageAddress, vm.CheckMessageSignature) = ("a", SampleAddress('5', 41), "SigV2x");
        (vm.CheckReserveAddress, vm.CheckReserveMessage, vm.CheckReserveProof) = (SampleAddress('5', 42), "m", "ReserveProofV2x");
        (vm.ReserveAmountText, vm.ReserveMessage) = ("1", "m");
        string Shown() => string.Join("|", vm.VerifyResult.Length > 0, vm.CheckMessageResult.Length > 0, vm.CheckReserveResult.Length > 0, vm.ReserveNotice.Length > 0);
        string Ask(Action change)
        {
            var hold = new TaskCompletionSource();
            vm.HoldAnswersForCheck = hold.Task;
            Task all = Task.WhenAll(vm.VerifyPaymentCommand.ExecuteAsync(null), vm.CheckMessageCommand.ExecuteAsync(null),
                vm.CheckReserveProofCommand.ExecuteAsync(null), vm.CreateReserveProofCommand.ExecuteAsync(null));
            Pump(300);
            change();
            hold.SetResult();
            Run(all, 60);
            return Shown();
        }

        string kept = Ask(() => { });
        string dropped = Ask(() =>
        {
            vm.VerifyTxKey += "1";
            vm.CheckMessage += "1";
            vm.CheckReserveProof += "1";
            vm.ReserveMessage += "1";
        });
        vm.HoldAnswersForCheck = null;
        (vm.ReserveProof, vm.ReserveNotice) = ("proof", "Proves");
        var other = new AccountChoice(vm.AccountIndex + 1, "Other");
        vm.Accounts.Add(other);
        vm.SelectedAccount = other;
        bool gone = vm.ReserveProof.Length == 0 && vm.ReserveNotice.Length == 0;
        Expect(kept == "True|True|True|True" && dropped == "False|False|False|False" && gone,
            "Late tools answers ok: one for other fields is dropped, and a proof of reserves goes with its account.",
            $"Late tools answers: unchanged {kept}, changed {dropped}, proof gone with the account={gone}");
    }

    /// <summary>While the settings wait for review nothing is contacted. A Save that cannot write the file must not end that:
    /// the route of before is the default, which is direct.</summary>
    private static void CheckFailedSaveKeepsTheReview()
    {
        AppSettings settings = AppServices.Instance.Settings;
        string path = AppServices.Instance.SettingsPath, aside = path + ".aside";
        (bool Offline, bool Tor, string Proxy) before = (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress);
        bool had = File.Exists(path);
        if (had)
        {
            File.Move(path, aside);
        }

        var routes = new List<string>();
        try
        {
            foreach (int mode in new[] { 1, 3 })
            {
                (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress) = (false, false, string.Empty);
                settings.RequireReview("settings.json is damaged, so its choices are unknown.");
                (settings.RouteUnknown, settings.BridgesUnknown) = (true, true);
                Directory.CreateDirectory(path); // no file can take this place
                var vm = new SettingsViewModel { NetworkMode = mode };
                Run(vm.SaveCommand.ExecuteAsync(null));
                string route;
                try
                {
                    using var limit = new CancellationTokenSource(2000);
                    route = AppServices.Instance.GetNetworkProxyAsync("http://node.example:18089", limit.Token).GetAwaiter().GetResult() ?? "direct";
                }
                catch (Exception ex)
                {
                    route = ex.GetType().Name;
                }

                routes.Add($"{settings.NeedsReview}/{settings.RouteUnknown}/{settings.BridgesUnknown}/{route}/{vm.SavedMessageOk}");
                Directory.Delete(path, recursive: true);
                Run(vm.SaveCommand.ExecuteAsync(null)); // it can be written again, so the same press now ends the review
                routes.Add($"{settings.NeedsReview}/{settings.StayOffline}");
                File.Delete(path);
            }

            Expect(routes.SequenceEqual(["True/True/True/TorNotReadyException/False", "False/False", "True/True/True/TorNotReadyException/False", "False/True"]),
                "Failed save under review ok: the review and its block stay until the choices are saved.", $"Failed save under review: {string.Join(", ", routes)}");
        }
        finally
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }

            settings.ConfirmReview();
            settings.BridgesUnknown = false;
            (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress) = before;
            File.Delete(path);
            if (had)
            {
                File.Move(aside, path);
            }
        }
    }

    /// <summary>The signer accepts change only for accounts the vault has saved, remembers what it signed over a restart of the
    /// backend, and Create account takes the next account the vault lacks and not the next one of the backend, to which a file from
    /// the other computer can add.</summary>
    private static void CheckSignerGoesByTheVault()
    {
        WalletProfile profile = SampleProfile();
        profile.Wallets[1].SubaddressCounts = new() { [0] = 4, [1] = 7 };
        WalletViewModel vm = OfflineTools(1, offline: true, profile);
        (Func<uint, uint> saved, SignedMemory memory) = vm.OfflineSigner.GoesByForCheck;
        uint[] counts = [saved(0), saved(1), saved(2), saved(1200)];
        bool same = ReferenceEquals(memory, vm.OfflineSigner.GoesByForCheck.Memory);
        vm.AccountCountForCheck = () => 1201;
        Task<uint> next = vm.NextAccountAsync(CancellationToken.None);
        Run(next);
        Expect(counts.SequenceEqual([4u, 7u, 0u, 0u]) && same && next.Result == 2, "Signer ok: it goes by the accounts of the vault, and a new account is the next one the vault lacks.",
            $"Signer: addresses saved [{string.Join(", ", counts)}], one memory={same}, next account={next.Result}");
    }

    /// <summary>A download of Tor or of the wallet backend ends when No connection is chosen, here while a proxy does not
    /// answer.</summary>
    private static void CheckInstallsEndWithoutAConnection()
    {
        AppSettings settings = AppServices.Instance.Settings;
        (bool Offline, bool Tor, string Proxy) before = (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress);
        var silent = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        silent.Start();
        try
        {
            (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress) = (false, false, $"127.0.0.1:{((System.Net.IPEndPoint)silent.LocalEndpoint).Port}");
            var tor = new TorSetupViewModel();
            var backend = new WalletRpcSetupViewModel();
            Task installs = Task.WhenAll(tor.InstallCommand.ExecuteAsync(null), backend.InstallCommand.ExecuteAsync(null));
            Pump(500);
            bool under = tor.Installing && backend.Installing && silent.Pending();
            var route = AppServices.Instance.SavedRoute;
            settings.StayOffline = true;
            AppServices.Instance.EndTrafficOf(route);
            Pump(500);
            Expect(under && installs.IsCompleted && tor.ResultText == "Canceled. Nothing was installed." && backend.ResultText == tor.ResultText,
                "Installs ok: both end when No connection is saved.",
                $"Installs: under way={under}, ended={installs.IsCompleted}, Tor said '{tor.ResultText}', the backend '{backend.ResultText}'");
        }
        finally
        {
            silent.Stop();
            (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress) = before;
        }
    }

    /// <summary>A restore from a backup starts at the height written in it, so a height above the seed's own hides payments.</summary>
    private static void CheckBackupsHoldTheHeightOfTheirSeed()
    {
        const ulong Real = 1_580_123;
        const ulong Decoy = 1_581_456;
        ulong? written = null;
        Task<bool> Keep(Func<string?> content, string name)
        {
            written = content() is { } text ? SeedBackupText.Parse(Encoding.UTF8.GetBytes(text))?.RestoreHeight : null;
            return Task.FromResult(true);
        }

        var heights = new Queue<ulong>([Real, Decoy]);
        var create = new CreateWalletViewModel
        {
            GenerateSeedForCheck = (_, _, _) => Task.FromResult(new GeneratedSeed(SampleSeed, heights.Dequeue(), string.Empty)),
            SaveBackupHandler = Keep,
        };
        Run(create.GenerateRealSeedCommand.ExecuteAsync(null));
        Run(create.GenerateDuressSeedCommand.ExecuteAsync(null));
        Run(create.DownloadRealBackupCommand.ExecuteAsync(null));
        ulong? real = written;
        written = null;
        Run(create.DownloadDuressBackupCommand.ExecuteAsync(null));
        ulong? decoy = written;
        written = null;

        AddWalletViewModel add = AddWalletNew();
        add.ShowGeneratedForCheck(SampleSeed, Real);
        add.SaveBackupHandler = Keep;
        Run(add.SaveBackupCommand.ExecuteAsync(null));
        Expect(real == Real && decoy == Decoy && written == Real,
            "Backup heights ok: each backup holds the height its seed was created at.",
            $"Backup heights: first wallet={real} of {Real}, decoy={decoy} of {Decoy}, another wallet={written} of {Real}");
    }

    /// <summary>The wheel, and any input in a window the main window owns (Xrypt's own file window, and a question that one
    /// asks), postpone the idle lock like input in the main window.</summary>
    private static void CheckInputInEveryWindowCounts()
    {
        WalletViewModel vm = Wallet();
        var shell = new MainWindowViewModel(vm);
        shell.AttachProfile(vm.Profile);
        shell.Current = vm;
        long now = 5_000_000;
        vm.Profile.Clock = () => now;
        int limit = AppServices.Instance.AutoLockMinutes;
        var main = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
        var files = new Window { Width = 400, Height = 300, Content = new Border { Background = Brushes.Black } };
        var question = new Window { Width = 300, Height = 200, Content = new Border { Background = Brushes.Black } };
        var stranger = new Window { Width = 300, Height = 200, Content = new Border { Background = Brushes.Black } };
        main.Show();
        files.Show(main);
        question.Show(files);
        stranger.Show();
        Settle();

        var wrong = new List<string>();
        void Try(string what, Action input, bool counts = true)
        {
            vm.Profile.NotifyActivity();
            now += SteadyClock.DelayTicks((limit * 60_000) - 30_000);
            input();
            Dispatcher.UIThread.RunJobs();
            if (vm.Profile.LockRemaining(limit) > TimeSpan.FromMinutes(1) != counts)
            {
                wrong.Add(what);
            }
        }

        var at = new Point(100, 100);
        try
        {
            Try("move", () => main.MouseMove(new Point(500, 400)));
            Try("wheel", () => main.MouseWheel(new Point(500, 400), new Vector(0, -1)));
            Try("key", () => main.KeyPressQwerty(PhysicalKey.F9, RawInputModifiers.None));
            Try("file window: move", () => files.MouseMove(at));
            Try("file window: click", () => files.MouseDown(at, MouseButton.Left));
            Try("file window: wheel", () => files.MouseWheel(at, new Vector(0, -1)));
            Try("file window: key", () => files.KeyPressQwerty(PhysicalKey.A, RawInputModifiers.None));
            Try("question of the file window: key", () => question.KeyPressQwerty(PhysicalKey.A, RawInputModifiers.None));
            Try("a window of its own (has to be left out)", () => stranger.KeyPressQwerty(PhysicalKey.A, RawInputModifiers.None), counts: false);
        }
        finally
        {
            stranger.Close();
            question.Close();
            files.Close();
            main.Close();
        }

        Expect(limit > 1 && wrong.Count == 0, "Idle input ok: the wheel and the windows the main window owns postpone the lock.",
            $"Idle input (limit {limit}): wrong for " + string.Join(", ", wrong));
    }

    private static void CheckToolsResultsGoWithTheirFields()
    {
        WalletViewModel vm = Wallet();
        var stale = new List<string>();
        void Try(string field, Action show, Action change, Func<bool> gone)
        {
            show();
            change();
            if (!gone())
            {
                stale.Add(field);
            }
        }

        void Paid() => (vm.VerifyOk, vm.VerifyResult) = (true, "Confirmed");
        bool PaidGone() => !vm.VerifyOk && vm.VerifyResult.Length == 0;
        Try("transaction", Paid, () => vm.VerifyTxId += "1", PaidGone);
        Try("key", Paid, () => vm.VerifyTxKey += "1", PaidGone);
        Try("address", Paid, () => vm.VerifyAddress += "1", PaidGone);

        void Signed() => (vm.CheckMessageOk, vm.CheckMessageResult) = (true, "Valid");
        bool SignedGone() => !vm.CheckMessageOk && vm.CheckMessageResult.Length == 0;
        Try("message", Signed, () => vm.CheckMessage += "1", SignedGone);
        Try("signer", Signed, () => vm.CheckMessageAddress += "1", SignedGone);
        Try("signature", Signed, () => vm.CheckMessageSignature += "1", SignedGone);

        void Reserve() => (vm.CheckReserveOk, vm.CheckReserveResult) = (true, "Valid");
        bool ReserveGone() => !vm.CheckReserveOk && vm.CheckReserveResult.Length == 0;
        Try("reserve address", Reserve, () => vm.CheckReserveAddress += "1", ReserveGone);
        Try("reserve message", Reserve, () => vm.CheckReserveMessage += "1", ReserveGone);
        Try("reserve proof", Reserve, () => vm.CheckReserveProof += "1", ReserveGone);

        void Made() => (vm.Signature, vm.SignNotice, vm.ReserveProof, vm.ReserveNotice) = ("sig", "Signed", "proof", "Proves");
        Try("message to sign", Made, () => vm.SignMessage += "1", () => vm.Signature.Length == 0 && vm.SignNotice.Length == 0);
        Try("proven amount", Made, () => vm.ReserveAmountText += "1", () => vm.ReserveProof.Length == 0 && vm.ReserveNotice.Length == 0);
        Try("proof message", Made, () => vm.ReserveMessage += "1", () => vm.ReserveProof.Length == 0 && vm.ReserveNotice.Length == 0);

        string middle = WalletViewModel.CsvField("12\" = 30cm"), split = WalletViewModel.CsvField("a;\" =1");
        Expect(middle == "\"12\"\" = 30cm\"" && split == "\"a;\"\" '=1\"", "CSV notes ok: an apostrophe goes only where a formula could start.", $"CSV notes: [{middle}] [{split}]");
        Expect(stale.Count == 0, "Tools ok: a result goes as soon as a field it was made from changes.",
            "Tools: an old result stays after a change of " + string.Join(", ", stale));
    }

    private static void CheckNotesNeverStartAFormula()
    {
        (string Note, string Field)[] notes =
        [
            ("rent - March, paid", "\"rent - March, paid\""),
            ("=1+1", "'=1+1"),
            ("rent;=1+1", "rent;'=1+1"),
            ("rent; =1+1", "rent; '=1+1"),
            ("a\t@SUM(A1)", "a\t'@SUM(A1)"),
            ("a\n-1", "\"a\n'-1\""),
            ("\";\"=1+1", "\"\"\";\"\"'=1+1\""),
            ("\tx", "'\tx"),
            (string.Empty, string.Empty),
        ];
        string[] wrong = notes.Where(n => WalletViewModel.CsvField(n.Note) != n.Field).Select(n => $"[{n.Note}] -> [{WalletViewModel.CsvField(n.Note)}]").ToArray();
        Expect(wrong.Length == 0, "CSV notes ok: no part of a note starts a formula, whatever separator the spreadsheet uses.", "CSV notes: " + string.Join("; ", wrong));
    }

    private static void CheckHistoryNoticesALockThatEnded()
    {
        TransferEntry[] Shown(bool locked = false, bool twice = false) => [new TransferEntry { TxId = "a", Type = "in", Height = 5, Amount = 1, Locked = locked, DoubleSpendSeen = twice }];
        bool ok = WalletViewModel.SameHistory(Shown(), Shown()) && !WalletViewModel.SameHistory(Shown(locked: true), Shown()) && !WalletViewModel.SameHistory(Shown(), Shown(twice: true));
        Expect(ok, "History ok: a lock that ended and a double spend seen later are taken over.", "History: a changed lock or double spend counts as the same list");
    }

    /// <summary>A wallet that was open when No connection was saved keeps the connection it has, and makes no other: no move by
    /// hand, none by itself, no backup node asked, and a download under way ends.</summary>
    private static void CheckOpenWalletKeepsItsNodeOnNoConnection()
    {
        AppSettings settings = AppServices.Instance.Settings;
        (WalletViewModel vm, var secrets, var nodes, List<string> switched, Func<long> advance) = NodeWallet(NodeSeth);
        int asked = 0;
        nodes[NodeSeth] = nodes[NodeDevs] = () =>
        {
            asked++;
            return Answer("stagenet");
        };
        CancellationToken download = AppServices.Instance.WhileOnline;
        bool was = settings.StayOffline;
        try
        {
            var save = new SettingsViewModel { NetworkMode = 3 };
            Run(save.SaveCommand.ExecuteAsync(null));
            bool ended = settings.StayOffline && download.IsCancellationRequested && !AppServices.Instance.WhileOnline.IsCancellationRequested;
            NodeGoesQuiet(vm, advance, 4);
            Run(vm.FailOverAsync()); // the same when called directly
            vm.OpenManageCommand.Execute(null);
            vm.NodeAddress = NodeDevs;
            Run(vm.ApplyNodeCommand.ExecuteAsync(null));
            bool byHand = vm.ManageNoticeIsError && vm.ManageNotice.Contains("No connection is selected", StringComparison.Ordinal);
            vm.ProbeNodeForCheck = null; // the real way to a node, which refuses before it connects
            vm.NodeAddress = NodeDevs;
            Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
            bool notAdded = secrets.BackupNodes.SequenceEqual([NodeSeth]) && vm.ManageNotice.Contains("No connection is selected", StringComparison.Ordinal);
            Expect(ended && byHand && notAdded && asked == 0 && switched.Count == 0 && secrets.DaemonAddress == NodeStart && !vm.FailoverDue,
                "No connection with an open wallet ok: it moves to no other node, asks none, and a download under way ends.",
                $"No connection with an open wallet: download ended={ended}, move by hand refused={byHand} ('{vm.ManageNotice}'), no backup added={notAdded}, " +
                $"asked {asked}, switched [{string.Join(", ", switched)}], node {secrets.DaemonAddress}, due={vm.FailoverDue}");
        }
        finally
        {
            var back = new SettingsViewModel { NetworkMode = was ? 3 : 0 };
            Run(back.SaveCommand.ExecuteAsync(null));
            settings.StayOffline = was;
        }
    }

    /// <summary>A save that cannot write settings.json leaves the route of this run as it was, as the file says.</summary>
    private static void CheckFailedSaveKeepsTheRoute()
    {
        AppSettings settings = AppServices.Instance.Settings;
        string path = AppServices.Instance.SettingsPath, aside = path + ".aside";
        (bool Offline, bool Tor, string Proxy) before = (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress);
        bool had = File.Exists(path);
        if (had)
        {
            File.Move(path, aside);
        }

        Directory.CreateDirectory(path); // no file can take this place
        try
        {
            (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress) = (true, false, "127.0.0.1:9150");
            var vm = new SettingsViewModel { NetworkMode = 0 };
            Run(vm.SaveCommand.ExecuteAsync(null));
            Expect(settings is { StayOffline: true, UseBuiltInTor: false, ProxyAddress: "127.0.0.1:9150" } && !vm.SavedMessageOk,
                "Failed save ok: No connection stays on when settings.json could not be written.",
                $"Failed save: offline={settings.StayOffline}, Tor={settings.UseBuiltInTor}, proxy='{settings.ProxyAddress}', said '{vm.SavedMessage}'");
        }
        finally
        {
            (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress) = before;
            Directory.Delete(path, recursive: true);
            if (had)
            {
                File.Move(aside, path);
            }
        }
    }

    /// <summary>A monero-wallet-rpc beside the program is not picked up: whoever unpacked or downloaded something there chose no
    /// program, and this one receives the seed.</summary>
    private static void CheckNoProgramBesideTheAppIsUsed()
    {
        string beside = Path.Combine(AppContext.BaseDirectory, ExecutableLocator.WalletRpcFileName);
        if (File.Exists(beside))
        {
            Failures.Add("Program beside the app: there is one already at " + beside);
            return;
        }

        File.WriteAllText(beside, "not a program");
        try
        {
            string used = AppServices.Instance.ResolvedDefaultWalletRpcBinary;
            Expect(!string.Equals(used, beside, StringComparison.OrdinalIgnoreCase), "Program beside the app ok: it is not used.", "Program beside the app: it is used");
        }
        finally
        {
            File.Delete(beside);
        }
    }
}
