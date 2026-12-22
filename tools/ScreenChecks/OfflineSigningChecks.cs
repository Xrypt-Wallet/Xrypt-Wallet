using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks Tools, Offline signing: which half each wallet shows, the review before a signature, how a broadcast
/// keeps to the double-pay guard, that no file is lost, and the No connection choice in Settings.</summary>
internal static partial class Program
{
    private static void CheckOfflineSigning(string outDir)
    {
        RunCheck(nameof(CheckOfflinePanelFitsTheWallet), () => CheckOfflinePanelFitsTheWallet(outDir));
        RunCheck(nameof(CheckOfflineReviewShowsWhatWasDecoded), () => CheckOfflineReviewShowsWhatWasDecoded(outDir));
        RunCheck(nameof(CheckOfflineSigningTakesAPasswordAndAClick), CheckOfflineSigningTakesAPasswordAndAClick);
        RunCheck(nameof(CheckOfflineBroadcastKeepsTheGuard), () => CheckOfflineBroadcastKeepsTheGuard(outDir));
        RunCheck(nameof(CheckOfflineFileIsNotLost), CheckOfflineFileIsNotLost);
        RunCheck(nameof(CheckNoConnectionStopsEverything), () => CheckNoConnectionStopsEverything(outDir));
    }

    /// <summary>Stands in for the file dialogs.</summary>
    private sealed class PickedOffline : IOfflineFiles
    {
        public List<(string Name, string Text)> Saved { get; } = [];
        public bool Cancel { get; set; }

        public Task<bool> SaveAsync(string suggestedName, string text)
        {
            if (!Cancel)
            {
                Saved.Add((suggestedName, text));
            }

            return Task.FromResult(!Cancel);
        }

        public Task<string?> OpenAsync(string title) => Task.FromResult<string?>(null);
    }

    private static WalletViewModel OfflineTools(int wallet, bool offline, WalletProfile? from = null)
    {
        WalletProfile profile = from ?? SampleProfile();
        profile.ActiveWalletId = profile.Wallets[wallet].Id;
        WalletViewModel vm = Fill(ProfileViewModel.ForPreview(profile).Start());
        vm.OfflineForCheck(offline);
        vm.ToolsSection = 4;
        return vm;
    }

    private static PaymentReview OfflineReviewOf(string refusal = "", RepeatedPayment repeated = RepeatedPayment.None, ulong unlock = 0, ulong change = 2_121_000_000_000, uint changeAccount = 0, params ReviewedRecipient[] to) => new()
    {
        ChangeAccount = changeAccount,
        Recipients = to.Length > 0 ? to : [new ReviewedRecipient(SampleAddress('5', 31), 1_250_000_000_000, IsOwn: false)],
        Fee = 30_660_000,
        Change = change,
        Total = (to.Length > 0 ? to.Aggregate(0ul, (sum, r) => sum + r.Amount) : 1_250_000_000_000) + 30_660_000,
        UnlockTime = unlock,
        PaymentId = "0000000000000000",
        ExtraDummyOutputs = 0,
        Repeated = repeated,
        Refusal = refusal,
    };

    private static SignedPayment OfflineSigned(int seed) => new()
    {
        TxId = SampleTxId(seed), TxKey = SampleTxId(seed + 1), Fee = 30_660_000,
        Recipients = [new SentDestination { Address = SampleAddress('5', 31), Amount = 1_250_000_000_000 }],
    };

    /// <summary>Each wallet shows the half it can take part in, and otherwise says what has to change.</summary>
    private static void CheckOfflinePanelFitsTheWallet(string outDir)
    {
        var failed = new List<string>();
        string[] watching = ["Offline.Prepare", "Offline.OpenSigned", "Offline.ExportOutputs", "Offline.ImportKeyImages"];
        string[] signing = ["Offline.OpenUnsigned", "Offline.ImportOutputs", "Offline.ExportKeyImages"];
        try
        {
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                foreach ((string name, int wallet, bool offline, bool watches, bool signs) in new[]
                         {
                             ("offline-watch", 2, false, true, false), ("offline-watch-no-node", 2, true, false, false),
                             ("offline-full-online", 1, false, false, false), ("offline-sign", 1, true, false, true),
                         })
                {
                    WalletViewModel vm = OfflineTools(wallet, offline);
                    Window window = ShowWallet(vm);
                    try
                    {
                        SelectTab(window, 4);
                        Settle();
                        if (watching.Any(id => Visible(window, id) != watches) || signing.Any(id => Visible(window, id) != signs)
                            || Visible(window, "Offline.Needs") != (!watches && !signs))
                        {
                            failed.Add($"{name}{SuffixOf(theme)}: the wrong half shows");
                        }

                        if (Visible(window, "Wallet.RouteDirect") != offline)
                        {
                            failed.Add($"{name}: the No connection badge shows={!offline}");
                        }

                        SaveFrame(window, outDir, name + SuffixOf(theme));
                        CheckAccessibleNames(name + SuffixOf(theme), window);
                        CheckPasswordsStayPrivate(name + SuffixOf(theme), window);
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        // A watch-only wallet calls the amount a balance only once the key image of every coin is known.
        WalletViewModel watch = OfflineTools(2, offline: false);
        OwnedOutput Coin(char image) => new() { Amount = 1_000_000_000_000, Unlocked = true, TxHash = SampleTxId(7), KeyImage = image == '0' ? "01" + new string('0', 62) : new string(image, 64) };
        var labels = new List<string>();
        foreach (IReadOnlyList<OwnedOutput> coins in new IReadOnlyList<OwnedOutput>[] { [], [Coin('a')], [Coin('a'), Coin('0')] })
        {
            watch.SetCoins(coins);
            labels.Add(watch.BalanceLabel);
        }

        const string received = "RECEIVED · SPENDING NOT VISIBLE";
        if (!labels.SequenceEqual([received, "BALANCE · AS OF THE LAST KEY IMAGES", received]))
        {
            failed.Add($"watch-only label: {string.Join(" | ", labels)}");
        }

        // Without a connection nothing can be sent from the form either, and the wallet does not claim to be synced.
        WalletViewModel full = OfflineTools(1, offline: true);
        full.SendAddress = SampleAddress('5', 31);
        full.SendAmountText = "1";
        Run(full.ReviewSendCommand.ExecuteAsync(null));
        if (full.ShowSendConfirm || !full.SendResult.Contains("without a connection", StringComparison.Ordinal) || full.IsSynced)
        {
            failed.Add($"offline send: '{full.SendResult}', synced={full.IsSynced}");
        }

        Expect(failed.Count == 0, "Offline panel ok: a watch-only wallet with a node prepares and sends, a full wallet without one signs, and the others say what to change.",
            "Offline panel: " + string.Join("; ", failed));
    }

    private static void CheckOfflineReviewShowsWhatWasDecoded(string outDir)
    {
        var failed = new List<string>();
        string known = SampleAddress('5', 31);
        string lookalike = known[..MoneroAddressEnds] + SampleAddress('5', 4243)[MoneroAddressEnds..^MoneroAddressEnds] + known[^MoneroAddressEnds..];
        string foreign = SampleAddress('5', 90);
        try
        {
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                WalletViewModel vm = OfflineTools(1, offline: true);
                Window window = ShowWallet(vm);
                try
                {
                    SelectTab(window, 4);
                    vm.ShowReview(OfflineReviewOf());
                    Pump(900);
                    string shown = string.Join('\n', Texts(window));
                    if (TextOf(window, "OfflineReview.Total") != "1.25003066 XMR" || TextOf(window, "OfflineReview.Fee") != "0.00003066 XMR"
                        || TextOf(window, "OfflineReview.Change") != "2.121 XMR" || TextOf(window, "OfflineReview.ChangeLabel") != "Change back to this wallet" || !shown.Contains(known, StringComparison.Ordinal)
                        || Visible(window, "OfflineReview.Unlock") || Visible(window, "OfflineReview.PaymentId") || Visible(window, "OfflineReview.Refusal"))
                    {
                        failed.Add($"ordinary payment: total '{TextOf(window, "OfflineReview.Total")}', fee '{TextOf(window, "OfflineReview.Fee")}', change '{TextOf(window, "OfflineReview.Change")}'");
                    }

                    // Saving writes an unsigned payment, so the keyboard reaches that button and no other step's.
                    vm.OfflineSheet = new OfflineSheetViewModel(OfflineStep.Save, vm.OfflineSheet!.Recipients, 1_250_030_660_000, 30_660_000);
                    Pump(900);
                    if (Find<Button>(window, "OfflineReview.Confirm") is not { Focusable: true, IsTabStop: true, IsEffectivelyEnabled: true })
                    {
                        failed.Add("the keyboard cannot reach Save the file");
                    }

                    SaveFrame(window, outDir, "offline-review-save" + SuffixOf(theme));
                    vm.ShowReview(OfflineReviewOf());
                    Pump(900);
                    if (IdOf(window.FocusManager?.GetFocusedElement()) != "OfflineReview.Heading" || Find<Button>(window, "OfflineReview.Confirm") is { Focusable: true })
                    {
                        failed.Add("the focus is not on the heading, or a key press can reach Sign");
                    }

                    SaveFrame(window, outDir, "offline-review-sign" + SuffixOf(theme));
                    CheckAccessibleNames("offline-review-sign" + SuffixOf(theme), window);
                    CheckPasswordsStayPrivate("offline-review-sign" + SuffixOf(theme), window);
                    Press(window, PhysicalKey.Escape);
                    if (vm.OfflineSheet is not null)
                    {
                        failed.Add("Esc does not cancel");
                    }

                    // Another recipient than the one agreed on, by an address that resembles it, and signed before.
                    vm.ShowReview(OfflineReviewOf(repeated: RepeatedPayment.PaysAgain, to: new ReviewedRecipient(lookalike, 1_250_000_000_000, IsOwn: false)));
                    Pump(900);
                    string warning = TextOf(window, "OfflineReview.Warning");
                    if (!warning.Contains("you pay twice", StringComparison.Ordinal) || !warning.Contains("Juno's Prints", StringComparison.Ordinal)
                        || vm.OfflineSheet is not { Lookalikes.Count: 1, CanConfirm: true })
                    {
                        failed.Add($"lookalike and repeat: '{warning}'");
                    }

                    SaveFrame(window, outDir, "offline-review-lookalike" + SuffixOf(theme));
                    vm.OfflineSheet?.CloseCommand.Execute(null);

                    // Change to a stranger stands among the recipients, with the lock time, and cannot be signed.
                    vm.ShowReview(OfflineReviewOf("The change is not yours.", unlock: 3_000_000, change: 0, to:
                    [
                        new ReviewedRecipient(foreign, 2_121_000_000_000, IsOwn: false, IsForeignChange: true),
                        new ReviewedRecipient(known, 1_250_000_000_000, IsOwn: false),
                    ]));
                    Pump(900);
                    string all = string.Join('\n', Texts(window));
                    if (!all.Contains(foreign, StringComparison.Ordinal) || !all.Contains("Change to an address that is not yours", StringComparison.Ordinal)
                        || TextOf(window, "OfflineReview.Unlock") != "Block 3,000,000" || TextOf(window, "OfflineReview.Refusal") != "The change is not yours."
                        || TextOf(window, "OfflineReview.Heading") != "Payment not signed"
                        || Find<Button>(window, "OfflineReview.Confirm").IsEnabled || Visible(window, "OfflineReview.Password"))
                    {
                        failed.Add("a refused payment is not shown in full, or can be signed");
                    }

                    SaveFrame(window, outDir, "offline-review-refused" + SuffixOf(theme));
                    vm.OfflineSheet?.CloseCommand.Execute(null);

                    // Change to an account names it, and one the vault has not saved is not called a stranger's.
                    vm.ShowReview(OfflineReviewOf(changeAccount: 3));
                    Pump(900);
                    if (TextOf(window, "OfflineReview.ChangeLabel") != "Change back to Account #3")
                    {
                        failed.Add($"change to an account: '{TextOf(window, "OfflineReview.ChangeLabel")}'");
                    }

                    vm.OfflineSheet?.CloseCommand.Execute(null);
                    vm.ShowReview(OfflineReviewOf("Not saved.", change: 0, to: new ReviewedRecipient(foreign, 2_121_000_000_000, IsOwn: true, IsForeignChange: true)));
                    Pump(900);
                    if (!string.Join('\n', Texts(window)).Contains("Change to an address of this wallet that Xrypt does not use for change here", StringComparison.Ordinal))
                    {
                        failed.Add("change to an account that is not saved is not named as such");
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

        if (WalletViewModel.UnlockTimeText(1_763_000_000) != "2025-11-13 02:13 UTC" || WalletViewModel.UnlockTimeText(ulong.MaxValue) != "Never")
        {
            failed.Add("a lock time in seconds is not shown as a date");
        }

        Expect(failed.Count == 0, "Offline review ok: recipients, fee, change and lock time come from the decoded payment, a lookalike and a repeat are called out, and a refused one cannot be signed.",
            "Offline review: " + string.Join("; ", failed));
    }

    /// <summary>Returns the text of everything drawn in the window.</summary>
    private static IEnumerable<string> Texts(Window window) =>
        Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(window).OfType<TextBlock>().Where(t => t.IsEffectivelyVisible)
            .Select(t => t.Inlines is { Count: > 0 } parts ? parts.Text ?? string.Empty : t.Text ?? string.Empty);

    private static void CheckOfflineSigningTakesAPasswordAndAClick()
    {
        var failed = new List<string>();
        WalletViewModel vm = OfflineTools(1, offline: true);
        vm.Profile.PasswordCheckForCheck = _ => false;
        vm.ShowReview(OfflineReviewOf());
        OfflineSheetViewModel sheet = vm.OfflineSheet!;
        Run(sheet.ConfirmCommand.ExecuteAsync(null));
        if (sheet.Problem.Length > 0)
        {
            failed.Add("a press the moment the review appears counts");
        }

        Pump(900);
        Run(sheet.ConfirmCommand.ExecuteAsync(null));
        string without = sheet.Problem;
        sheet.Password.Set("not the password");
        Run(sheet.ConfirmCommand.ExecuteAsync(null));
        if (without != "Type your password to sign." || !sheet.Problem.StartsWith("Wrong password.", StringComparison.Ordinal)
            || !sheet.Password.IsEmpty || !ReferenceEquals(vm.OfflineSheet, sheet) || vm.HasOfflineFile)
        {
            failed.Add($"no password: '{without}', a wrong one: '{sheet.Problem}'");
        }

        Expect(failed.Count == 0, "Offline signing gate ok: nothing is signed without the password, or by a press that was meant for something else.",
            "Offline signing gate: " + string.Join("; ", failed));
    }

    /// <summary>A broadcast from a file keeps to the rules of Send now: recorded and marked before anything leaves, unmarked only
    /// after an answer, and no second payment while one may have left.</summary>
    private static void CheckOfflineBroadcastKeepsTheGuard(string outDir)
    {
        var failed = new List<string>();
        SignedPayment signed = OfflineSigned(700);
        var profiles = new Dictionary<WalletViewModel, WalletProfile>();
        SentPayment? Kept(WalletViewModel vm) => profiles[vm].Wallets[2].Payments.GetValueOrDefault(signed.TxId);

        WalletViewModel Watching()
        {
            WalletProfile profile = SampleProfile();
            WalletViewModel vm = OfflineTools(2, offline: false, profile);
            profiles[vm] = profile;
            return vm;
        }

        WalletViewModel Sending(Func<WalletViewModel, Task<string>> answer)
        {
            WalletViewModel vm = Watching();
            vm.BroadcastForCheck = _ => answer(vm);
            vm.ShowSigned(signed);
            Pump(900);
            Run(vm.OfflineSheet!.ConfirmCommand.ExecuteAsync(null));
            return vm;
        }

        bool markedFirst = false, relaying = false;
        WalletViewModel sent = Sending(vm =>
        {
            markedFirst = Kept(vm) is { NeedsCheck: true };
            relaying = vm.Relaying;
            return Task.FromResult(signed.TxId);
        });
        if (!markedFirst || !relaying || Kept(sent) is not { NeedsCheck: false } || sent.SendNeedsCheck || sent.Relaying || sent.Sending
            || !sent.OfflineNotice.Contains(signed.TxId, StringComparison.Ordinal))
        {
            failed.Add($"sent: marked before={markedFirst}, a lock waits={relaying}, notice '{sent.OfflineNotice}'");
        }

        WalletViewModel unknown = Sending(_ => throw new OfflineSigningException(OfflineProblem.Refused, "The node did not confirm the payment."));
        if (Kept(unknown) is not { NeedsCheck: true } || !unknown.OfflineShowsCheck || !unknown.SendResult.Contains(signed.TxId, StringComparison.Ordinal))
        {
            failed.Add("an unknown outcome is not kept as one to check");
        }

        // Another payment waits, by either way in, while the same file can be sent again.
        Run(unknown.PreparePaymentCommand.ExecuteAsync(null));
        bool prepareWaits = unknown.OfflineSheet is null && unknown.OfflineNotice == WalletViewModel.PaymentUncheckedText;
        unknown.ShowSigned(OfflineSigned(800));
        bool otherWaits = unknown.OfflineSheet is null;
        Window window = ShowWallet(unknown);
        try
        {
            SelectTab(window, 4);
            Settle();
            if (!Visible(window, "Offline.NeedsCheck") || !Find<Button>(window, "Offline.Checked").IsEffectivelyEnabled)
            {
                failed.Add("the payment to check cannot be answered on the panel");
            }

            SaveFrame(window, outDir, "offline-needs-check");
        }
        finally
        {
            window.Close();
        }

        unknown.ShowSigned(signed);
        bool sameAgain = unknown.OfflineSheet is { HasWarning: true };
        Pump(900);
        unknown.BroadcastForCheck = _ => Task.FromResult(signed.TxId);
        if (sameAgain)
        {
            Run(unknown.OfflineSheet!.ConfirmCommand.ExecuteAsync(null));
        }

        if (!prepareWaits || !otherWaits || !sameAgain || unknown.SendNeedsCheck || Kept(unknown) is not { NeedsCheck: false })
        {
            failed.Add($"after an unknown outcome: preparing waits={prepareWaits}, another file waits={otherWaits}, the same file can go again={sameAgain}, answered={!unknown.SendNeedsCheck}");
        }

        WalletViewModel damaged = Sending(_ => throw new OfflineSigningException(OfflineProblem.Damaged, "The file is damaged."));
        if (Kept(damaged) is not null || damaged.SendNeedsCheck || !damaged.OfflineNotice.StartsWith("Nothing was sent.", StringComparison.Ordinal))
        {
            failed.Add("a payment the backend could not read stays recorded");
        }

        WalletViewModel other = Sending(_ => Task.FromResult(SampleTxId(900)));
        if (Kept(other) is not { NeedsCheck: true } || !other.SendNeedsCheck || !other.SendResult.Contains(SampleTxId(900), StringComparison.Ordinal))
        {
            failed.Add("a broadcast under another txid passes as the one in the file");
        }

        WalletViewModel full = Watching();
        bool asked = false;
        full.SaveForCheck = () => Task.FromResult<string?>("The vault is full.");
        full.BroadcastForCheck = _ => { asked = true; return Task.FromResult(signed.TxId); };
        full.ShowSigned(signed);
        Pump(900);
        Run(full.OfflineSheet!.ConfirmCommand.ExecuteAsync(null));
        if (asked || Kept(full) is not null)
        {
            failed.Add("a payment the vault could not record was broadcast");
        }

        Expect(failed.Count == 0, "Offline broadcast ok: recorded and marked first, unmarked only by an answer, and no second payment while one may have left.",
            "Offline broadcast: " + string.Join("; ", failed));
    }

    /// <summary>A canceled dialog keeps the file for another try, the name says nothing about the wallet, and closing the
    /// wallet drops it.</summary>
    private static void CheckOfflineFileIsNotLost()
    {
        var failed = new List<string>();
        WalletViewModel vm = OfflineTools(2, offline: false);
        var files = new PickedOffline { Cancel = true };
        vm.OfflineFiles = files;
        vm.ShowPrepared(new UnsignedPayment("the file", 1_250_000_000_000, 30_660_000), SampleAddress('5', 31));
        Pump(900);
        Run(vm.OfflineSheet!.ConfirmCommand.ExecuteAsync(null));
        bool kept = vm.HasOfflineFile && !vm.OfflineNoticeOk;
        files.Cancel = false;
        Run(vm.SaveOfflineFileCommand.ExecuteAsync(null));
        bool saved = files.Saved is [var (name, text)] && text == "the file" && !vm.HasOfflineFile && vm.OfflineNoticeOk
                     && System.Text.RegularExpressions.Regex.IsMatch(name, "^xrypt-payment-to-sign-[0-9]{8}\\.txt$");

        // The second payment prepared while the first was not sent says so.
        vm.ShowPrepared(new UnsignedPayment("another", 1_250_000_000_000, 30_660_000), SampleAddress('5', 31));
        bool second = vm.OfflineSheet!.Warning.Contains("already prepared", StringComparison.Ordinal);
        files.Cancel = true;
        Pump(900);
        Run(vm.OfflineSheet!.ConfirmCommand.ExecuteAsync(null));
        Run(vm.DisposeAsync().AsTask());
        if (!kept || !saved || !second || vm.HasOfflineFile)
        {
            failed.Add($"kept after a cancel={kept}, saved at the next try={saved}, a second payment is called out={second}, dropped at the lock={!vm.HasOfflineFile}");
        }

        Expect(failed.Count == 0, "Offline files ok: a canceled dialog loses nothing, and a second prepared payment is called out.",
            "Offline files: " + string.Join("; ", failed));
    }

    /// <summary>No connection in Settings: saved apart from the route of before, refused for every destination, loopback
    /// included, and every backend started without a node.</summary>
    private static void CheckNoConnectionStopsEverything(string outDir)
    {
        var failed = new List<string>();
        AppSettings settings = AppServices.Instance.Settings;
        (bool tor, string proxy) = (settings.UseBuiltInTor, settings.ProxyAddress);
        try
        {
            (settings.UseBuiltInTor, settings.ProxyAddress) = (false, "127.0.0.1:9150");
            var vm = new SettingsViewModel { NetworkMode = 3 };
            bool dirty = vm.NetworkDirty;
            Run(vm.SaveCommand.ExecuteAsync(null));
            if (!dirty || !settings.StayOffline || settings.ProxyAddress != "127.0.0.1:9150" || vm.NetworkDirty || new SettingsViewModel().NetworkMode != 3)
            {
                failed.Add($"saving: '{vm.SavedMessage}', offline={settings.StayOffline}, the proxy of before='{settings.ProxyAddress}'");
            }

            foreach (string? destination in new[] { null, "http://127.0.0.1:18081", "https://node.example:18081" })
            {
                try
                {
                    _ = AppServices.Instance.GetNetworkProxyAsync(destination).GetAwaiter().GetResult();
                    failed.Add($"{destination ?? "a download"} may be contacted");
                }
                catch (TorNotReadyException)
                {
                    // nothing is contacted
                }
            }

            settings.UseBuiltInTor = true;
            if (!AppServices.Instance.Tor.EnsureStartedAsync().IsFaulted || AppServices.Instance.Tor.State != TorState.Off)
            {
                failed.Add("Tor starts");
            }

            settings.UseBuiltInTor = false;
            using (var helper = new CancellationTokenSource())
            {
                MoneroWalletService service = AppServices.Instance.CreateHelperServiceAsync("https://node.example:18081", helper.Token).GetAwaiter().GetResult();
                if (!service.IsOffline || !AppServices.Instance.CreateWalletService("127.0.0.1:9150").IsOffline)
                {
                    failed.Add("a backend starts with a node");
                }
            }

            Run(vm.TestDaemonCommand.ExecuteAsync(null));
            if (vm.DaemonTestOk || !vm.DaemonTestResult.Contains("no node is contacted", StringComparison.Ordinal))
            {
                failed.Add($"the node test says '{vm.DaemonTestResult}'");
            }

            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                var window = new Avalonia.Controls.Window { Content = new App.Views.SettingsView { DataContext = new SettingsViewModel { Section = SettingsSection.Network } }, Width = 1080, Height = 760 };
                window.Show();
                Settle();
                ScrollToNamed(window, "Settings.ModeOffline", above: 260);
                Settle();
                SaveFrame(window, outDir, "offline-settings" + SuffixOf(theme));
                window.Close();
            }

            var back = new SettingsViewModel { NetworkMode = 2 };
            Run(back.SaveCommand.ExecuteAsync(null));
            if (settings.StayOffline || settings.ProxyAddress != "127.0.0.1:9150")
            {
                failed.Add("choosing a connection again does not bring it back");
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
            (settings.UseBuiltInTor, settings.ProxyAddress, settings.StayOffline) = (tor, proxy, false);
        }

        Expect(failed.Count == 0, "No connection ok: nothing is contacted, not even this computer, Tor stays off, every backend starts without a node, and the earlier route comes back.",
            "No connection: " + string.Join("; ", failed));
    }
}
