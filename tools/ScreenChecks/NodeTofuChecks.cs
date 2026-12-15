using Avalonia;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the https:// nodes met for the first time (trust on first use). A start on a node that is neither pinned
/// nor skipped reads its certificate, runs under it and offers, in a closable callout, to keep the pin or to use the node
/// without checking; nothing is pinned by itself. Manage shows the certificate read at the start, and the not pinned, not
/// checked and changed lines with their buttons; Switch to this node and Add to backups wait for a choice; a failover reads
/// a backup not pinned yet first; a secure wallet keeps nothing; both profiles behave alike; readable and laid out in every
/// theme.</summary>
internal static partial class Program
{
    private const string TofuNode = "https://tofu.example.org:38089";
    private const string TofuBackup = "https://tofu-backup.example.org:38089";
    private const string TofuSkipped = "https://tofu-skipped.example.org:38089";
    private const string TofuPinnedBackup = "https://tofu-pinned.example.org:38089";
    private const string TofuTyped = "https://tofu-typed.example.org:38089";
    private const string TofuTyped2 = "https://tofu-typed2.example.org:38089";
    private const string TofuTyped3 = "https://tofu-typed3.example.org:38089";
    private const string TofuLoopback = "https://127.0.0.1:38089";
    private const string TofuShownPin = "1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb";
    private const string TofuOtherPin = "9999aaaa8888bbbb7777cccc6666dddd5555eeee4444ffff3333aaaa2222bbbb";

    /// <summary>The notice when Switch to this node or Add to backups waits for a pin or a skip.</summary>
    private const string TofuWaitText = "Pin this certificate, or choose Use without checking, then press this button again.";

    private static void CheckNodeTofu(string outDir)
    {
        var failed = new List<string>();
        // NodeWalletOn creates a Direct wallet. Make the target route match even in an isolated run.
        AppSettings settings = AppServices.Instance.Settings;
        bool tor = settings.UseBuiltInTor;
        string proxy = settings.ProxyAddress;
        try
        {
            settings.UseBuiltInTor = false;
            settings.ProxyAddress = string.Empty;
            CheckTofuSessionLine(failed);
            CheckTofuFieldLines(failed);
            CheckTofuChangedForSession(failed);
            CheckTofuSwitchAndAddWait(failed);
            CheckTofuOffer(failed);
            CheckTofuOfferInBothProfiles(failed);
            CheckTofuSecureWallet(failed);
            CheckTofuFailover(failed);
            CheckTofuScreens(outDir, failed);
        }
        finally
        {
            settings.UseBuiltInTor = tor;
            settings.ProxyAddress = proxy;
        }

        Expect(failed.Count == 0,
            "First use of https nodes ok: a start on a node not pinned yet runs under the certificate it read and offers to pin it or use it without checking, closable and back at the next start; Manage shows the certificate read, the not pinned, not checked and changed lines, and a pin, a skip or a removal saves and restarts only when the pin differs from the running one; Switch and Add wait for a choice; a failover reads a backup first; a secure wallet keeps nothing; both profiles alike; readable in every theme.",
            "First use of https nodes: " + string.Join("; ", failed));
    }

    private static NodeCertificate TofuShown(string fingerprint = TofuShownPin) =>
        new(fingerprint, "tofu.example.org", "tofu.example.org", new DateTime(2027, 5, 1, 0, 0, 0, DateTimeKind.Utc), Vouched: false);

    /// <summary>Counts what a wallet of these checks does in place of a backend and a vault.</summary>
    private sealed class TofuCounts
    {
        public int Restarts;
        public int Saves;
        public int Reads;

        /// <summary>The error the next saves report, or null when they succeed.</summary>
        public string? SaveError;

        /// <summary>The fingerprint a node shows to a read, at a start or in Manage.</summary>
        public string Shows = TofuShownPin;
    }

    /// <summary>Builds a stagenet wallet on <paramref name="start"/> (see <see cref="NodeWalletOn"/>) whose stand-in starts
    /// behave as the backend does: a node not pinned yet is read, and the wallet runs under what it showed; a pinned or
    /// skipped node is not read. The wallet has started once.</summary>
    private static (WalletViewModel Vm, WalletCredentials Secrets, Dictionary<string, Func<DaemonProbe>> Nodes, List<string> Switched, Func<long> Advance, TofuCounts Counts)
        TofuWallet(string start, params string[] backups)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) = NodeWalletOn(start, backups);
        var counts = new TofuCounts();
        void Launch() => vm.StartedForCheck(secrets.TrustFor(secrets.DaemonAddress).Kind == NodeTrustKind.ReadFirst ? TofuShown(counts.Shows) : null);
        vm.RestartForCheck = () =>
        {
            counts.Restarts++;
            Launch();
            return Task.CompletedTask;
        };
        vm.SaveForCheck = () =>
        {
            counts.Saves++;
            return Task.FromResult(counts.SaveError);
        };
        vm.ReadCertificateForCheck = (_, _) =>
        {
            counts.Reads++;
            return Task.FromResult(TofuShown(counts.Shows));
        };
        Launch();
        return (vm, secrets, nodes, switched, advance, counts);
    }

    /// <summary>Checks the line of this wallet's own node after a start that read its certificate: the certificate read
    /// is shown without a new read; Pin this certificate keeps it without a restart; Remove the pin goes back to not
    /// pinned yet with a restart that reads again; Use without checking keeps the running check until the next start; and
    /// only what needs a restart waits for a payment.</summary>
    private static void CheckTofuSessionLine(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, _, _, _, TofuCounts counts) = TofuWallet(TofuNode);
        bool offered = vm.ShowNodeCertOffer && vm.RunningPin == TofuShownPin && vm.NodeCertOfferFingerprint == WalletViewModel.InTwoRows(TofuShownPin);

        vm.OpenManageCommand.Execute(null);
        bool preloaded = vm.CertificateRead && vm.CanSkipCertificate && vm.ReadFingerprint == WalletViewModel.InTwoRows(TofuShownPin)
                         && vm.ReadValidUntil == "2027-05-01" && counts.Reads == 0;

        Run(vm.PinCertificateCommand.ExecuteAsync(null));
        bool pinned = secrets.PinFor(TofuNode) == TofuShownPin && counts.Restarts == 0 && counts.Saves == 1 && vm.CertificatePinned
                      && !vm.ShowNodeCertOffer && vm.ManageNotice == "Pinned. Only this certificate is accepted from that node.";

        Run(vm.RemovePinCommand.ExecuteAsync(null));
        bool removed = secrets.PinFor(TofuNode) is null && secrets.TrustFor(TofuNode) == NodeTrust.ReadFirst && counts.Restarts == 1
                       && vm.ShowNodeCertOffer && vm.CertificateRead && vm.ManageNotice.StartsWith("The pin is removed. Until you pin", StringComparison.Ordinal);

        int saves = counts.Saves;
        Run(vm.SkipCertificateCommand.ExecuteAsync(null));
        bool skipped = secrets.IsUnchecked(TofuNode) && counts.Restarts == 1 && counts.Saves == saves + 1 && vm.CertificateNotChecked && vm.FieldUnchecked
                       && !vm.ShowNodeCertOffer && vm.RunningPin == TofuShownPin && vm.ManageNotice == WalletViewModel.SkipNextStartText;

        Run(vm.RestartForCheck!()); // the next start
        bool nextStart = vm.RunningPin is null && !vm.ShowNodeCertOffer && vm.CertificateNotChecked && counts.Reads == 0;

        Run(vm.CheckCertificateCommand.ExecuteAsync(null));
        bool readNotChecked = vm.CertificateRead && !vm.CanSkipCertificate && counts.Reads == 1;
        Run(vm.PinCertificateCommand.ExecuteAsync(null));
        bool pinnedAfterSkip = secrets.PinFor(TofuNode) == TofuShownPin && !secrets.IsUnchecked(TofuNode) && counts.Restarts == 3 && vm.RunningPin == TofuShownPin;

        // A payment under review holds only what needs a restart.
        (WalletViewModel paying, WalletCredentials payingSecrets, _, _, _, TofuCounts payingCounts) = TofuWallet(TofuNode);
        paying.ShowSendConfirm = true;
        Run(paying.PinSessionCertificateCommand.ExecuteAsync(null));
        bool pinDuringPayment = payingSecrets.PinFor(TofuNode) == TofuShownPin && payingCounts.Restarts == 0;
        paying.OpenManageCommand.Execute(null);
        Run(paying.RemovePinCommand.ExecuteAsync(null));
        bool removalHeld = payingSecrets.PinFor(TofuNode) == TofuShownPin && paying.ManageNoticeIsError && payingCounts.Restarts == 0;
        paying.ShowSendConfirm = false;

        if (!offered || !preloaded || !pinned || !removed || !skipped || !nextStart || !readNotChecked || !pinnedAfterSkip || !pinDuringPayment || !removalHeld)
        {
            failed.Add($"line of the node read at the start: offered={offered}, preloaded={preloaded}, pinned without a restart={pinned}, removed to not pinned yet={removed}, " +
                       $"skipped until the next start={skipped}, next start unchecked={nextStart}, read when not checked={readNotChecked}, pinned after a skip={pinnedAfterSkip}, " +
                       $"pin during a payment={pinDuringPayment}, removal held for a payment={removalHeld} ({counts.Restarts} restarts, '{vm.ManageNotice}')");
        }
    }

    /// <summary>Checks the line for an address typed in the field: not pinned with its two buttons, a skip or a pin kept
    /// with the field (not saved), and a node on this computer that is not checked and has no skip button.</summary>
    private static void CheckTofuFieldLines(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, _, _, _, TofuCounts counts) = TofuWallet(NodeStart);
        vm.OpenManageCommand.Execute(null);
        bool hiddenForHttp = !vm.ShowCertificateLine;

        vm.NodeAddress = TofuTyped;
        bool notPinned = vm.CertificateNotPinned && vm.CertificateUnread && !vm.CertificateNotChecked && !vm.CertificateRead;
        Run(vm.SkipCertificateCommand.ExecuteAsync(null));
        bool skippedInField = vm.FieldUnchecked && vm.FieldPin is null && vm.CertificateNotChecked && counts.Saves == 0 && secrets.UncheckedNodes.Count == 0
                              && vm.ManageNotice == "Not checked. It is kept once you press Switch to this node or Add to backups.";

        Run(vm.CheckCertificateCommand.ExecuteAsync(null));
        Run(vm.PinCertificateCommand.ExecuteAsync(null));
        bool pinReplacesSkip = vm.FieldPin == TofuShownPin && !vm.FieldUnchecked && vm.CertificatePinned && counts.Saves == 0 && secrets.NodePins.Count == 0;

        vm.NodeAddress = TofuTyped2;
        bool startsOver = vm.CertificateNotPinned && vm.FieldPin is null && !vm.FieldUnchecked;

        vm.NodeAddress = TofuLoopback;
        bool loopback = vm.CertificateNotChecked && !vm.CertificateNotPinned;
        Run(vm.CheckCertificateCommand.ExecuteAsync(null));
        bool loopbackRead = vm.CertificateRead && !vm.CanSkipCertificate;

        if (!hiddenForHttp || !notPinned || !skippedInField || !pinReplacesSkip || !startsOver || !loopback || !loopbackRead)
        {
            failed.Add($"field lines: hidden for http={hiddenForHttp}, not pinned={notPinned}, skip kept with the field={skippedInField}, pin replaces the skip={pinReplacesSkip}, " +
                       $"another address starts over={startsOver}, loopback not checked={loopback}, loopback read without a skip={loopbackRead}");
        }
    }

    /// <summary>Checks this wallet's node not pinned yet that shows another certificate than the one read at the start: the
    /// sync line, the notice that names both choices, the changed line with Trust the new certificate and Use without
    /// checking, and what each does.</summary>
    private static void CheckTofuChangedForSession(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, _, Func<long> advance, TofuCounts counts) = TofuWallet(TofuNode, NodeTyped);
        nodes[TofuNode] = () => throw new NodeCertificateChangedException(TofuOtherPin);
        NodeGoesQuiet(vm, advance, 1);
        vm.ApplyDaemonProbe(default); // the sync line as a refresh turn leaves it
        bool syncLine = vm.SyncText == "The certificate of this node changed. Check it in Manage.";
        bool notice = vm.NodeSwitchNotice.Contains(NodePin.Grouped(TofuOtherPin), StringComparison.Ordinal)
                      && vm.NodeSwitchNotice.EndsWith("trust the new certificate or choose Use without checking.", StringComparison.Ordinal);

        vm.OpenManageCommand.Execute(null);
        bool changedLine = vm.CertificateChanged && vm.CertificateChangedSession && !vm.CertificateChangedPinned && vm.CanTrustNewCertificate
                           && vm.ChangedText == "The node shows another certificate:" && vm.ChangedFingerprint == WalletViewModel.InTwoRows(TofuOtherPin);
        Run(vm.SkipCertificateCommand.ExecuteAsync(null));
        // Nothing syncs while the backend checks a certificate the node no longer shows, so the skip restarts it at once.
        bool skipped = secrets.IsUnchecked(TofuNode) && counts.Restarts == 1 && vm.CertificateNotChecked
                       && vm.ManageNotice == "This wallet uses that node without checking its certificate.";

        (WalletViewModel trust, WalletCredentials trustSecrets, Dictionary<string, Func<DaemonProbe>> trustNodes, _, Func<long> trustAdvance, TofuCounts trustCounts) = TofuWallet(TofuNode, NodeTyped);
        trustNodes[TofuNode] = () => throw new NodeCertificateChangedException(TofuOtherPin);
        NodeGoesQuiet(trust, trustAdvance, 1);
        trust.OpenManageCommand.Execute(null);
        Run(trust.TrustNewCertificateCommand.ExecuteAsync(null));
        bool trusted = trustSecrets.PinFor(TofuNode) == TofuOtherPin && trustCounts.Restarts == 1 && trust.CertificatePinned && trust.RunningPin == TofuOtherPin;

        if (!syncLine || !notice || !changedLine || !skipped || !trusted)
        {
            failed.Add($"changed for the session: sync line={syncLine} ('{vm.SyncText}'), notice={notice} ('{vm.NodeSwitchNotice}'), changed line={changedLine}, " +
                       $"skipped with a restart={skipped}, trusted with a restart={trusted}");
        }
    }

    /// <summary>Checks that Switch to this node and Add to backups wait while an https:// node on another computer is
    /// neither pinned nor skipped (the first press reads its certificate), and go ahead with the pin or the skip chosen,
    /// which travel with the address; the backup rows show Pinned and Not checked.</summary>
    private static void CheckTofuSwitchAndAddWait(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, _, TofuCounts counts) = TofuWallet(NodeStart);
        nodes[TofuTyped] = () => Answer("stagenet");
        nodes[TofuTyped2] = () => Answer("stagenet");
        nodes[TofuTyped3] = () => Answer("stagenet");
        vm.OpenManageCommand.Execute(null);

        vm.NodeAddress = TofuTyped;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool switchWaited = secrets.DaemonAddress == NodeStart && counts.Reads == 1 && vm.CertificateRead && vm.ManageNotice == TofuWaitText && vm.ManageNoticeIsError
                            && counts.Saves == 0 && switched.Count == 0 && counts.Restarts == 0;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool stillWaits = secrets.DaemonAddress == NodeStart && counts.Reads == 1 && vm.ManageNotice == TofuWaitText;
        Run(vm.SkipCertificateCommand.ExecuteAsync(null));
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool switchedSkipped = secrets.DaemonAddress == TofuTyped && secrets.IsUnchecked(TofuTyped) && switched.SequenceEqual([TofuTyped]) && counts.Restarts == 0;

        vm.NodeAddress = TofuTyped2;
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool addWaited = secrets.BackupNodes.Count == 0 && vm.CertificateRead && vm.ManageNotice == TofuWaitText;
        Run(vm.PinCertificateCommand.ExecuteAsync(null));
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool addedPinned = secrets.BackupNodes.SequenceEqual([TofuTyped2]) && secrets.PinFor(TofuTyped2) == TofuShownPin
                           && vm.BackupNodes[0].IsPinned && !vm.BackupNodes[0].IsUnchecked;

        vm.NodeAddress = TofuTyped3;
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        Run(vm.SkipCertificateCommand.ExecuteAsync(null));
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool addedSkipped = secrets.BackupNodes.SequenceEqual([TofuTyped2, TofuTyped3]) && secrets.IsUnchecked(TofuTyped3)
                            && vm.BackupNodes[1].IsUnchecked && !vm.BackupNodes[1].IsPinned;

        // A pinned backup picked by hand restarts (set_daemon does not pin); a skipped one is switched to live.
        vm.NodeAddress = TofuTyped2;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool pinnedByRestart = secrets.DaemonAddress == TofuTyped2 && counts.Restarts == 1 && vm.RunningPin == TofuShownPin;
        vm.NodeAddress = TofuTyped3;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool skippedRestart = secrets.DaemonAddress == TofuTyped3 && counts.Restarts == 2; // away from a pinned node: a restart too

        if (!switchWaited || !stillWaits || !switchedSkipped || !addWaited || !addedPinned || !addedSkipped || !pinnedByRestart || !skippedRestart)
        {
            failed.Add($"switch and add: switch waited={switchWaited}, still waits={stillWaits}, switched with the skip={switchedSkipped}, add waited={addWaited}, " +
                       $"added pinned={addedPinned}, added skipped={addedSkipped}, pinned backup by restart={pinnedByRestart}, away from it by restart={skippedRestart} " +
                       $"({counts.Reads} reads, {counts.Restarts} restarts, '{vm.ManageNotice}')");
        }
    }

    /// <summary>Checks the offer on the wallet screen: both buttons, closed without a choice (nothing changes, and it returns
    /// at the next start), a failed save and a full vault that change nothing, the pin and the skip.</summary>
    private static void CheckTofuOffer(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, _, _, _, TofuCounts counts) = TofuWallet(TofuNode);
        var toasts = new List<(string Text, bool Ok)>();
        vm.ToastRequested += (text, ok) => toasts.Add((text, ok));
        Window window = ShowWallet(vm);
        try
        {
            Border offer = Find<Border>(window, "Wallet.NodeCertOffer");
            bool shown = offer.IsEffectivelyVisible && Find<TextBlock>(window, "Wallet.NodeCertOffer.Text").Text == "Unpinned certificate for this session"
                         && Find<TextBlock>(window, "Wallet.NodeCertOffer.Fingerprint").Text == WalletViewModel.InTwoRows(TofuShownPin)
                         && Find<TextBlock>(window, "Wallet.NodeCertOffer.Advice").Text == "Compare it with the one your node's operator gives. Pin it to keep it for every session."
                         && Find<Button>(window, "Wallet.NodeCertOffer.Pin").IsEffectivelyVisible && Find<Button>(window, "Wallet.NodeCertOffer.Skip").IsEffectivelyVisible;

            if (CloseButtons.CloseButtonOf(offer) is { } close)
            {
                close.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            }

            Settle();
            bool closedDecidesNothing = !offer.IsVisible && secrets.TrustFor(TofuNode) == NodeTrust.ReadFirst && counts.Saves == 0 && vm.RunningPin == TofuShownPin;

            Run(vm.RestartForCheck!()); // the next start reads again and offers again
            Settle();
            bool backAtNextStart = offer.IsEffectivelyVisible && counts.Restarts == 1;

            counts.SaveError = "The vault could not be saved.";
            Run(vm.PinSessionCertificateCommand.ExecuteAsync(null));
            Settle();
            bool keptOnFailure = secrets.PinFor(TofuNode) is null && vm.ShowNodeCertOffer && offer.IsEffectivelyVisible
                                 && toasts.LastOrDefault() == ("The vault could not be saved.", false);
            counts.SaveError = null;

            vm.VaultRoomForCheck = () => 100;
            Run(vm.SkipSessionCertificateCommand.ExecuteAsync(null));
            bool fullRefused = !secrets.IsUnchecked(TofuNode) && vm.ShowNodeCertOffer
                               && toasts.LastOrDefault().Text?.StartsWith("Not changed: the vault is almost full", StringComparison.Ordinal) == true;
            vm.VaultRoomForCheck = null;

            Run(vm.PinSessionCertificateCommand.ExecuteAsync(null));
            Settle();
            bool pinned = secrets.PinFor(TofuNode) == TofuShownPin && counts.Restarts == 1 && !vm.ShowNodeCertOffer && !offer.IsVisible
                          && toasts.LastOrDefault() == ("Pinned. This wallet accepts only this certificate from that node.", true);

            Run(vm.RestartForCheck!());
            Settle();
            bool quietWhenPinned = !vm.ShowNodeCertOffer && !offer.IsVisible && vm.RunningPin == TofuShownPin;

            (WalletViewModel skip, WalletCredentials skipSecrets, _, _, _, TofuCounts skipCounts) = TofuWallet(TofuNode);
            var skipToasts = new List<string>();
            skip.ToastRequested += (text, _) => skipToasts.Add(text);
            Run(skip.SkipSessionCertificateCommand.ExecuteAsync(null));
            bool skipped = skipSecrets.IsUnchecked(TofuNode) && skipCounts.Restarts == 0 && !skip.ShowNodeCertOffer && skip.RunningPin == TofuShownPin
                           && skipToasts.LastOrDefault() == WalletViewModel.SkipNextStartText;
            Run(skip.RestartForCheck!());
            bool uncheckedStart = skip.RunningPin is null && !skip.ShowNodeCertOffer;

            if (!shown || !closedDecidesNothing || !backAtNextStart || !keptOnFailure || !fullRefused || !pinned || !quietWhenPinned || !skipped || !uncheckedStart)
            {
                failed.Add($"offer: shown={shown}, closed decides nothing={closedDecidesNothing}, back at the next start={backAtNextStart}, kept on a failed save={keptOnFailure}, " +
                           $"full vault refused={fullRefused}, pinned without a restart={pinned}, quiet once pinned={quietWhenPinned}, skipped={skipped}, next start unchecked={uncheckedStart}");
            }
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that the offer and what its buttons do are the same whichever profile the wallet is in, so nothing
    /// tells a decoy profile from a real one.</summary>
    private static void CheckTofuOfferInBothProfiles(List<string> failed)
    {
        var seen = new List<string>();
        WalletProfile decoy = WalletProfile.OfOne(new WalletCredentials
        {
            Network = MoneroNetwork.Stagenet,
            Kind = WalletKind.Seed,
            Mnemonic = "decoy profile seed words",
            Address = SampleAddress('5', 44),
        });
        foreach (WalletProfile profile in new[] { SampleProfile(), decoy })
        {
            WalletViewModel vm = Fill(ProfileViewModel.ForPreview(profile).Start());
            WalletCredentials secrets = vm.Profile.Profile.Wallets.First(w => w.Id == vm.WalletId);
            secrets.DaemonAddress = TofuNode;
            vm.SaveForCheck = () => Task.FromResult<string?>(null);
            vm.RestartForCheck = () => Task.CompletedTask;
            vm.StartedForCheck(TofuShown());
            var toasts = new List<string>();
            vm.ToastRequested += (text, _) => toasts.Add(text);
            string before = $"{vm.ShowNodeCertOffer}|{vm.NodeCertOfferFingerprint}|{vm.NodeCertOfferAdvice}";
            Run(vm.PinSessionCertificateCommand.ExecuteAsync(null));
            seen.Add($"{before}|{vm.ShowNodeCertOffer}|{secrets.PinFor(TofuNode)}|{string.Join(";", toasts)}");
        }

        if (seen.Distinct(StringComparer.Ordinal).Count() != 1 || !seen[0].StartsWith("True|", StringComparison.Ordinal))
        {
            failed.Add("both profiles: " + string.Join(" / ", seen));
        }
    }

    /// <summary>Checks a secure wallet: it takes the trust of its stored wallet's node (a pin, a skip, or read first), and
    /// its offer has no buttons, says where to pin, and its commands keep nothing.</summary>
    private static void CheckTofuSecureWallet(List<string> failed)
    {
        WalletCredentials session = null!;
        WalletViewModel secure = OpenSecureForPreview(SecureDemoProfile(), prepare: w =>
        {
            w.DaemonAddress = TofuNode;
            session = w;
        });
        secure.StartedForCheck(TofuShown());
        Window window = ShowWallet(secure);
        try
        {
            Settle();
            bool shown = Find<Border>(window, "Wallet.NodeCertOffer").IsEffectivelyVisible
                         && !Find<Button>(window, "Wallet.NodeCertOffer.Pin").IsEffectivelyVisible
                         && !Find<Button>(window, "Wallet.NodeCertOffer.Skip").IsEffectivelyVisible
                         && Find<TextBlock>(window, "Wallet.NodeCertOffer.Advice").Text
                         == "Compare it with the one your node's operator gives. Pin it to keep it for every session. Pin it in the stored wallet's Manage.";
            Run(secure.PinSessionCertificateCommand.ExecuteAsync(null));
            Run(secure.SkipSessionCertificateCommand.ExecuteAsync(null));
            bool keptNothing = session.NodePins.Count == 0 && session.UncheckedNodes.Count == 0 && secure.ShowNodeCertOffer;
            if (!shown || !keptNothing)
            {
                failed.Add($"secure wallet offer: shown without buttons={shown}, kept nothing={keptNothing}");
            }
        }
        finally
        {
            window.Close();
        }

        foreach (string what in new[] { "pinned", "skipped", "undecided" })
        {
            ProfileViewModel profile = SecureDemoProfile();
            WalletCredentials parent = profile.SecureBase()!;
            parent.DaemonAddress = TofuNode;
            if (what == "pinned")
            {
                parent.SetPin(TofuNode, TofuShownPin);
            }
            else if (what == "skipped")
            {
                parent.MarkUnchecked(TofuNode, skip: true);
            }

            WalletCredentials? made = null;
            var sheet = new SecureWalletViewModel(profile);
            sheet.Passphrase.Set("rainy day lantern 9");
            sheet.PassphraseConfirm.Set("rainy day lantern 9");
            sheet.ValidateForCheck = (wallet, _, _) =>
            {
                made = wallet;
                return Task.FromResult(SampleAddress('4', 78));
            };
            Run(sheet.OpenCommand.ExecuteAsync(null));
            NodeTrust expected = what switch
            {
                "pinned" => NodeTrust.Pinned(TofuShownPin),
                "skipped" => NodeTrust.NotChecked,
                _ => NodeTrust.ReadFirst,
            };
            if (made is null || made.TrustFor(TofuNode) != expected)
            {
                failed.Add($"secure wallet from a {what} node: {(made is null ? "not made" : made.TrustFor(TofuNode).Kind.ToString())}, '{sheet.Error}'");
            }

            sheet.CancelCommand.Execute(null); // zeroes the keys held for the sheet
        }
    }

    /// <summary>Checks the move to a backup not pinned yet: it is read first by its own route and asked under what it
    /// showed, the restart reads it again and offers the pin, and the notice says so; nothing is pinned by itself. A backup
    /// that cannot be read did not answer; a skipped one is asked accepting any certificate and switched to live.</summary>
    private static void CheckTofuFailover(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance, TofuCounts counts) =
            TofuWallet(NodeStart, TofuBackup);
        nodes[TofuBackup] = () => Answer("stagenet");
        counts.Shows = TofuOtherPin; // the certificate the backup shows
        NodeGoesQuiet(vm, advance, 3);
        bool moved = secrets.DaemonAddress == TofuBackup && counts.Reads == 1 && counts.Restarts == 1 && switched.Count == 0
                     && secrets.PinFor(TofuBackup) is null && !secrets.IsUnchecked(TofuBackup)
                     && vm.ShowNodeCertOffer && vm.RunningPin == TofuOtherPin
                     && vm.NodeSwitchNotice.EndsWith(" Its certificate is not pinned yet: this session accepts only the one it showed.", StringComparison.Ordinal);

        (WalletViewModel unread, WalletCredentials unreadSecrets, Dictionary<string, Func<DaemonProbe>> unreadNodes, _, Func<long> unreadAdvance, TofuCounts unreadCounts) =
            TofuWallet(NodeStart, TofuBackup);
        unreadNodes[TofuBackup] = () => Answer("stagenet");
        unread.ReadCertificateForCheck = (_, _) => Task.FromException<NodeCertificate>(new InvalidOperationException("The node could not be reached."));
        NodeGoesQuiet(unread, unreadAdvance, 3);
        bool stayed = unreadSecrets.DaemonAddress == NodeStart && unreadCounts.Restarts == 0 && unread.NodeSwitchNotice.Contains("no backup node answered", StringComparison.Ordinal);

        (WalletViewModel live, WalletCredentials liveSecrets, Dictionary<string, Func<DaemonProbe>> liveNodes, List<string> liveSwitched, Func<long> liveAdvance, TofuCounts liveCounts) =
            TofuWallet(NodeStart, TofuSkipped);
        liveSecrets.MarkUnchecked(TofuSkipped, skip: true);
        liveNodes[TofuSkipped] = () => Answer("stagenet");
        NodeGoesQuiet(live, liveAdvance, 3);
        bool switchedLive = liveSecrets.DaemonAddress == TofuSkipped && liveCounts.Reads == 0 && liveCounts.Restarts == 0 && liveSwitched.SequenceEqual([TofuSkipped])
                            && !live.ShowNodeCertOffer && !live.NodeSwitchNotice.Contains("not pinned yet", StringComparison.Ordinal);

        if (!moved || !stayed || !switchedLive)
        {
            failed.Add($"failover: read first and offered={moved} ('{vm.NodeSwitchNotice}', {counts.Reads} reads, {counts.Restarts} restarts), " +
                       $"unreadable backup passed over={stayed}, skipped backup switched live={switchedLive}");
        }
    }

    /// <summary>Renders the offer and the lines in every theme, measures their text contrast and checks that every text and
    /// button stays inside its box; saves the offer and the not pinned line in the dark and light themes.</summary>
    private static void CheckTofuScreens(string outDir, List<string> failed)
    {
        try
        {
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                string suffix = SuffixOf(theme);
                bool shoot = theme is AppTheme.Dark or AppTheme.Light;
                (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, _, Func<long> advance, _) =
                    TofuWallet(TofuNode, TofuSkipped, TofuPinnedBackup);
                secrets.MarkUnchecked(TofuSkipped, skip: true);
                secrets.SetPin(TofuPinnedBackup, TofuShownPin);
                Window window = ShowWallet(vm);
                try
                {
                    Control? Shown(string id) => window.GetVisualDescendants().OfType<Control>()
                        .FirstOrDefault(c => Avalonia.Automation.AutomationProperties.GetAutomationId(c) == id && c.IsEffectivelyVisible);

                    void Measure(string what, string id)
                    {
                        if (Shown(id) is not TextBlock text)
                        {
                            failed.Add($"{theme} {what}: not shown");
                            return;
                        }

                        text.BringIntoView();
                        Settle();
                        (double p5, _) = MeasuredContrast(window, text);
                        if (p5 < 4.5)
                        {
                            failed.Add($"{theme} {what}: {p5:0.00}:1, needs 4.5:1");
                        }
                    }

                    // Every text and button of the box lies inside it, and no text draws wider than its own box. In the backup
                    // list only the texts are held to it: its icon buttons stand a pixel over their rows by design.
                    void LaidOut(string what, string id, bool textsOnly = false)
                    {
                        if (Shown(id) is not { } box)
                        {
                            failed.Add($"{theme} {what}: not shown");
                            return;
                        }

                        box.BringIntoView();
                        Settle();
                        Rect outer = BoxIn(box, window);
                        foreach (Control part in box.GetVisualDescendants().OfType<Control>()
                                     .Where(c => (c is TextBlock || (c is Button && !textsOnly)) && c.IsEffectivelyVisible && c.Bounds.Width > 0
                                                 && !c.GetVisualAncestors().Any(a => a is TextBox)))
                        {
                            Rect at = BoxIn(part, window);
                            double drawn = part is TextBlock t ? t.TextLayout.TextLines.Select(l => l.Start + l.Width).DefaultIfEmpty(0).Max() : 0;
                            if (at.Left < outer.Left - 0.5 || at.Right > outer.Right + 0.5 || at.Top < outer.Top - 0.5 || at.Bottom > outer.Bottom + 0.5
                                || drawn > at.Width + 0.5)
                            {
                                string words = part is TextBlock tb ? tb.Text ?? string.Empty : Avalonia.Automation.AutomationProperties.GetAutomationId(part) ?? part.GetType().Name;
                                failed.Add($"{theme} {what}: \"{words[..Math.Min(40, words.Length)]}\" at {at} outside {outer} or cut (draws {drawn:0})");
                            }
                        }
                    }

                    Settle();
                    Measure("offer", "Wallet.NodeCertOffer.Text");
                    Measure("offer fingerprint", "Wallet.NodeCertOffer.Fingerprint");
                    Measure("offer advice", "Wallet.NodeCertOffer.Advice");
                    LaidOut("offer", "Wallet.NodeCertOffer");
                    if (shoot)
                    {
                        SaveFrame(window, outDir, "wallet-cert-offer" + suffix);
                        CheckAccessibleNames("wallet-cert-offer" + suffix, window);
                    }

                    vm.OpenManageCommand.Execute(null);
                    Settle();
                    Measure("certificate read at the start", "Manage.Cert.Fingerprint");
                    LaidOut("read line with Use without checking", "Manage.Cert");

                    vm.NodeAddress = TofuTyped;
                    Settle();
                    Measure("not pinned line", "Manage.Cert.NotPinned");
                    LaidOut("not pinned line", "Manage.Cert");
                    if (shoot)
                    {
                        SaveFrame(window, outDir, "wallet-manage-cert-notpinned" + suffix);
                        CheckAccessibleNames("wallet-manage-cert-notpinned" + suffix, window);
                    }

                    Measure("backup row mark Not checked", "Manage.Nodes.NotChecked");
                    LaidOut("backup list", "Manage.Nodes.List", textsOnly: true);

                    vm.NodeAddress = TofuSkipped;
                    Settle();
                    Measure("not checked line", "Manage.Cert.NotChecked");
                    LaidOut("not checked line", "Manage.Cert");

                    vm.CloseManageCommand.Execute(null);
                    nodes[TofuNode] = () => throw new NodeCertificateChangedException(TofuOtherPin);
                    NodeGoesQuiet(vm, advance, 1);
                    vm.OpenManageCommand.Execute(null);
                    Settle();
                    Measure("changed line", "Manage.Cert.Changed");
                    LaidOut("changed line", "Manage.Cert");
                    if (Shown("Manage.Cert.SkipChanged") is null || Shown("Manage.Cert.RemoveChanged") is not null)
                    {
                        failed.Add($"{theme}: the changed line of a node read at the start offers Use without checking and not Remove the pin");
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
    }
}
