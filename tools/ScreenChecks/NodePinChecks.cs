using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the certificate pins of https:// nodes in Manage, Name &amp; node. The line under the node field shows
/// one of its states (not pinned, read, pinned, changed); a pin of the wallet's own node restarts the backend and is never
/// sent by a live switch; a pin set in the field goes with its address to the node or the backups; a changed certificate
/// shows on the sync line and in a closable notice, counts as a silent node, and is never pinned again by itself.</summary>
internal static partial class Program
{
    private const string PinNode = "https://pinned.example.org:38089";
    private const string PinBackup = "https://backup.example.org:38089";
    private const string PinTyped = "https://typed.example.org:38089";
    private const string PinShown = "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa7777bbbb8888";
    private const string PinOther = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static void CheckNodePins(string outDir)
    {
        var failed = new List<string>();
        CheckCertificateLineStates(failed);
        CheckPinOfTheNodeRestarts(failed);
        CheckFieldPinTravels(failed);
        CheckChangedCertificate(failed);
        CheckPinScreens(outDir, failed);
        Expect(failed.Count == 0,
            "Node pins ok: the certificate line shows not pinned, read, pinned and changed; a pasted fingerprint must match; a pin of the wallet's node restarts the backend and a move to or from a pinned node never switches live; a pin set in the field goes with its address; a changed certificate shows on the sync line and in a closable notice, moves the wallet to a backup and is never pinned again by itself; readable in every theme.",
            "Node pins: " + string.Join("; ", failed));
    }

    private static NodeCertificate Shown(string fingerprint = PinShown, bool vouched = false) =>
        new(fingerprint, "pinned.example.org", vouched ? "Example CA" : "pinned.example.org", new DateTime(2027, 3, 1, 0, 0, 0, DateTimeKind.Utc), vouched);

    /// <summary>Checks the states of the line and what each button does, on a node in the field that is not kept yet.</summary>
    private static void CheckCertificateLineStates(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, _, _, _) = NodeWallet();
        int reads = 0;
        vm.ReadCertificateForCheck = (_, _) =>
        {
            reads++;
            return Task.FromResult(Shown());
        };
        vm.OpenManageCommand.Execute(null);
        bool hiddenForHttp = !vm.ShowCertificateLine; // the wallet's node is http://

        vm.NodeAddress = PinTyped;
        bool notPinned = vm.ShowCertificateLine && vm.CertificateNotPinned && !vm.CertificateRead && !vm.CertificatePinned && !vm.CertificateChanged;

        Run(vm.CheckCertificateCommand.ExecuteAsync(null));
        bool read = reads == 1 && vm.CertificateRead && vm.ReadFingerprint == WalletViewModel.InTwoRows(PinShown)
                    && vm.ReadValidUntil == "2027-03-01" && vm.ReadVouchText.StartsWith("Self-signed", StringComparison.Ordinal);

        // A pasted fingerprint is compared with what the node showed: another one is refused, a malformed one too.
        vm.PastedFingerprint = PinOther;
        Run(vm.PinCertificateCommand.ExecuteAsync(null));
        bool otherRefused = vm.FieldPin is null && vm.ManageNoticeIsError && vm.ManageNotice == "The node answered with a different certificate.";
        vm.PastedFingerprint = "aa:bb";
        Run(vm.PinCertificateCommand.ExecuteAsync(null));
        bool junkRefused = vm.FieldPin is null && vm.ManageNoticeIsError;
        vm.PastedFingerprint = "SHA256 Fingerprint=" + string.Join(':', PinShown.ToUpperInvariant().Chunk(2).Select(c => new string(c)));
        Run(vm.PinCertificateCommand.ExecuteAsync(null));
        bool pinned = vm.FieldPin == PinShown && vm.CertificatePinned && !vm.ManageNoticeIsError
                      && vm.PinnedText == "Pinned: aaaa 1111 bbbb …" && secrets.NodePins.Count == 0; // not kept until the address is

        vm.ShowPinCommand.Execute(null);
        bool shownWhole = vm.PinnedText == "Pinned:\n" + WalletViewModel.InTwoRows(PinShown) && vm.ShowPinLabel == "Hide";

        Run(vm.RemovePinCommand.ExecuteAsync(null));
        bool removed = vm.FieldPin is null && vm.CertificateNotPinned;

        // Another address in the field starts over; an onion address is never offered a pin.
        vm.NodeAddress = "https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089";
        bool onionHidden = !vm.ShowCertificateLine;

        if (!hiddenForHttp || !notPinned || !read || !otherRefused || !junkRefused || !pinned || !shownWhole || !removed || !onionHidden)
        {
            failed.Add($"line states: hidden for http={hiddenForHttp}, not pinned={notPinned}, read={read}, other pasted refused={otherRefused}, " +
                       $"junk refused={junkRefused}, pinned={pinned} ('{vm.PinnedText}'), whole={shownWhole}, removed={removed}, onion hidden={onionHidden}");
        }
    }

    /// <summary>Checks that a pin of the wallet's own node is saved and restarts the backend, and that moves to and from a
    /// pinned node restart it too instead of a live switch (set_daemon does not pin).</summary>
    private static void CheckPinOfTheNodeRestarts(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, _, List<string> switched, _) = NodeWalletOn(PinNode, NodeTyped);
        int restarts = 0;
        int saves = 0;
        vm.RestartForCheck = () =>
        {
            restarts++;
            vm.StartedForCheck(null); // the new backend runs under the pin saved for its node
            return Task.CompletedTask;
        };
        vm.SaveForCheck = () =>
        {
            saves++;
            return Task.FromResult<string?>(null);
        };
        vm.ReadCertificateForCheck = (_, _) => Task.FromResult(Shown());
        vm.OpenManageCommand.Execute(null);
        Run(vm.CheckCertificateCommand.ExecuteAsync(null));
        Run(vm.PinCertificateCommand.ExecuteAsync(null));
        bool pinned = secrets.PinFor(PinNode) == PinShown && restarts == 1 && saves == 1 && vm.CertificatePinned
                      && vm.ManageNotice.StartsWith("Pinned.", StringComparison.Ordinal);

        // A payment under review holds a pin change of the node, which needs a restart.
        vm.ShowSendConfirm = true;
        Run(vm.RemovePinCommand.ExecuteAsync(null));
        bool heldForPayment = secrets.PinFor(PinNode) == PinShown && restarts == 1 && vm.ManageNoticeIsError;
        vm.ShowSendConfirm = false;

        // A failed save changes nothing.
        vm.SaveForCheck = () => Task.FromResult<string?>("The vault is full.");
        Run(vm.RemovePinCommand.ExecuteAsync(null));
        bool keptOnFailure = secrets.PinFor(PinNode) == PinShown && restarts == 1 && vm.ManageNoticeIsError;
        vm.SaveForCheck = () => Task.FromResult<string?>(null);

        // From the pinned node to an http:// backup: a restart, never set_daemon.
        vm.NodeAddress = NodeTyped;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool awayRestarted = secrets.DaemonAddress == NodeTyped && restarts == 2 && switched.Count == 0 && secrets.PinFor(PinNode) == PinShown;

        // Back to the pinned node (now a backup): a restart again, and the pin is still there.
        vm.NodeAddress = PinNode;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool backRestarted = secrets.DaemonAddress == PinNode && restarts == 3 && switched.Count == 0 && vm.CertificatePinned;

        // Removing the pin of the node restarts once more and leaves an unpinned node.
        Run(vm.RemovePinCommand.ExecuteAsync(null));
        bool unpinned = secrets.PinFor(PinNode) is null && restarts == 4 && vm.CertificateNotPinned;

        if (!pinned || !heldForPayment || !keptOnFailure || !awayRestarted || !backRestarted || !unpinned)
        {
            failed.Add($"pin of the node: pinned and restarted={pinned} ({restarts} restarts, {saves} saves, '{vm.ManageNotice}'), held for a payment={heldForPayment}, " +
                       $"kept when the save failed={keptOnFailure}, away by restart={awayRestarted}, back by restart={backRestarted} ({switched.Count} live switches), unpinned={unpinned}");
        }
    }

    /// <summary>Checks that a pin set in the field for an address not kept yet goes with it to the backups or the node,
    /// and that the backup row says so.</summary>
    private static void CheckFieldPinTravels(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, _) = NodeWallet();
        int restarts = 0;
        vm.RestartForCheck = () =>
        {
            restarts++;
            return Task.CompletedTask;
        };
        vm.ReadCertificateForCheck = (_, _) => Task.FromResult(Shown());
        nodes[PinBackup] = () => Answer("stagenet");
        nodes[PinTyped] = () => Answer("stagenet");
        vm.OpenManageCommand.Execute(null);

        vm.NodeAddress = PinBackup;
        Run(vm.CheckCertificateCommand.ExecuteAsync(null));
        Run(vm.PinCertificateCommand.ExecuteAsync(null));
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool backupPinned = secrets.BackupNodes.SequenceEqual([PinBackup]) && secrets.PinFor(PinBackup) == PinShown
                            && vm.BackupNodes.Count == 1 && vm.BackupNodes[0].IsPinned && restarts == 0;

        // An https:// backup not pinned yet waits for a choice (the first press reads its certificate); skipped, it is
        // listed without the Pinned mark.
        vm.NodeAddress = PinTyped;
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool waited = secrets.BackupNodes.Count == 1 && vm.CertificateRead && vm.ManageNoticeIsError;
        Run(vm.SkipCertificateCommand.ExecuteAsync(null));
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool plainBackup = waited && secrets.BackupNodes.Count == 2 && secrets.PinFor(PinTyped) is null && !vm.BackupNodes[1].IsPinned && vm.BackupNodes[1].IsUnchecked;

        // The pinned backup, picked by hand: a restart, and the field shows its pin.
        vm.NodeAddress = PinBackup;
        bool fieldShowsStored = vm.CertificatePinned && vm.FieldPin == PinShown;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool switchedPinned = secrets.DaemonAddress == PinBackup && secrets.PinFor(PinBackup) == PinShown && restarts == 1 && switched.Count == 0;

        // Removing the pinned node from the backups later takes its pin with it.
        vm.NodeAddress = NodeStart;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null)); // back to the http:// node; the pinned one becomes a backup
        BackupNodeRow row = vm.BackupNodes.First(r => r.Address == PinBackup);
        Run(vm.RemoveBackupNodeCommand.ExecuteAsync(row));
        bool removedWithPin = !secrets.BackupNodes.Contains(PinBackup) && secrets.NodePins.Count == 0;

        // The skipped backup picked by hand goes live without a certificate check, and the http:// node after it with
        // the normal switch: both service calls, chosen by the wallet's own record of the skip.
        var calls = new List<(string Address, bool WithoutCheck)>();
        vm.SetDaemonForCheck = (address, withoutCheck) =>
        {
            calls.Add((address, withoutCheck));
            return Task.CompletedTask;
        };
        vm.NodeAddress = PinTyped;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        vm.NodeAddress = NodeStart;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool bothOverloads = calls.SequenceEqual([(PinTyped, true), (NodeStart, false)]);

        if (!backupPinned || !plainBackup || !fieldShowsStored || !switchedPinned || !removedWithPin || !bothOverloads)
        {
            failed.Add($"pin travels: to the backups={backupPinned}, plain backup unmarked={plainBackup}, field shows the stored pin={fieldShowsStored}, " +
                       $"switched with a restart={switchedPinned} ({restarts} restarts, {switched.Count} live), removed with its pin={removedWithPin}, " +
                       $"live switches by the skip [{string.Join(", ", calls)}]");
        }
    }

    /// <summary>Checks a pinned node that shows another certificate: the sync line, the notice, the changed state in
    /// Manage, trusting the new certificate, and the move to a backup when nothing is done.</summary>
    private static void CheckChangedCertificate(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, _, Func<long> advance) = NodeWalletOn(PinNode, NodeTyped);
        secrets.SetPin(PinNode, PinShown);
        int restarts = 0;
        vm.RestartForCheck = () =>
        {
            restarts++;
            return Task.CompletedTask;
        };
        nodes[PinNode] = () => throw new NodeCertificateChangedException(PinOther);

        NodeGoesQuiet(vm, advance, 1);
        vm.ApplyDaemonProbe(default); // the sync line as a refresh turn leaves it
        bool syncLine = vm.SyncText == "The certificate of this node changed. Check it in Manage.";
        bool notice = vm.NodeSwitchNotice.Contains(NodePin.Grouped(PinOther), StringComparison.Ordinal) && secrets.PinFor(PinNode) == PinShown;

        vm.OpenManageCommand.Execute(null);
        bool changedState = vm.CertificateChanged && vm.CanTrustNewCertificate && vm.ChangedFingerprint == WalletViewModel.InTwoRows(PinOther);
        Run(vm.TrustNewCertificateCommand.ExecuteAsync(null));
        bool trusted = secrets.PinFor(PinNode) == PinOther && restarts == 1 && vm.CertificatePinned && !vm.CertificateChanged;
        vm.CloseManageCommand.Execute(null);

        // With nothing done, a changed certificate moves the wallet to its backup after the usual minute.
        (WalletViewModel auto, WalletCredentials autoSecrets, Dictionary<string, Func<DaemonProbe>> autoNodes, _, Func<long> autoAdvance) = NodeWalletOn(PinNode, NodeTyped);
        autoSecrets.SetPin(PinNode, PinShown);
        auto.RestartForCheck = () => Task.CompletedTask;
        autoNodes[PinNode] = () => throw new NodeCertificateChangedException(PinOther);
        autoNodes[NodeTyped] = () => Answer("stagenet");
        NodeGoesQuiet(auto, autoAdvance, 3);
        bool movedOn = autoSecrets.DaemonAddress == NodeTyped && autoSecrets.PinFor(PinNode) == PinShown
                       && auto.NodeSwitchNotice.StartsWith("The certificate of the node of this wallet changed, so it switched", StringComparison.Ordinal);

        if (!syncLine || !notice || !changedState || !trusted || !movedOn)
        {
            failed.Add($"changed certificate: sync line={syncLine} ('{vm.SyncText}'), notice={notice}, changed state={changedState}, " +
                       $"trusted with a restart={trusted} ({restarts}), moved to a backup={movedOn} ('{auto.NodeSwitchNotice}')");
        }
    }

    /// <summary>Renders the line in each state in every theme, checks its text contrast, and closes the changed-certificate
    /// notice.</summary>
    private static void CheckPinScreens(string outDir, List<string> failed)
    {
        try
        {
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                string suffix = SuffixOf(theme);
                (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, _, Func<long> advance) =
                    NodeWalletOn(PinNode, NodeSeth, PinBackup);
                secrets.SetPin(PinBackup, PinShown);
                vm.RestartForCheck = () => Task.CompletedTask;
                vm.ReadCertificateForCheck = (_, _) => Task.FromResult(Shown());
                vm.OpenManageCommand.Execute(null);
                Window window = ShowWallet(vm);
                try
                {
                    void Measure(string what, string id)
                    {
                        Settle();
                        TextBlock? text = window.GetVisualDescendants().OfType<TextBlock>()
                            .FirstOrDefault(t => Avalonia.Automation.AutomationProperties.GetAutomationId(t) == id && t.IsEffectivelyVisible);
                        if (text is null)
                        {
                            failed.Add($"{theme} {what}: not shown");
                            return;
                        }

                        (double p5, _) = MeasuredContrast(window, text);
                        if (p5 < 4.5)
                        {
                            failed.Add($"{theme} {what}: {p5:0.00}:1, needs 4.5:1");
                        }
                    }

                    Measure("not pinned line", "Manage.Cert.NotPinned");
                    if (theme is AppTheme.Dark or AppTheme.Light)
                    {
                        SaveFrame(window, outDir, "manage-cert-notpinned" + suffix);
                        CheckAccessibleNames("manage-cert-notpinned" + suffix, window);
                    }

                    Run(vm.CheckCertificateCommand.ExecuteAsync(null));
                    Measure("fingerprint read", "Manage.Cert.Fingerprint");
                    Measure("vouch line", "Manage.Cert.Vouch");
                    if (theme is AppTheme.Dark or AppTheme.Light)
                    {
                        SaveFrame(window, outDir, "manage-cert-read" + suffix);
                        CheckAccessibleNames("manage-cert-read" + suffix, window);
                    }

                    Run(vm.PinCertificateCommand.ExecuteAsync(null));
                    Measure("pinned line", "Manage.Cert.Pinned");
                    Measure("backup row mark", "Manage.Nodes.Pinned");
                    if (theme is AppTheme.Dark or AppTheme.Light)
                    {
                        SaveFrame(window, outDir, "manage-cert-pinned" + suffix);
                    }

                    // The node changes its certificate: the closable notice, then the changed state in Manage.
                    vm.CloseManageCommand.Execute(null);
                    nodes[PinNode] = () => throw new NodeCertificateChangedException(PinOther);
                    NodeGoesQuiet(vm, advance, 1);
                    vm.ApplyDaemonProbe(default); // the sync line as a refresh turn leaves it
                    Settle();
                    bool syncLine = vm.SyncText.StartsWith("The certificate of this node changed", StringComparison.Ordinal);
                    Border callout = Find<Border>(window, "Wallet.NodeSwitched");
                    bool shown = callout.IsEffectivelyVisible && callout.Classes.Contains("warning") && vm.NodeSwitchNotice.Contains("certificate", StringComparison.Ordinal);
                    if (theme is AppTheme.Dark or AppTheme.Light)
                    {
                        SaveFrame(window, outDir, "wallet-cert-changed" + suffix);
                    }

                    if (CloseButtons.CloseButtonOf(callout) is { } close)
                    {
                        close.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
                    }

                    Settle();
                    bool closed = !callout.IsVisible;
                    vm.OpenManageCommand.Execute(null);
                    Measure("changed line", "Manage.Cert.Changed");
                    if (theme is AppTheme.Dark or AppTheme.Light)
                    {
                        SaveFrame(window, outDir, "manage-cert-changed" + suffix);
                        CheckAccessibleNames("manage-cert-changed" + suffix, window);
                    }

                    Measure("changed fingerprint", "Manage.Cert.ChangedFingerprint");
                    if (!shown || !closed || !syncLine)
                    {
                        failed.Add($"{theme}: changed-certificate notice shown={shown}, closed={closed}, sync line={syncLine}");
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
