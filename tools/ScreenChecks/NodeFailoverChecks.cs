using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the backup nodes of a wallet. Manage lists them (added from the picker or typed, tested first, moved up
/// and down, removed). A node unanswered for a minute moves the wallet to the first backup that answers on its network,
/// along the path Use this node takes, with a closable notice. No move happens during a payment, to another network, to a
/// listed node that did not answer, when Tor is what is down, or away from the user's own node on this computer.</summary>
internal static partial class Program
{
    private const string NodeLocal = "http://127.0.0.1:38081"; // the user's own node: never left by itself
    private const string NodeStart = "http://start.example.org:38081"; // a typed stagenet node on another computer
    private const string NodeSeth = "http://node.sethforprivacy.com:38089"; // stagenet presets
    private const string NodeDevs = "http://node.monerodevs.org:38089";
    private const string NodeTyped = "http://stagenet.example.org:38081";
    private const string NodeTyped2 = "http://other.example.net:38081";

    private static void CheckNodeFailover(string outDir)
    {
        var failed = new List<string>();
        CheckBackupListEditing(failed);
        CheckMoveOnFailure(failed);
        CheckNoMoveWhenHeld(failed);
        CheckSecureWalletKeepsNoBackups(failed);
        CheckNodeTimeouts(failed);
        CheckFailedMoves(failed);
        CheckNodeIsWatchedWhileTheBackendWaits(failed);
        CheckSwitchAwayFromASilentNode(failed);
        CheckRestartAskedAgain(failed);
        CheckBehindBackupsPassedOver(failed);
        CheckOwnNodeNeverLeft(failed);
        CheckNodeJitter(failed);
        CheckTorDownDuringTheMove(failed);
        CheckHandPickedNodeStartsAfresh(failed);
        CheckNodeListScreens(outDir, failed);
        CheckSettingsRoundTripWithBackups(failed);
        CheckFullVaultRefusesABackup(failed);
        Expect(failed.Count == 0,
            "Backup nodes ok: added from the picker or typed after a test on the network of the wallet, moved and removed; an unanswered node moves the wallet to the first backup that answers, along the path of Use this node, with a closable notice in both themes; no move during a payment, to another network, while Tor is down or under unread settings.",
            "Backup nodes: " + string.Join("; ", failed));
    }

    /// <summary>Builds a stagenet wallet on a node of another computer (<see cref="NodeStart"/>) with a stand-in backend,
    /// so the node checks, the live switch and the clock belong to the check.</summary>
    private static (WalletViewModel Vm, WalletCredentials Secrets, Dictionary<string, Func<DaemonProbe>> Nodes, List<string> Switched, Func<long> Advance) NodeWallet(params string[] backups) =>
        NodeWalletOn(NodeStart, backups);

    /// <summary>Builds the same as <see cref="NodeWallet"/>, on <paramref name="start"/>.</summary>
    private static (WalletViewModel Vm, WalletCredentials Secrets, Dictionary<string, Func<DaemonProbe>> Nodes, List<string> Switched, Func<long> Advance) NodeWalletOn(string start, params string[] backups)
    {
        WalletViewModel vm = Wallet();
        WalletCredentials secrets = vm.Profile.Profile.Wallets.First(w => w.Id == vm.WalletId);
        secrets.DaemonAddress = start;
        secrets.BackupNodes = [.. backups];
        vm.ShowRouteForPreview(DaemonAddress.IsLoopback(start) ? "Local node" : "Direct");
        var nodes = new Dictionary<string, Func<DaemonProbe>>(StringComparer.Ordinal);
        var switched = new List<string>();
        long t = 1_000_000_000;
        vm.Clock = () => t;
        vm.NodeJitter = ms => ms; // fixed waits; CheckNodeJitter covers the variation
        vm.ProbeTestChain = (_, _, _) => Task.FromResult(LocalTestChain.No);
        vm.ProbeNodeForCheck = (address, _) => nodes.TryGetValue(address, out Func<DaemonProbe>? answer)
            ? Task.FromResult(answer())
            : Task.FromException<DaemonProbe>(new InvalidOperationException("Could not reach the node."));
        vm.SetDaemonForCheck = (address, _) =>
        {
            switched.Add(address);
            return Task.CompletedTask;
        };
        return (vm, secrets, nodes, switched, () => t += SteadyClock.DelayTicks(31_000));
    }

    private static DaemonProbe Answer(string netType) => new(3_000_000, 0, true, true) { NetType = netType };

    /// <summary>Lets the own node of the wallet miss <paramref name="checks"/> checks (the signal of the sync line), with a turn of the refresh loop after each.</summary>
    private static void NodeGoesQuiet(WalletViewModel vm, Func<long> advance, int checks)
    {
        vm.RefreshForCheck = vm.AskNodeAsync;
        for (int i = 0; i < checks; i++)
        {
            vm.DaemonHeight = 0; // asked on every turn while it is silent
            vm.RequestRefreshSoon();
            Run(vm.RefreshTickAsync());
            advance();
        }
    }

    private static void CheckBackupListEditing(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, _, _) = NodeWallet();
        vm.OpenManageCommand.Execute(null);
        nodes[NodeSeth] = () => Answer("stagenet");
        nodes[NodeTyped] = () => Answer("stagenet");
        nodes[NodeTyped2] = () => Answer("mainnet"); // a typed node that reports another network
        nodes[NodeDevs] = () => Answer("stagenet");

        // From the picker a node is tested and added at the end, and the box returns to the node of the wallet.
        vm.SelectedNodePreset = RemoteNodes.All.First(n => n.Url == NodeSeth);
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool picked = secrets.BackupNodes.SequenceEqual([NodeSeth]) && !vm.ManageNoticeIsError && vm.NodeAddress == NodeStart
                      && vm.BackupNodes.Count == 1 && vm.ManageNotice.StartsWith("Added as backup 1", StringComparison.Ordinal);

        // A typed node whose test fails is not added.
        vm.NodeAddress = "http://quiet.example.org:38081";
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool quietRefused = secrets.BackupNodes.Count == 1 && vm.ManageNoticeIsError && vm.ManageNotice.StartsWith("Not added", StringComparison.Ordinal);

        // Another network, both as a mainnet preset and as a typed node that reports mainnet.
        vm.NodeAddress = RemoteNodes.All.First(n => n.NetworkIndex == 0).Url;
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool presetRefused = secrets.BackupNodes.Count == 1 && vm.ManageNoticeIsError && vm.ManageNotice.Contains("mainnet", StringComparison.Ordinal);
        vm.NodeAddress = NodeTyped2;
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool saidRefused = secrets.BackupNodes.Count == 1 && vm.ManageNoticeIsError && vm.ManageNotice.Contains("runs mainnet", StringComparison.Ordinal);

        // The node of the wallet itself, and a node already listed.
        vm.NodeAddress = NodeStart + "/";
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool ownRefused = secrets.BackupNodes.Count == 1 && vm.ManageNoticeIsError;
        vm.NodeAddress = NodeSeth.ToUpperInvariant();
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool twiceRefused = secrets.BackupNodes.Count == 1 && vm.ManageNoticeIsError;

        // While settings wait for a review, a node on another computer is neither asked nor added.
        AppSettings settings = AppServices.Instance.Settings;
        bool wasReview = settings.NeedsReview;
        settings.RequireReview("test");
        vm.NodeAddress = NodeTyped;
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool reviewRefused = secrets.BackupNodes.Count == 1 && vm.ManageNoticeIsError && vm.ManageNotice.Contains("The settings file could not be read", StringComparison.Ordinal);
        if (!wasReview)
        {
            settings.ConfirmReview();
        }

        // Up to four in order, then moved and removed with the row buttons.
        foreach (string node in new[] { NodeTyped, NodeDevs, "http://fourth.example.org:38081" })
        {
            nodes.TryAdd(node, () => Answer("stagenet"));
            vm.NodeAddress = node;
            Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        }

        nodes["http://fifth.example.org:38081"] = () => Answer("stagenet");
        vm.NodeAddress = "http://fifth.example.org:38081";
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool capped = secrets.BackupNodes.Count == WalletCredentials.MaxBackupNodes && vm.ManageNoticeIsError
                      && vm.BackupNodesTitle.Contains("4 OF 4", StringComparison.Ordinal);
        bool rowsFollow = vm.BackupNodes.Select(r => r.Address).SequenceEqual(secrets.BackupNodes)
                          && !vm.BackupNodes[0].CanMoveUp && !vm.BackupNodes[^1].CanMoveDown;

        Run(vm.MoveBackupNodeUpCommand.ExecuteAsync(vm.BackupNodes[2]));
        bool movedUp = secrets.BackupNodes.SequenceEqual([NodeSeth, NodeDevs, NodeTyped, "http://fourth.example.org:38081"]);
        Run(vm.MoveBackupNodeDownCommand.ExecuteAsync(vm.BackupNodes[0]));
        bool movedDown = secrets.BackupNodes.SequenceEqual([NodeDevs, NodeSeth, NodeTyped, "http://fourth.example.org:38081"]);
        Run(vm.RemoveBackupNodeCommand.ExecuteAsync(vm.BackupNodes[3]));
        bool removed = secrets.BackupNodes.SequenceEqual([NodeDevs, NodeSeth, NodeTyped]) && vm.BackupNodes.Count == 3;

        // A stale row, from before the list moved, changes nothing.
        var stale = new BackupNodeRow(1, NodeTyped, false, true);
        Run(vm.RemoveBackupNodeCommand.ExecuteAsync(stale));
        bool staleIgnored = secrets.BackupNodes.Count == 3;

        // Use this node on a backup swaps the two, and the list keeps every node.
        vm.NodeAddress = NodeSeth;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool swapped = secrets.DaemonAddress == NodeSeth && secrets.BackupNodes.SequenceEqual([NodeDevs, NodeStart, NodeTyped]);

        if (!(picked && quietRefused && presetRefused && saidRefused && ownRefused && twiceRefused && reviewRefused && capped && rowsFollow
              && movedUp && movedDown && removed && staleIgnored && swapped))
        {
            failed.Add($"editing: picked={picked}, unanswered refused={quietRefused}, mainnet preset refused={presetRefused}, said mainnet refused={saidRefused}, " +
                       $"own node refused={ownRefused}, listed twice refused={twiceRefused}, unread settings refused={reviewRefused}, four at most={capped}, " +
                       $"rows={rowsFollow}, up={movedUp}, down={movedDown}, removed={removed}, stale row ignored={staleIgnored}, Use this node swaps={swapped} " +
                       $"[{string.Join(", ", secrets.BackupNodes)}] '{vm.ManageNotice}'");
        }
    }

    private static void CheckMoveOnFailure(List<string> failed)
    {
        // The first backup does not answer and the second does, so after a minute of silence the wallet moves live to the second.
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) =
            NodeWallet(NodeSeth, NodeDevs);
        nodes[NodeDevs] = () => Answer("stagenet");
        NodeGoesQuiet(vm, advance, 2);
        bool waited = switched.Count == 0 && secrets.DaemonAddress == NodeStart && vm.NodeSwitchNotice.Length == 0;
        NodeGoesQuiet(vm, advance, 1);
        bool moved = switched.SequenceEqual([NodeDevs]) && secrets.DaemonAddress == NodeDevs
                     && secrets.BackupNodes.SequenceEqual([NodeStart, NodeSeth]) // in rotation, the node left behind goes after the others
                     && vm.NodeSwitchNotice.Contains(NodeDevs, StringComparison.Ordinal) && !vm.FailoverDue;

        // The new node answers and nothing more happens; when it goes quiet too, the next in turn follows (the first node, then SethForPrivacy).
        nodes[NodeDevs] = () => Answer("stagenet");
        vm.RefreshForCheck = vm.AskNodeAsync;
        vm.DaemonHeight = 0;
        vm.RequestRefreshSoon();
        Run(vm.RefreshTickAsync());
        bool stays = switched.Count == 1 && !vm.FailoverDue;
        nodes.Remove(NodeDevs);
        nodes[NodeStart] = () => Answer("stagenet");
        NodeGoesQuiet(vm, advance, 3);
        bool round = switched.SequenceEqual([NodeDevs, NodeStart]) && secrets.DaemonAddress == NodeStart
                     && secrets.BackupNodes.SequenceEqual([NodeSeth, NodeDevs]);

        // While Tor is not connected the node is neither asked nor blamed, however long that lasts.
        (WalletViewModel torVm, WalletCredentials torSecrets, Dictionary<string, Func<DaemonProbe>> torNodes, List<string> torSwitched, Func<long> torAdvance) =
            NodeWallet(NodeSeth);
        torNodes[NodeSeth] = () => Answer("stagenet");
        torVm.ShowRouteForPreview("Tor", torUp: false);
        NodeGoesQuiet(torVm, torAdvance, 5);
        bool torDownIgnored = torSwitched.Count == 0 && torSecrets.DaemonAddress == NodeStart && !torVm.FailoverDue;

        // When no backup answers, the wallet keeps its node, says so and rests before asking again.
        (WalletViewModel lone, WalletCredentials loneSecrets, Dictionary<string, Func<DaemonProbe>> loneNodes, List<string> loneSwitched, Func<long> loneAdvance) =
            NodeWallet(NodeSeth, NodeTyped);
        int asked = 0; // counts the backups asked; the node of the wallet is asked on every turn
        lone.ProbeNodeForCheck = (address, _) =>
        {
            asked += address == NodeStart ? 0 : 1;
            return address == NodeTyped ? Task.FromResult(Answer("testnet")) // answers on another network, so it is never a target
                : Task.FromException<DaemonProbe>(new InvalidOperationException("Could not reach the node."));
        };
        NodeGoesQuiet(lone, loneAdvance, 3);
        int askedOnce = asked;
        string loneSaid = lone.NodeSwitchNotice;
        bool kept = loneSwitched.Count == 0 && loneSecrets.DaemonAddress == NodeStart && loneSecrets.BackupNodes.SequenceEqual([NodeSeth, NodeTyped])
                    && loneSaid.Contains($"no backup node can take over now: {NodeTyped} answered, but it runs another network.", StringComparison.Ordinal);
        (WalletViewModel alone, _, _, _, Func<long> aloneAdvance) = NodeWallet(NodeSeth, NodeTyped);
        NodeGoesQuiet(alone, aloneAdvance, 3);
        kept &= alone.NodeSwitchNotice.Contains("no backup node answered either", StringComparison.Ordinal); // said only when that is so
        NodeGoesQuiet(lone, loneAdvance, 3); // a minute and a half later it is still resting
        bool rested = asked == askedOnce && !lone.FailoverDue;
        loneNodes[NodeStart] = () => Answer("stagenet");
        lone.ProbeNodeForCheck = (address, _) => loneNodes.TryGetValue(address, out Func<DaemonProbe>? a)
            ? Task.FromResult(a()) : Task.FromException<DaemonProbe>(new InvalidOperationException("no"));
        lone.DaemonHeight = 0;
        lone.RequestRefreshSoon();
        Run(lone.RefreshTickAsync());
        bool noticeGoes = lone.NodeSwitchNotice.Length == 0;

        if (!(waited && moved && stays && round && torDownIgnored && kept && rested && noticeGoes))
        {
            failed.Add($"moving on: waited a minute={waited}, moved to the next that answers={moved}, stays while it answers={stays}, round in order={round} " +
                       $"[{secrets.DaemonAddress}; {string.Join(", ", secrets.BackupNodes)}; switched {string.Join(", ", switched)}], " +
                       $"Tor down not blamed={torDownIgnored}, none answered kept={kept} ('{loneSaid}' / '{alone.NodeSwitchNotice}'), rested={rested} ({asked} asks), notice gone when it answers={noticeGoes}");
        }
    }

    private static void CheckNoMoveWhenHeld(List<string> failed)
    {
        // A payment being confirmed, sent or relayed holds the wallet on its node.
        var held = new List<string>();
        foreach (string what in new[] { "confirm", "send", "relay", "starts while asking" })
        {
            (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) = NodeWallet(NodeSeth);
            nodes[NodeSeth] = what == "starts while asking"
                ? () =>
                {
                    vm.Sending = true; // a payment is built while the backup is being asked
                    return Answer("stagenet");
                }
                : () => Answer("stagenet");
            switch (what)
            {
                case "confirm": vm.ShowSendConfirm = true; break;
                case "send": vm.Sending = true; break;
                case "relay": vm.RelayingForCheck(true); break;
            }

            NodeGoesQuiet(vm, advance, 4);
            if (what != "starts while asking")
            {
                Run(vm.FailOverAsync()); // the same when called directly
            }

            if (switched.Count > 0 || secrets.DaemonAddress != NodeStart || !secrets.BackupNodes.SequenceEqual([NodeSeth]))
            {
                held.Add(what);
            }
        }

        // A backup of another network in the vault (written by hand, for example) is never a target.
        (WalletViewModel other, WalletCredentials otherSecrets, Dictionary<string, Func<DaemonProbe>> otherNodes, List<string> otherSwitched, Func<long> otherAdvance) =
            NodeWallet(RemoteNodes.All.First(n => n.NetworkIndex == 0).Url);
        otherNodes[otherSecrets.BackupNodes[0]] = () => Answer("mainnet");
        NodeGoesQuiet(other, otherAdvance, 4);
        bool otherNetworkRefused = otherSwitched.Count == 0 && otherSecrets.DaemonAddress == NodeStart;

        // With unread settings, a backup on another computer is not asked.
        (WalletViewModel review, WalletCredentials reviewSecrets, Dictionary<string, Func<DaemonProbe>> reviewNodes, List<string> reviewSwitched, Func<long> reviewAdvance) =
            NodeWallet(NodeSeth);
        int asked = 0;
        reviewNodes[NodeSeth] = () =>
        {
            asked++;
            return Answer("stagenet");
        };
        AppSettings settings = AppServices.Instance.Settings;
        bool wasReview = settings.NeedsReview;
        settings.RequireReview("test");
        try
        {
            NodeGoesQuiet(review, reviewAdvance, 4);
        }
        finally
        {
            if (!wasReview)
            {
                settings.ConfirmReview();
            }
        }

        bool reviewHeld = reviewSwitched.Count == 0 && asked == 0 && reviewSecrets.DaemonAddress == NodeStart;

        if (held.Count > 0 || !otherNetworkRefused || !reviewHeld)
        {
            failed.Add($"held: moved during a payment ({string.Join(", ", held)}), another network refused={otherNetworkRefused}, unread settings held={reviewHeld}");
        }
    }

    /// <summary>Checks that a node which does not answer in time (the timeout of the probe, while the wallet is unlocked)
    /// counts as unanswered, so the move continues to the next backup and Add reports that the node was not added.</summary>
    private static void CheckNodeTimeouts(List<string> failed)
    {
        static Task<DaemonProbe> TimedOut() => Task.FromException<DaemonProbe>(new TaskCanceledException("The request was canceled due to the configured HttpClient.Timeout."));

        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) =
            NodeWallet(NodeSeth, NodeDevs);
        nodes[NodeDevs] = () => Answer("stagenet");
        vm.ProbeNodeForCheck = (address, _) => address == NodeSeth ? TimedOut()
            : nodes.TryGetValue(address, out Func<DaemonProbe>? answer) ? Task.FromResult(answer())
            : Task.FromException<DaemonProbe>(new InvalidOperationException("Could not reach the node."));
        NodeGoesQuiet(vm, advance, 3);
        bool movedOn = switched.SequenceEqual([NodeDevs]) && secrets.DaemonAddress == NodeDevs;

        (WalletViewModel add, WalletCredentials addSecrets, _, _, _) = NodeWallet();
        add.OpenManageCommand.Execute(null);
        add.ProbeNodeForCheck = (_, _) => TimedOut();
        add.NodeAddress = NodeTyped;
        Run(add.AddBackupNodeCommand.ExecuteAsync(null));
        bool addSaid = addSecrets.BackupNodes.Count == 0 && add.ManageNoticeIsError && add.ManageNotice.StartsWith("Not added", StringComparison.Ordinal);
        if (!movedOn || !addSaid)
        {
            failed.Add($"timeouts: the move went on past a node that timed out={movedOn} [{string.Join(", ", switched)}], Add said it was not added={addSaid} ('{add.ManageNotice}')");
        }
    }

    /// <summary>Checks that a move the vault cannot save never reaches the backend, rests and is reported, and that a backup
    /// the backend refuses is skipped for the next one.</summary>
    private static void CheckFailedMoves(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) =
            NodeWallet(NodeSeth);
        int asked = 0;
        nodes[NodeSeth] = () =>
        {
            asked++;
            return Answer("stagenet");
        };
        vm.SaveForCheck = () => Task.FromResult<string?>("The vault is full.");
        NodeGoesQuiet(vm, advance, 3);
        int askedOnce = asked;
        bool untouched = switched.Count == 0 && secrets.DaemonAddress == NodeStart && secrets.BackupNodes.SequenceEqual([NodeSeth])
                         && vm.NodeSwitchNotice.Contains("could not be saved", StringComparison.Ordinal) && !vm.FailoverDue;
        NodeGoesQuiet(vm, advance, 4); // two minutes later it still rests and the backup is not asked again
        bool rested = asked == askedOnce && switched.Count == 0;

        (WalletViewModel refuse, WalletCredentials refuseSecrets, Dictionary<string, Func<DaemonProbe>> refuseNodes, _, Func<long> refuseAdvance) =
            NodeWallet(NodeSeth, NodeDevs);
        refuseNodes[NodeSeth] = () => Answer("stagenet");
        refuseNodes[NodeDevs] = () => Answer("stagenet");
        var tried = new List<string>();
        refuse.SetDaemonForCheck = (address, _) =>
        {
            tried.Add(address);
            return address == NodeSeth ? Task.FromException(new InvalidOperationException("set_daemon refused")) : Task.CompletedTask;
        };
        NodeGoesQuiet(refuse, refuseAdvance, 3);
        bool next = tried.SequenceEqual([NodeSeth, NodeDevs]) && refuseSecrets.DaemonAddress == NodeDevs
                    && refuseSecrets.BackupNodes.SequenceEqual([NodeStart, NodeSeth]);

        if (!untouched || !rested || !next)
        {
            failed.Add($"failed moves: an unsaved move left the backend alone and said so={untouched} ('{vm.NodeSwitchNotice}'), rested={rested} ({asked} asks), " +
                       $"a refused backup passed over={next} [{refuseSecrets.DaemonAddress}; {string.Join(", ", refuseSecrets.BackupNodes)}; tried {string.Join(", ", tried)}]");
        }
    }

    /// <summary>wallet-rpc has one thread, so while a node that does not answer holds a request of it, a refresh waits for minutes.
    /// The node is asked all the same, at its own pace, and after the usual minute the backend is ended and started on the
    /// backup, not asked to switch.</summary>
    private static void CheckNodeIsWatchedWhileTheBackendWaits(List<string> failed)
    {
        using var answers = new ManualResetEventSlim();
        using var backend = new WalletRpcStandIn(_ =>
        {
            answers.Wait(TimeSpan.FromMinutes(1));
            return new { };
        });
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) = NodeWallet(NodeSeth);
        var service = new MoneroWalletService("unused");
        service.AttachRpcForTesting(new MoneroRpcClient(backend.Endpoint));
        vm.UseBackendForCheck(service);
        nodes[NodeSeth] = () => Answer("stagenet");
        int asked = 0, restarts = 0;
        nodes[NodeStart] = () =>
        {
            asked++;
            throw new InvalidOperationException("Could not reach the node.");
        };
        vm.RestartForCheck = () =>
        {
            restarts++;
            return Task.CompletedTask;
        };
        vm.StartedForCheck(null);
        advance();
        Run(vm.AskNodeAsync()); // the last refresh that got through met a node that had just gone
        asked = 0;
        vm.RequestRefreshSoon();
        Task refresh = vm.RefreshTickAsync(); // and this one waits for the backend
        Run(vm.WatchNodeAsync());
        bool rests = asked == 0; // the refresh has only begun
        for (int i = 0; i < 2; i++)
        {
            advance();
            Run(vm.WatchNodeAsync());
        }

        bool moved = !refresh.IsCompleted && asked == 2 && restarts == 1 && switched.Count == 0 && secrets.DaemonAddress == NodeSeth
                     && secrets.BackupNodes.SequenceEqual([NodeStart]) && vm.NodeSwitchNotice.Contains(NodeSeth, StringComparison.Ordinal);
        answers.Set();
        Run(refresh);
        Run(service.DisposeAsync().AsTask());

        // A payment under review keeps its node and its backend here as well.
        (WalletViewModel paying, WalletCredentials payingSecrets, Dictionary<string, Func<DaemonProbe>> payingNodes, _, Func<long> payingAdvance) = NodeWallet(NodeSeth);
        payingNodes[NodeSeth] = () => Answer("stagenet");
        paying.ShowSendConfirm = true;
        for (int i = 0; i < 5; i++)
        {
            payingAdvance();
            Run(paying.WatchNodeAsync());
        }

        bool held = payingSecrets.DaemonAddress == NodeStart;
        if (!rests || !moved || !held)
        {
            failed.Add($"a backend that waits: the refresh asks first={rests}, moved after a minute={moved} ({asked} asks, {restarts} restarts, switched live [{string.Join(", ", switched)}], " +
                       $"now {secrets.DaemonAddress}, '{vm.NodeSwitchNotice}'), held by a payment={held}");
        }
    }

    /// <summary>Switch to this node is pressed because the node is dead, and the backend, held up by it, does not hear the
    /// switch. It is ended then and started on the new node. A backend that is busy with a node that does answer is left to
    /// finish.</summary>
    private static void CheckSwitchAwayFromASilentNode(List<string> failed)
    {
        foreach (string what in new[] { "silent", "busy", "gave up", "payment" })
        {
            (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, _, _) = NodeWallet(NodeSeth);
            long t = 1_000_000_000;
            vm.Clock = () => t += SteadyClock.DelayTicks(7_000); // time passes with every look at it
            vm.StartedForCheck(null);
            int restarts = 0, oldNodeAsked = 0;
            var heard = new TaskCompletionSource();
            vm.RestartForCheck = () =>
            {
                restarts++;
                return Task.CompletedTask;
            };
            vm.SetDaemonForCheck = (_, _) => what == "gave up" ? Task.FromException(new TimeoutException()) : heard.Task;
            nodes[NodeTyped] = () => Answer("stagenet");
            nodes[NodeStart] = () =>
            {
                oldNodeAsked++;
                if (what == "payment")
                {
                    vm.ShowSendConfirm = true; // the payment was ready while the switch waited
                }

                if (what != "busy")
                {
                    throw new InvalidOperationException("Could not reach the node.");
                }

                if (oldNodeAsked == 2)
                {
                    heard.SetResult(); // the step of the scan is done
                }

                return Answer("stagenet");
            };
            vm.OpenManageCommand.Execute(null);
            vm.NodeAddress = NodeTyped;
            Run(vm.ApplyNodeCommand.ExecuteAsync(null), 60);
            (int Restarts, string Node, bool Error) expected = what switch
            {
                "busy" => (0, NodeTyped, false),
                "payment" => (0, NodeStart, true),
                _ => (1, NodeTyped, false),
            };
            if ((restarts, secrets.DaemonAddress, vm.ManageNoticeIsError) != expected)
            {
                failed.Add($"leaving a node, {what}: {restarts} restarts, on {secrets.DaemonAddress}, the old node asked {oldNodeAsked} times, '{vm.ManageNotice}'");
            }
        }

        // The backend refuses every backup that answers, which is not the same as none answering.
        (WalletViewModel refused, WalletCredentials refusedSecrets, Dictionary<string, Func<DaemonProbe>> refusedNodes, _, Func<long> advance) = NodeWallet(NodeSeth);
        refusedNodes[NodeSeth] = () => Answer("stagenet");
        refused.SetDaemonForCheck = (_, _) => Task.FromException(new InvalidOperationException("Refused for a reason."));
        NodeGoesQuiet(refused, advance, 3);
        if (refusedSecrets.DaemonAddress != NodeStart || refused.NodeSwitchNotice.Contains("no backup node answered", StringComparison.Ordinal)
            || !refused.NodeSwitchNotice.Contains($"{NodeSeth} answered, but the wallet could not switch to it.", StringComparison.Ordinal))
        {
            failed.Add($"a backup the backend refuses: '{refused.NodeSwitchNotice}'");
        }
    }

    /// <summary>Checks that a move needing a restart asks again once saved. A payment opened for review meanwhile, or a move
    /// to a backup no longer wanted because the node answered, keeps its backend, and the change is reverted.</summary>
    private static void CheckRestartAskedAgain(List<string> failed)
    {
        // Use this node toward a node of another chain, which needs a restart, while a payment opens for review during the save.
        (WalletViewModel vm, WalletCredentials secrets, _, _, _) = NodeWallet(NodeSeth);
        int restarts = 0;
        vm.RestartForCheck = () =>
        {
            restarts++;
            return Task.CompletedTask;
        };
        vm.ProbeTestChain = (_, _, _) => Task.FromResult(LocalTestChain.Yes);
        vm.SaveForCheck = () =>
        {
            vm.ShowSendConfirm = true; // Review pressed while the vault was written
            return Task.FromResult<string?>(null);
        };
        vm.OpenManageCommand.Execute(null);
        vm.NodeAddress = NodeSeth;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool handHeld = restarts == 0 && secrets.DaemonAddress == NodeStart && secrets.BackupNodes.SequenceEqual([NodeSeth]) && vm.ManageNoticeIsError;
        vm.ShowSendConfirm = false;

        // The move to a backup, when the node answers again while the move is being saved.
        (WalletViewModel auto, WalletCredentials autoSecrets, Dictionary<string, Func<DaemonProbe>> autoNodes, _, Func<long> advance) = NodeWallet(NodeSeth);
        autoNodes[NodeSeth] = () => Answer("stagenet");
        int autoRestarts = 0;
        auto.RestartForCheck = () =>
        {
            autoRestarts++;
            return Task.CompletedTask;
        };
        auto.ProbeTestChain = (_, _, _) => Task.FromResult(LocalTestChain.Yes);
        auto.SaveForCheck = () =>
        {
            if (autoSecrets.DaemonAddress == NodeSeth)
            {
                auto.NoteNodeAnswered(); // the node is back, so the move is no longer wanted
            }

            return Task.FromResult<string?>(null);
        };
        NodeGoesQuiet(auto, advance, 3);
        bool autoHeld = autoRestarts == 0 && autoSecrets.DaemonAddress == NodeStart && autoSecrets.BackupNodes.SequenceEqual([NodeSeth]);

        if (!handHeld || !autoHeld)
        {
            failed.Add($"asked again before a restart: Use this node held for a payment={handHeld} ({restarts} restarts, '{vm.ManageNotice}'), " +
                       $"the move held once the node answered={autoHeld} ({autoRestarts} restarts, {autoSecrets.DaemonAddress})");
        }
    }

    /// <summary>Checks that a backup still downloading the chain, or far behind the wallet, is skipped for one that can serve it.</summary>
    private static void CheckBehindBackupsPassedOver(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) =
            NodeWallet(NodeSeth, NodeDevs, NodeTyped);
        vm.Height = 3_000_000;
        nodes[NodeSeth] = () => new DaemonProbe(1_200_000, 3_000_000, false, true) { NetType = "stagenet" }; // still syncing
        nodes[NodeDevs] = () => new DaemonProbe(2_990_000, 0, false, false) { NetType = "stagenet" }; // reports nothing and is far behind
        nodes[NodeTyped] = () => new DaemonProbe(2_999_995, 0, false, false) { NetType = "stagenet" }; // a few blocks behind, which is acceptable
        NodeGoesQuiet(vm, advance, 3);
        bool passed = switched.SequenceEqual([NodeTyped]) && secrets.DaemonAddress == NodeTyped;
        if (!passed)
        {
            failed.Add($"behind backups: passed over for one that can serve={passed} [{secrets.DaemonAddress}; switched {string.Join(", ", switched)}]");
        }
    }

    /// <summary>Checks that the user's own node on this computer is never left for a backup on its own. The wallet stays,
    /// reports it once per outage in a closable notice that names the node, and reports it again in the next outage.</summary>
    private static void CheckOwnNodeNeverLeft(List<string> failed)
    {
        foreach (string own in new[] { NodeLocal, "http://localhost:38081", "http://[::1]:38081" })
        {
            (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) =
                NodeWalletOn(own, NodeSeth);
            nodes[NodeSeth] = () => Answer("stagenet");
            int said = 0;
            vm.PropertyChanged += (_, e) => said += e.PropertyName == nameof(WalletViewModel.NodeSwitchNotice) && vm.NodeSwitchNotice.Length > 0 ? 1 : 0;
            NodeGoesQuiet(vm, advance, 3);
            bool stayed = switched.Count == 0 && secrets.DaemonAddress == own && secrets.BackupNodes.SequenceEqual([NodeSeth]);
            bool named = vm.NodeSwitchNotice.StartsWith("Your own node is not answering", StringComparison.Ordinal)
                         && vm.NodeSwitchNotice.Contains(own, StringComparison.Ordinal);
            int saidOnce = said;
            NodeGoesQuiet(vm, advance, 6); // three more minutes of the same outage, with no repeat
            bool once = said == saidOnce && saidOnce > 0 && switched.Count == 0;

            nodes[own] = () => Answer("stagenet"); // once it answers the notice goes, and the next outage is reported again
            vm.DaemonHeight = 0;
            vm.RequestRefreshSoon();
            Run(vm.RefreshTickAsync());
            bool gone = vm.NodeSwitchNotice.Length == 0;
            nodes.Remove(own);
            NodeGoesQuiet(vm, advance, 3);
            bool again = said > saidOnce && vm.NodeSwitchNotice.Length > 0 && switched.Count == 0 && secrets.DaemonAddress == own;
            if (!(stayed && named && once && gone && again))
            {
                failed.Add($"own node {own}: stayed={stayed}, named={named} ('{vm.NodeSwitchNotice}'), said once an outage={once} ({said}), gone when it answers={gone}, said in the next outage={again}");
            }
        }
    }

    /// <summary>Checks that the minute before a move and the rest after a fruitless one vary by up to a quarter, drawn as each
    /// begins, so wallets sharing a node do not move in step.</summary>
    private static void CheckNodeJitter(List<string> failed)
    {
        // With a long draw of 75 s there is no move after 62 s and a move after 93 s.
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) = NodeWallet(NodeSeth);
        nodes[NodeSeth] = () => Answer("stagenet");
        var asked = new List<int>();
        vm.NodeJitter = ms =>
        {
            asked.Add(ms);
            return ms + (ms / 4);
        };
        NodeGoesQuiet(vm, advance, 3);
        bool waitedLonger = switched.Count == 0;
        NodeGoesQuiet(vm, advance, 1);
        bool movedLater = switched.SequenceEqual([NodeSeth]) && secrets.DaemonAddress == NodeSeth;

        // The rest after no backup answered is drawn as well.
        (WalletViewModel lone, _, _, _, Func<long> loneAdvance) = NodeWallet(NodeTyped);
        var loneAsked = new List<int>();
        lone.NodeJitter = ms =>
        {
            loneAsked.Add(ms);
            return ms;
        };
        NodeGoesQuiet(lone, loneAdvance, 3);
        bool restDrawn = loneAsked.Contains((int)WalletViewModel.NodeFailoverRest.TotalMilliseconds) && asked.Contains((int)WalletViewModel.NodeFailoverAfter.TotalMilliseconds);

        // The draw of the app itself stays within a quarter either way.
        Func<int, int> draw = Wallet().NodeJitter;
        int[] draws = [.. Enumerable.Range(0, 400).Select(_ => draw(60_000))];
        bool spread = draws.All(d => d is >= 45_000 and <= 75_000) && draws.Distinct().Count() > 50;

        if (!(waitedLonger && movedLater && restDrawn && spread))
        {
            failed.Add($"jitter: a long draw waited={waitedLonger}, then moved={movedLater}, the rest drawn={restDrawn}, the app's draws within a quarter={spread}");
        }
    }

    /// <summary>Checks that Tor going down during the move, or not being connected for the route of a backup, ends the round.
    /// The backups after it are neither asked nor blamed, nothing rests, and the next turn starts over.</summary>
    private static void CheckTorDownDuringTheMove(List<string> failed)
    {
        var results = new List<string>();
        foreach (string how in new[] { "route goes down", "Tor not ready" })
        {
            (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) =
                NodeWallet(NodeSeth, NodeDevs);
            vm.ShowRouteForPreview("Tor", torUp: true);
            nodes[NodeDevs] = () => Answer("stagenet");
            int devsAsked = 0;
            vm.ProbeNodeForCheck = (address, _) =>
            {
                if (address == NodeSeth)
                {
                    if (how == "route goes down")
                    {
                        vm.ShowRouteForPreview("Tor", torUp: false);
                        return Task.FromException<DaemonProbe>(new InvalidOperationException("Could not reach the node."));
                    }

                    return Task.FromException<DaemonProbe>(new TorNotReadyException("Tor is not connected."));
                }

                devsAsked += address == NodeDevs ? 1 : 0;
                return nodes.TryGetValue(address, out Func<DaemonProbe>? answer) ? Task.FromResult(answer())
                    : Task.FromException<DaemonProbe>(new InvalidOperationException("Could not reach the node."));
            };
            NodeGoesQuiet(vm, advance, 3);
            bool ended = switched.Count == 0 && devsAsked == 0 && secrets.DaemonAddress == NodeStart && vm.NodeSwitchNotice.Length == 0;
            bool noRest = how == "route goes down" || vm.FailoverDue; // with Tor not ready the move is due again at once, and with Tor down the node is not blamed
            if (!ended || !noRest)
            {
                results.Add($"{how}: round ended={ended} (later backup asked {devsAsked}x, '{vm.NodeSwitchNotice}'), no rest={noRest}");
            }
        }

        if (results.Count > 0)
        {
            failed.Add("Tor down during the move: " + string.Join("; ", results));
        }
    }

    /// <summary>Checks that a node the user picks during an outage is judged from that moment. One unanswered check of it does
    /// not move the wallet at once, and a rest from the outage of the old node does not carry over.</summary>
    private static void CheckHandPickedNodeStartsAfresh(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) =
            NodeWallet(NodeSeth);
        NodeGoesQuiet(vm, advance, 3); // a minute and a half of silence with SethForPrivacy silent too, so it rests
        bool restedBefore = !vm.FailoverDue && vm.NodeSwitchNotice.Length > 0;

        vm.OpenManageCommand.Execute(null);
        vm.NodeAddress = NodeTyped; // chosen by hand, a node outside the backups
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool picked = secrets.DaemonAddress == NodeTyped && vm.NodeSwitchNotice.Length == 0;
        nodes[NodeSeth] = () => Answer("stagenet");
        NodeGoesQuiet(vm, advance, 1); // the new node misses a single check
        bool notAtOnce = switched.SequenceEqual([NodeTyped]) && !vm.FailoverDue;
        NodeGoesQuiet(vm, advance, 2); // after a minute of its own silence it moves, with no rest carried over
        bool movedOnItsOwnWindow = switched.SequenceEqual([NodeTyped, NodeSeth]) && secrets.DaemonAddress == NodeSeth;
        if (!(restedBefore && picked && notAtOnce && movedOnItsOwnWindow))
        {
            failed.Add($"hand-picked node: rested before={restedBefore}, picked and the old notice gone={picked}, not moved on at once={notAtOnce}, " +
                       $"moved after its own minute={movedOnItsOwnWindow} [switched {string.Join(", ", switched)}]");
        }
    }

    /// <summary>Checks that opening and closing Settings from a wallet whose Manage sheet lists two backups logs no binding
    /// error, because the row buttons reach the wallet through a null-safe path while the data context of the sheet goes.</summary>
    private static void CheckSettingsRoundTripWithBackups(List<string> failed)
    {
        (WalletViewModel vm, _, _, _, _) = NodeWallet(NodeSeth, NodeDevs);
        vm.OpenManageCommand.Execute(null);
        var shell = new MainWindowViewModel(vm);
        var window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
        window.Show();
        Settle();
        int before = BindingErrors.Count;
        try
        {
            int rows = window.GetVisualDescendants().OfType<Button>().Count(b => Avalonia.Automation.AutomationProperties.GetAutomationId(b) == "Manage.Nodes.Remove");
            shell.Current = new SettingsViewModel();
            Settle();
            shell.Current = vm;
            Settle();
            List<string> logged = [.. BindingErrors.Skip(before)];
            if (rows != 2 || logged.Count > 0)
            {
                failed.Add($"Settings and back with two backups: {rows} rows, {logged.Count} binding errors ({string.Join("; ", logged.Distinct().Take(3))})");
            }
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that a vault a backup would leave without enough room (a nearly full format-1 vault) refuses it at Add,
    /// plainly and with nothing saved, instead of failing a routine save later. With room it is added.</summary>
    private static void CheckFullVaultRefusesABackup(List<string> failed)
    {
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, _, _) = NodeWallet();
        vm.OpenManageCommand.Execute(null);
        nodes[NodeTyped] = () => Answer("stagenet");
        int saves = 0;
        vm.SaveForCheck = () =>
        {
            saves++;
            return Task.FromResult<string?>(null);
        };
        vm.VaultRoomForCheck = () => WalletViewModel.RoomToKeepAfterABackup - 1;
        vm.NodeAddress = NodeTyped;
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool refused = secrets.BackupNodes.Count == 0 && saves == 0 && vm.ManageNoticeIsError
                       && vm.ManageNotice.StartsWith("Not added", StringComparison.Ordinal) && vm.ManageNotice.Contains("space", StringComparison.Ordinal);
        vm.VaultRoomForCheck = () => WalletViewModel.RoomToKeepAfterABackup;
        Run(vm.AddBackupNodeCommand.ExecuteAsync(null));
        bool added = secrets.BackupNodes.SequenceEqual([NodeTyped]) && saves == 1 && !vm.ManageNoticeIsError;
        if (!refused || !added)
        {
            failed.Add($"full vault: refused plainly with nothing saved={refused} ('{vm.ManageNotice}'), added with room={added}");
        }
    }

    /// <summary>Checks that a secure wallet keeps nothing. It never moves to a backup, even one put in its list by hand, and
    /// adding or changing one does nothing.</summary>
    private static void CheckSecureWalletKeepsNoBackups(List<string> failed)
    {
        WalletCredentials secrets = null!;
        WalletViewModel secure = OpenSecureForPreview(SecureDemoProfile(), prepare: w =>
        {
            w.DaemonAddress = "http://start.example.org:18081"; // not the user's own node, which is never left anyway
            w.BackupNodes = [NodeTyped2];
            secrets = w;
        });
        string network = secrets.Network.ToString().ToLowerInvariant();
        var switched = new List<string>();
        long t = 1_000_000_000;
        secure.Clock = () => t;
        secure.ShowRouteForPreview("Direct");
        secure.ProbeTestChain = (_, _, _) => Task.FromResult(LocalTestChain.No);
        secure.ProbeNodeForCheck = (address, _) => address == NodeTyped2
            ? Task.FromResult(Answer(network))
            : Task.FromException<DaemonProbe>(new InvalidOperationException("Could not reach the node."));
        secure.SetDaemonForCheck = (address, _) =>
        {
            switched.Add(address);
            return Task.CompletedTask;
        };
        string node = secrets.DaemonAddress;
        NodeGoesQuiet(secure, () => t += SteadyClock.DelayTicks(31_000), 4);
        Run(secure.FailOverAsync());
        bool stayed = switched.Count == 0 && secrets.DaemonAddress == node && !secure.FailoverDue && secure.NodeSwitchNotice.Length == 0;

        secure.NodeAddress = NodeTyped;
        Run(secure.AddBackupNodeCommand.ExecuteAsync(null));
        Run(secure.RemoveBackupNodeCommand.ExecuteAsync(new BackupNodeRow(1, NodeTyped2, false, false)));
        bool inert = secrets.BackupNodes.SequenceEqual([NodeTyped2]);
        if (!stayed || !inert)
        {
            failed.Add($"secure wallet: kept its node={stayed}, list untouched={inert} [{string.Join(", ", secrets.BackupNodes)}]");
        }
    }

    /// <summary>Checks that Manage with four backups fits the window, that every button is named, and that the notice of a
    /// move shows and closes, in both themes.</summary>
    private static void CheckNodeListScreens(string outDir, List<string> failed)
    {
        // Match the direct route in NodeWalletOn even when this check runs on a fresh Tor profile.
        AppSettings settings = AppServices.Instance.Settings;
        bool savedTor = settings.UseBuiltInTor;
        string savedProxy = settings.ProxyAddress;
        try
        {
            settings.UseBuiltInTor = false;
            settings.ProxyAddress = string.Empty;
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                string name = theme.ToLowerInvariant();
                (WalletViewModel vm, _, Dictionary<string, Func<DaemonProbe>> nodes, _, Func<long> advance) =
                    NodeWallet(NodeSeth, NodeDevs, NodeTyped, "http://fourth.example.org:38081");
                vm.OpenManageCommand.Execute(null);
                Window window = ShowWallet(vm);
                try
                {
                    var sheet = window.GetVisualDescendants().OfType<Xrypt.App.Views.Wallet.ManageSheet>().First();
                    int rows = window.GetVisualDescendants().OfType<Button>().Count(b => Avalonia.Automation.AutomationProperties.GetAutomationId(b) == "Manage.Nodes.Remove" && b.IsEffectivelyVisible);
                    bool kept = new[] { "Manage.Node", "Manage.TestNode", "Manage.ApplyNode", "Manage.PresetNodes", "Manage.Nodes.Add" }.All(id => OnScreen(window, id));
                    if (rows != 4 || !kept || sheet.Bounds.Height + 32 > 760 - 46)
                    {
                        failed.Add($"{name}: {rows} rows, existing controls kept={kept}, the section is {sheet.Bounds.Height + 32:0} px of {760 - 46}");
                    }

                    SaveFrame(window, outDir, "manage-nodes-" + name);
                    CheckAccessibleNames("manage-nodes-" + name, window);

                    // The node goes quiet and the wallet moves on, so the notice shows, closes and shows again for the next move.
                    vm.CloseManageCommand.Execute(null);
                    nodes[NodeSeth] = () => Answer("stagenet");
                    NodeGoesQuiet(vm, advance, 3);
                    Settle();
                    Border notice = Find<Border>(window, "Wallet.NodeSwitched");
                    bool shown = notice.IsEffectivelyVisible && !notice.Classes.Contains("warning");
                    SaveFrame(window, outDir, "wallet-node-switched-" + name);
                    CheckAccessibleNames("wallet-node-switched-" + name, window);
                    if (Xrypt.App.CloseButtons.CloseButtonOf(notice) is { } close)
                    {
                        close.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
                    }

                    Settle();
                    bool closed = !notice.IsVisible;
                    nodes.Remove(NodeSeth);
                    nodes[NodeDevs] = () => Answer("stagenet");
                    NodeGoesQuiet(vm, advance, 3);
                    Settle();
                    bool again = notice.IsEffectivelyVisible && vm.NodeSwitchNotice.Contains(NodeDevs, StringComparison.Ordinal);
                    if (!shown || !closed || !again)
                    {
                        failed.Add($"{name}: notice shown={shown}, closed={closed}, shown again for the next move={again}");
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
            settings.UseBuiltInTor = savedTor;
            settings.ProxyAddress = savedProxy;
            AppTheme.Apply(AppTheme.Dark);
        }
    }
}
