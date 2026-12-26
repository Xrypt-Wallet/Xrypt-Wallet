using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>One backup node of a wallet as Manage lists it (number 1 is tried first), and whether its certificate is
/// pinned or, by the user's choice, not checked.</summary>
public sealed record BackupNodeRow(int Position, string Address, bool CanMoveUp, bool CanMoveDown, bool IsPinned = false, bool IsUnchecked = false)
{
    public string Number => Position.ToString(CultureInfo.InvariantCulture);

    public string UpName => $"Move backup {Number} higher";

    public string DownName => $"Move backup {Number} lower";

    public string RemoveName => $"Remove backup {Number}";
}

/// <summary>The backup nodes of a wallet (Manage, Name &amp; node) and the switch to the next one when its node stops
/// answering. The list belongs to the user: each node is picked or typed, tested first, on the network of this wallet,
/// and kept in the vault in the given order. Nothing is fetched from elsewhere and nothing is chosen at random. Both
/// profiles run this in the same way.</summary>
public sealed partial class WalletViewModel
{
    // ------------------------------------------------------------------ the list

    /// <summary>Gets the backup nodes in the order they are tried.</summary>
    public ObservableCollection<BackupNodeRow> BackupNodes { get; } = new();

    public bool HasBackupNodes => BackupNodes.Count > 0;

    public string BackupNodesTitle => string.Create(CultureInfo.InvariantCulture,
        $"BACKUP NODES ({BackupNodes.Count} OF {WalletCredentials.MaxBackupNodes}), IN THE ORDER TRIED");

    /// <summary>Allows one change to the node or its list at a time: Switch to this node, the list buttons, and a
    /// switch to a backup.</summary>
    private readonly SemaphoreSlim _nodeGate = new(1, 1);

    private const string NodeBusy = "The node of this wallet is changing at this moment. Try again shortly.";

    private void RebuildBackupRows()
    {
        BackupNodes.Clear();
        List<string> nodes = _secrets.BackupNodes;
        for (int i = 0; i < nodes.Count; i++)
        {
            BackupNodes.Add(new BackupNodeRow(i + 1, nodes[i], CanMoveUp: i > 0, CanMoveDown: i < nodes.Count - 1, IsPinned: _secrets.PinFor(nodes[i]) is not null,
                IsUnchecked: _secrets.IsUnchecked(nodes[i])));
        }

        OnPropertyChanged(nameof(HasBackupNodes));
        OnPropertyChanged(nameof(BackupNodesTitle));
    }

    /// <summary>Gets or sets what tests a node instead of contacting it over the network (for the
    /// checks).</summary>
    internal Func<string, CancellationToken, Task<DaemonProbe>>? ProbeNodeForCheck { get; set; }

    /// <summary>Asks <paramref name="address"/> about itself the way this wallet would reach it (<see
    /// cref="NodeProxyAsync"/>), checking its certificate as <paramref name="trust"/> says.</summary>
    internal async Task<DaemonProbe> ProbeNodeAsync(string address, NodeTrust trust, CancellationToken ct, bool startTor) =>
        await MoneroDiagnostics.ProbeDaemonInfoAsync(address, await NodeProxyAsync(address, ct, startTor), trust, ct);

    /// <summary>Returns the proxy a request to <paramref name="address"/> takes, the way this wallet would reach it: the
    /// wallet route when the node uses that route (and it is up), otherwise the route Test takes for a typed node.
    /// Through the built-in Tor while it is not connected nothing is sent (<see cref="TorNotReadyException"/>), and
    /// unless <paramref name="startTor"/> is set Tor is neither started nor awaited.</summary>
    private async Task<string?> NodeProxyAsync(string address, CancellationToken ct, bool startTor)
    {
        if (IsOffline)
        {
            throw new TorNotReadyException(OfflineNodeText);
        }

        if (AppServices.Instance.Settings.StayOffline)
        {
            throw new TorNotReadyException(AppServices.StaysOfflineText); // also for a wallet that is still connected
        }

        if (AppServices.Instance.NodeRouteProblem(address) is { } problem)
        {
            throw new NodeNeedsRouteException(problem);
        }

        string targetRoute = AppServices.Instance.DescribeRoute(address);
        bool ownRoute = IsReady && !RouteDown && !NodeSwitchNeedsRestart(RouteName, _route, targetRoute, ConfiguredProxy);
        if (!ownRoute && !startTor && targetRoute == "Tor" && !AppServices.Instance.Tor.IsReady)
        {
            throw new TorNotReadyException("Tor is not connected.");
        }

        return ownRoute ? _route : await AppServices.Instance.GetNetworkProxyAsync(address, ct);
    }

    private static string? ConfiguredProxy => AppServices.Instance.Settings.ProxyAddress.Trim() is { Length: > 0 } p ? p : null;

    /// <summary>Returns the wrong network message: a public node on another network cannot serve this
    /// wallet.</summary>
    private string? WrongNetwork(string address) =>
        RemoteNodes.NetworkOf(address) is { } nodeNetwork && nodeNetwork != (int)_secrets.Network
            ? $"That node runs {NetworkName(nodeNetwork)}, while this wallet is on {NetworkName((int)_secrets.Network)}."
            : null;

    /// <summary>Returns what a node reported about its chain when that chain is not the one of this wallet. A node that
    /// reports nothing passes (the rule above still applies), while one naming a chain this app does not know does not.
    /// The node's own words are never shown.</summary>
    internal string? OtherChain(DaemonProbe probe)
    {
        string mine = IsLocalTestChain ? "fakechain" : NetworkName((int)_secrets.Network);
        if (probe.NetType is not { Length: > 0 } said || said == mine)
        {
            return null;
        }

        string theirs = said switch
        {
            "mainnet" or "stagenet" or "testnet" => said,
            "fakechain" => "a private test chain",
            _ => "a chain unknown to Xrypt",
        };
        return $"That node runs {theirs}, while this wallet is on {(IsLocalTestChain ? "a private test chain" : NetworkName((int)_secrets.Network))}.";
    }

    /// <summary>Adds the node in the field as the last backup. It is tested first (it must answer, on the chain of this
    /// wallet, by the route it would use), then stored in the vault. It may not be the node of this wallet or one
    /// already listed, and the list holds at most four.</summary>
    [RelayCommand]
    private async Task AddBackupNodeAsync()
    {
        if (IsSecureWallet)
        {
            return; // a secure wallet keeps nothing, so it has no backup list (Manage shows none)
        }

        string address = NodeAddress.Trim();
        if (!DaemonAddress.IsValid(address) || address.Length > WalletCredentials.MaxNodeAddressLength)
        {
            Notice("A node is an http(s) URL, for example http://127.0.0.1:18081.", error: true);
            return;
        }

        if (AddBackupProblem(address) is { } problem)
        {
            Notice(problem, error: true);
            return;
        }

        if (!CanReachNodeNow(address))
        {
            Notice(SettingsNotRead, error: true);
            return;
        }

        if (WrongNetwork(address) is { } wrong)
        {
            Notice(wrong, error: true);
            return;
        }

        // An https:// node on another computer is pinned, or chosen to be used without checking, before it is kept.
        if (!await FieldTrustDecidedAsync())
        {
            return;
        }

        if (!_nodeGate.Wait(0))
        {
            Notice(NodeBusy, error: true);
            return;
        }

        try
        {
            Notice("Testing the node before adding it…");
            string? pin = NodePin.CanPin(address) ? _fieldPin : null; // a pin set in the field goes with its address
            bool skip = NodePin.CanPin(address) && pin is null && _fieldUnchecked; // and so does a skip
            NodeTrust trust = FieldTrust;
            DaemonProbe probe;
            try
            {
                probe = await (ProbeNodeForCheck?.Invoke(address, _cts.Token) ?? ProbeNodeAsync(address, trust, _cts.Token, startTor: true));
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                return; // locked in the meantime (a timed out node is handled below like any other failure)
            }
            catch (NodeCertificateChangedException ex)
            {
                if (FieldAddress == address)
                {
                    NoteCertificateChange(address, ex.Fingerprint);
                }

                Notice("Not added: the node answered with another certificate than the pinned one.", error: true);
                return;
            }
            catch (Exception ex)
            {
                Notice("Not added: " + (ex is OperationCanceledException ? "the node took too long to answer." : ex.Message), error: true);
                return;
            }

            if (OtherChain(probe) is { } chain)
            {
                Notice("Not added. " + chain, error: true);
                return;
            }

            if (AddBackupProblem(address) is { } changed)
            {
                Notice(changed, error: true); // the list changed while the node was being asked
                return;
            }

            List<string> before = _secrets.BackupNodes;
            var pinsBefore = new Dictionary<string, string>(_secrets.NodePins, StringComparer.Ordinal);
            List<string> uncheckedBefore = [.. _secrets.UncheckedNodes];
            _secrets.BackupNodes = [.. before, address];
            _secrets.SetPin(address, pin);
            if (skip)
            {
                _secrets.MarkUnchecked(address, skip: true);
            }

            if ((VaultRoomForCheck?.Invoke() ?? _profile.VaultRoomLeft()) is { } room && room < RoomToKeepAfterABackup)
            {
                // A backup that barely fits would make a later routine save (a new address, a payment record)
                // fail. It is refused here, plainly, with nothing changed.
                _secrets.BackupNodes = before;
                _secrets.NodePins = pinsBefore;
                _secrets.UncheckedNodes = uncheckedBefore;
                Notice("Not added: the vault is almost full, and a backup node would leave too little space for changes to this wallet. Remove a wallet, contacts or notes first.",
                    error: true);
                return;
            }

            if (await SaveProfileAsync() is { } error)
            {
                _secrets.BackupNodes = before;
                _secrets.NodePins = pinsBefore;
                _secrets.UncheckedNodes = uncheckedBefore;
                Notice(error, error: true);
                return;
            }

            RebuildBackupRows();
            NodeAddress = _secrets.DaemonAddress; // the field shows the node of this wallet again
            int position = _secrets.BackupNodes.Count;
            Notice(string.Create(CultureInfo.InvariantCulture, $"Added as backup {position}. It replied at block {probe.Height:N0}."));
        }
        finally
        {
            _nodeGate.Release();
        }
    }

    /// <summary>The space a vault slot must keep after a backup node is added, for the routine changes that
    /// follow.</summary>
    internal const int RoomToKeepAfterABackup = 512;

    /// <summary>Gets or sets the remaining vault space reported in place of the vault (for the checks, since a preview
    /// has no vault).</summary>
    internal Func<int?>? VaultRoomForCheck { get; set; }

    private string? AddBackupProblem(string address) =>
        WalletCredentials.SameNode(address, _secrets.DaemonAddress) ? "That is the node of this wallet. A backup has to be a different node."
        : _secrets.BackupNodes.Any(n => WalletCredentials.SameNode(n, address)) ? "That node is in the list already."
        : _secrets.BackupNodes.Count >= WalletCredentials.MaxBackupNodes ? $"A wallet holds at most {WalletCredentials.MaxBackupNodes} backup nodes. Remove one first."
        : null;

    [RelayCommand]
    private Task RemoveBackupNodeAsync(BackupNodeRow? row) =>
        ChangeBackupsAsync(row, (nodes, i) => nodes.RemoveAt(i), "Removed from the backups list.");

    [RelayCommand]
    private Task MoveBackupNodeUpAsync(BackupNodeRow? row) =>
        ChangeBackupsAsync(row, (nodes, i) =>
        {
            if (i > 0)
            {
                (nodes[i - 1], nodes[i]) = (nodes[i], nodes[i - 1]);
            }
        }, null);

    [RelayCommand]
    private Task MoveBackupNodeDownAsync(BackupNodeRow? row) =>
        ChangeBackupsAsync(row, (nodes, i) =>
        {
            if (i < nodes.Count - 1)
            {
                (nodes[i + 1], nodes[i]) = (nodes[i], nodes[i + 1]);
            }
        }, null);

    /// <summary>Changes the list at <paramref name="row"/> and saves it; nothing changes if it cannot be
    /// saved.</summary>
    private async Task ChangeBackupsAsync(BackupNodeRow? row, Action<List<string>, int> change, string? said)
    {
        if (row is null || IsSecureWallet)
        {
            return;
        }

        if (!_nodeGate.Wait(0))
        {
            Notice(NodeBusy, error: true);
            return;
        }

        try
        {
            List<string> before = _secrets.BackupNodes;
            int index = row.Position - 1;
            if (index < 0 || index >= before.Count || before[index] != row.Address)
            {
                RebuildBackupRows(); // the list changed in the meantime (the wallet switched to a backup), so show it as it is
                return;
            }

            List<string> after = [.. before];
            var pinsBefore = new Dictionary<string, string>(_secrets.NodePins, StringComparer.Ordinal);
            List<string> uncheckedBefore = [.. _secrets.UncheckedNodes];
            change(after, index);
            _secrets.BackupNodes = after;
            _secrets.DropOrphanPins(); // a removed backup takes its pin or its unchecked mark with it
            if (await SaveProfileAsync() is { } error)
            {
                _secrets.BackupNodes = before;
                _secrets.NodePins = pinsBefore;
                _secrets.UncheckedNodes = uncheckedBefore;
                Notice(error, error: true);
                return;
            }

            RebuildBackupRows();
            Notice(said ?? string.Empty); // shows a closed notice again when the same text returns
        }
        finally
        {
            _nodeGate.Release();
        }
    }

    // ------------------------------------------------------------------ switching when the node stops answering

    /// <summary>How long the node must stay silent before the wallet switches to a backup, plus or minus a
    /// quarter.</summary>
    internal static readonly TimeSpan NodeFailoverAfter = TimeSpan.FromSeconds(60);

    /// <summary>How long the backups rest after none of them answered, plus or minus a quarter.</summary>
    internal static readonly TimeSpan NodeFailoverRest = TimeSpan.FromMinutes(5);

    /// <summary>When the node stopped answering the app checks (<see cref="Clock"/>) and how many checks have failed
    /// since; null while it answers. This is the same signal as "Reaching the node" on the sync line.</summary>
    private long? _nodeFailingSince;

    private int _nodeFailures;

    /// <summary>No switch happens before this time (<see cref="Clock"/>), because none of the backups answered at
    /// the last attempt.</summary>
    private long? _failoverRestsUntil;

    /// <summary>Whether the notice says that no backup answered or that the user's own node does not answer; it
    /// disappears once the node answers again.</summary>
    private bool _noticeSaysNoneAnswered;

    /// <summary>Whether this outage of the user's own node was already reported (see <see
    /// cref="FailOverAsync"/>).</summary>
    private bool _ownNodeNoticeShown;

    /// <summary>Gets the closable notice shown when the wallet switched to another node on its own, or could not; empty
    /// otherwise.</summary>
    [ObservableProperty] private string _nodeSwitchNotice = string.Empty;

    /// <summary>Gets whether the notice is about a changed certificate, which is a warning and not a routine switch.</summary>
    [ObservableProperty] private bool _nodeNoticeWarns;

    private void ShowNodeSwitchNotice(string text, bool noneAnswered, bool warns = false)
    {
        NodeNoticeWarns = warns;
        _noticeSaysNoneAnswered = noneAnswered;
        NodeSwitchNotice = text;
        OnPropertyChanged(nameof(NodeSwitchNotice)); // reported again after being closed, so it shows again
    }

    /// <summary>How many blocks a backup may lag behind the height this wallet has reached and still be used.</summary>
    internal const ulong BackupBehindBlocks = 10;

    /// <summary>Returns whether a backup can serve the wallet now. One that is still downloading the chain, or lags
    /// well behind the height this wallet already reached, is skipped; a node that does not report whether it has
    /// caught up is judged by its height.</summary>
    internal bool CanServeNow(DaemonProbe probe) => !probe.StillSyncing && probe.Height + BackupBehindBlocks >= Height;

    /// <summary>Gets whether no switch may happen until <see cref="NodeFailoverRest"/> has
    /// passed.</summary>
    private void RestFailover() =>
        _failoverRestsUntil = Clock() + SteadyClock.DelayTicks(NodeJitter((int)NodeFailoverRest.TotalMilliseconds));

    /// <summary>Returns the switch delays plus or minus a quarter (<see cref="Jittered"/>), so wallets that share a
    /// node do not switch in lockstep when it stops; a check can fix them.</summary>
    internal Func<int, int> NodeJitter { get; set; } = Jittered;

    /// <summary>How long this outage must last before a switch (<see cref="NodeFailoverAfter"/>, jittered when the
    /// outage began).</summary>
    private int _failoverAfterMs = (int)NodeFailoverAfter.TotalMilliseconds;

    /// <summary>Records that the node answered the app check.</summary>
    internal void NoteNodeAnswered()
    {
        _nodeFailingSince = null;
        _nodeFailures = 0;
        _failoverRestsUntil = null;
        _ownNodeNoticeShown = false;
        if (_noticeSaysNoneAnswered)
        {
            _noticeSaysNoneAnswered = false;
            NodeSwitchNotice = string.Empty;
        }
    }

    /// <summary>Records that the node did not answer the app check.</summary>
    internal void NoteNodeFailed()
    {
        if (_nodeFailingSince is null)
        {
            _nodeFailingSince = Clock();
            _failoverAfterMs = NodeJitter((int)NodeFailoverAfter.TotalMilliseconds);
        }

        _nodeFailures++;
    }

    /// <summary>Records that nothing was asked because the route is down (Tor is not connected). That is not the node's
    /// fault, so counting starts over.</summary>
    private void NoteNodeNotAsked()
    {
        _nodeFailingSince = null;
        _nodeFailures = 0;
    }

    // The backend has one thread. While a node that does not answer holds a request of it, for minutes each, it answers
    // nothing, so the refresh waits as well. The node is therefore watched apart from it.

    /// <summary>When the node was last asked, or looked at and left alone (<see cref="Clock"/>).</summary>
    private long _nodeTurn = SteadyClock.Now();

    /// <summary>When the refresh under way began (<see cref="Clock"/>), or null while none runs.</summary>
    private long? _refreshSince;

    /// <summary>The node the backend runs on and how its certificate is checked, or null before the first start.</summary>
    private (string Address, NodeTrust Trust)? _runsOn;

    /// <summary>How much later than the refresh the watch asks the node.</summary>
    internal static readonly TimeSpan NodeWatchGrace = TimeSpan.FromSeconds(5);

    /// <summary>How long something waits for a backend that a silent node may hold up, before that is looked into.</summary>
    internal static readonly TimeSpan BackendWait = TimeSpan.FromSeconds(20);

    private async Task WatchNodeLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await WatchNodeAsync();
                await Task.Delay(1000, ct);
            }
        }
        catch (OperationCanceledException)
        {
            // expected at lock or dispose
        }
        catch (Exception ex)
        {
            Log.WarnOnce("node-watch", "The watch of the node stopped: " + ex.GetType().Name);
        }
    }

    /// <summary>Asks the node when the refresh should have asked it and did not, because the backend holds it up, and
    /// switches to a backup when that is due. While refreshes get through this asks nothing. The question takes the route of
    /// the wallet, like that of the refresh.</summary>
    internal async Task WatchNodeAsync()
    {
        if (!IsReady || _disposed || !_starting.IsCompleted || _nodeGate.CurrentCount == 0
            || SteadyClock.Elapsed(_nodeTurn, Clock()) < TimeSpan.FromMilliseconds(RefreshEveryMs * 1.25) + NodeWatchGrace)
        {
            return;
        }

        await AskNodeAsync();
        if (DaemonHeight == 0 && IsReady)
        {
            UpdateSyncStatus(); // Synced must not stay over a node that is gone
        }

        if (FailoverDue)
        {
            await FailOverAsync();
        }
    }

    /// <summary>Gets whether a refresh waits for a backend that the silent node holds up.</summary>
    private bool RefreshIsHeldUp => _nodeFailingSince is not null && _refreshSince is { } since && SteadyClock.Elapsed(since, Clock()) >= BackendWait;

    /// <summary>Waits for <paramref name="work"/>, which needs the backend, and returns true once it has ended. Returns false
    /// when the backend should be ended instead: it took longer than <see cref="BackendWait"/>, and either nothing is lost
    /// with it (<paramref name="isExpendable"/>, or its scan is done and stored) or its node does not answer the program.
    /// Otherwise a long step of a scan is under way, and the wait goes on.</summary>
    private async Task<bool> EndsByItselfAsync(Task work, bool isExpendable = false)
    {
        long since = Clock();
        long? asked = null;
        while (await Task.WhenAny(work, Task.Delay(500)) != work)
        {
            if (SteadyClock.Elapsed(since, Clock()) < BackendWait)
            {
                continue;
            }

            if (isExpendable || (_wallet.HasStoredScan && !_wallet.PoolReadDue))
            {
                return false;
            }

            if (asked is null || SteadyClock.Elapsed(asked.Value, Clock()) >= TipAskInterval)
            {
                if (!await BackendNodeAnswersAsync())
                {
                    return work.IsCompleted;
                }

                asked = Clock();
            }
        }

        return true;
    }

    /// <summary>Returns whether the node the backend runs on answers now, asked by the backend's own route and under the
    /// certificate it runs under. The wallet may have another node recorded by then.</summary>
    private async Task<bool> BackendNodeAnswersAsync()
    {
        if (RouteDown || _runsOn is not { } node)
        {
            return false;
        }

        try
        {
            await (ProbeNodeForCheck?.Invoke(node.Address, _cts.Token) ?? MoneroDiagnostics.ProbeDaemonInfoAsync(node.Address, _route, node.Trust, _cts.Token));
            return true;
        }
        catch (Exception ex)
        {
            return ex is NodeCertificateChangedException || MoneroDiagnostics.IsUnverifiedTls(ex); // it answers, and the backend refuses it at once
        }
    }

    /// <summary>Gets whether a payment is being confirmed, sent or relayed, during which the wallet keeps its node and
    /// its backend.</summary>
    internal bool PaymentInFlight => ShowSendConfirm || Sending || Relaying || OfflineSheet is not null;

    /// <summary>Gets whether a switch is due: the node has been silent for <see cref="NodeFailoverAfter"/> (at least
    /// two checks), a backup exists, and nothing keeps the wallet where it is. Never for a secure wallet, which keeps
    /// nothing, not even a list, and never once No connection is saved in Settings.</summary>
    internal bool FailoverDue =>
        _nodeFailingSince is { } since && _nodeFailures >= 2
        && SteadyClock.Elapsed(since, Clock()) >= TimeSpan.FromMilliseconds(_failoverAfterMs)
        && (_failoverRestsUntil is not { } rest || SteadyClock.IsDue(rest, Clock()))
        && _secrets.BackupNodes.Count > 0 && IsReady && !_disposed && !PaymentInFlight && !IsSecureWallet && !AppServices.Instance.Settings.StayOffline;

    /// <summary>Switches to the first backup in list order that answers on the chain of this wallet, after the node
    /// stopped answering, by the same path as Switch to this node (a live switch, or a backend restart when the backup
    /// uses another route). The list rotates (<see cref="WalletCredentials.UseBackupNode"/>), so the node that was left
    /// is tried again only after the others; the switch is saved and reported in a closable notice. It never happens
    /// while a payment is being confirmed, sent or relayed, never moves to a node on another network, never interrupts
    /// a manual node change, and never leaves the user's own node on this computer (that case is only reported). When
    /// no backup answers, the wallet keeps its node and the backups rest for <see cref="NodeFailoverRest"/>. Each backup
    /// is asked under its own trust: under its pin, accepting any certificate when the user chose not to check it, and,
    /// when it is not pinned yet, under the certificate read from it first by its own route. A backup that cannot be read
    /// counts as one that did not answer, so the wallet never moves to a node it could not authenticate one of these ways.
    /// The restart after the move reads such a backup again, and the wallet offers to pin what it showed.</summary>
    internal async Task FailOverAsync()
    {
        if (IsSecureWallet || AppServices.Instance.Settings.StayOffline || !_nodeGate.Wait(0))
        {
            return;
        }

        try
        {
            string from = _secrets.DaemonAddress;
            if (DaemonAddress.IsLoopback(from))
            {
                // The user's own node is never left automatically. A public backup would be trusted less (the
                // untrusted mode of wallet-rpc), would learn about this wallet, and the wallet would never return by
                // itself. The outage is reported once, and the user switches with Switch to this node.
                if (!_ownNodeNoticeShown)
                {
                    _ownNodeNoticeShown = true;
                    ShowNodeSwitchNotice($"Your own node is not answering ({from}). To switch, pick a backup and press Switch to this node (Manage wallet, Name & node).", noneAnswered: true);
                }

                return;
            }

            bool StillWantedAt(string node) => !_disposed && IsReady && !PaymentInFlight && _nodeFailingSince is not null && _secrets.DaemonAddress == node;
            bool StillWanted() => StillWantedAt(from);
            List<string> backups = [.. _secrets.BackupNodes];
            bool certificate = NodeCertificateChanged; // the reason given when the wallet moves on
            string? unfit = null; // the first backup that answered and could not take over, and why
            for (int i = 0; i < backups.Count; i++)
            {
                string candidate = backups[i];
                if (!StillWanted() || RouteDown)
                {
                    return; // RouteDown: Tor went down in the meantime, and the nodes after this one would be blamed for it
                }

                if (!DaemonAddress.IsValid(candidate) || !CanReachNodeNow(candidate) || WrongNetwork(candidate) is not null)
                {
                    continue;
                }

                NodeTrust trust = _secrets.TrustFor(candidate);
                string? pin = trust.Pin;
                bool readFirst = trust.Kind == NodeTrustKind.ReadFirst;
                try
                {
                    if (readFirst)
                    {
                        NodeCertificate shown = await (ReadCertificateForCheck?.Invoke(candidate, _cts.Token) ?? ReadNodeCertificateAsync(candidate, _cts.Token, startTor: false));
                        pin = shown.Fingerprint;
                    }

                    NodeTrust asked = pin is not null ? NodeTrust.Pinned(pin) : trust;
                    DaemonProbe probe = await (ProbeNodeForCheck?.Invoke(candidate, _cts.Token) ?? ProbeNodeAsync(candidate, asked, _cts.Token, startTor: false));
                    if (OtherChain(probe) is not null || !CanServeNow(probe))
                    {
                        unfit ??= $"{candidate} answered, but " + (OtherChain(probe) is not null ? "it runs another network." : "it has not caught up with the chain.");
                        continue;
                    }
                }
                catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                {
                    return; // locked in the meantime
                }
                catch (NodeNeedsRouteException)
                {
                    continue; // only this node needs another route, so the next one is tried
                }
                catch (TorNotReadyException)
                {
                    return; // Tor is down, not the nodes, so there is no rest and no blame and the next turn starts over
                }
                catch (Exception)
                {
                    continue; // no answer either, or too late, so try the next one
                }

                if (!_secrets.BackupNodes.SequenceEqual(backups, StringComparer.Ordinal))
                {
                    return; // the list changed while the nodes were being asked, so the next turn starts from the new list
                }

                int index = i;
                (string Node, List<string> Backups, Dictionary<string, string> Pins, List<string> Unchecked) before =
                    (_secrets.DaemonAddress, _secrets.BackupNodes, new Dictionary<string, string>(_secrets.NodePins, StringComparer.Ordinal), [.. _secrets.UncheckedNodes]);
                (NodeMoveResult result, string message) = await MoveToNodeAsync(candidate, pin,
                    () => _secrets.UseBackupNode(index),
                    () => (_secrets.DaemonAddress, _secrets.BackupNodes, _secrets.NodePins, _secrets.UncheckedNodes) = before,
                    progress: null,
                    stillWanted: () => StillWanted() || StillWantedAt(candidate), // asked before and after the change
                    uncheckedTarget: trust.Kind == NodeTrustKind.NotChecked);
                if (result == NodeMoveResult.Refused)
                {
                    unfit ??= $"{candidate} answered, but the wallet could not switch to it. {message}";
                    continue; // the backend refused it and nothing changed, so try the next one
                }

                if (result == NodeMoveResult.Failed)
                {
                    // The vault cannot record the switch and nothing was switched, so rest (the next turns would
                    // otherwise ask the backups again for a switch that cannot be saved) and report it.
                    RestFailover();
                    ShowNodeSwitchNotice(
                        "The node of this wallet has been silent for more than a minute, and switching to its next node could not be saved: " + message
                        + " It keeps trying its node, and tries the switch again in a few minutes.",
                        noneAnswered: true);
                    return;
                }

                if (result is NodeMoveResult.Canceled or NodeMoveResult.HeldBack)
                {
                    return; // locked, changed by hand, or a payment came first, so nothing switched
                }

                NoteNodeAnswered();
                RebuildBackupRows();
                if (NodeAddress == from)
                {
                    NodeAddress = candidate; // the field in Manage follows, unless something else was typed in it
                }

                string why = certificate ? "The certificate of the node of this wallet changed" : "The node of this wallet was silent for more than a minute";
                ShowNodeSwitchNotice(result == NodeMoveResult.RestartFailed
                    ? $"{why}, so it switched to its next node, {candidate}. That needs a restart, which failed: press Retry."
                    : $"{why}, so it switched to its next node: {candidate}. The node it left is tried again after the others (Manage wallet, Name & node)."
                      + (readFirst ? " Its certificate is not pinned yet: this session accepts only the one it showed." : string.Empty) + ScanRestartsNote,
                    noneAnswered: false);
                RaiseCertificateLine();
                return;
            }

            if (StillWanted() && !RouteDown)
            {
                RestFailover();
                ShowNodeSwitchNotice(
                    "The node of this wallet has been silent for more than a minute, and "
                    + (unfit is null ? "no backup node answered either." : "no backup node can take over now: " + unfit)
                    + " It keeps trying its node, and tries the backups again in a few minutes.",
                    noneAnswered: true);
            }
        }
        finally
        {
            _nodeGate.Release();
        }
    }
}
