using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.App.Controls;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>The Manage wallet sheet, in four sections: name and node, accounts, backup (seed, keys and wallet info),
/// and removal.</summary>
public sealed partial class WalletViewModel
{
    [ObservableProperty] private bool _showManage;

    /// <summary>Gets or sets the visible section: 0 name and node, 1 accounts, 2 backup and keys, 3
    /// removal.</summary>
    [ObservableProperty] private int _manageSection;

    /// <summary>Leaving a section discards what was typed or revealed in it: the seed and keys are hidden, passwords
    /// and the typed name are cleared, and the last notice, which referred to that section, is removed.</summary>
    partial void OnManageSectionChanged(int value)
    {
        WipeRevealedSecrets();
        RevealPassword.Clear();
        RemovePassword.Clear();
        RemoveConfirmName = string.Empty;
        ManageNotice = string.Empty;
    }

    /// <summary>Gets the feedback shown inside the sheet.</summary>
    [ObservableProperty] private string _manageNotice = string.Empty;
    [ObservableProperty] private bool _manageNoticeIsError;

    [RelayCommand]
    private void OpenManage()
    {
        OnPropertyChanged(nameof(RemoveWarning)); // payments may have been recorded since it was last shown
        ManageSection = 0; // and on its first section
        WipeRevealedSecrets(); // the sheet always opens with the seed and keys hidden
        RevealPassword.Clear();
        RemovePassword.Clear();
        RemoveConfirmName = string.Empty;
        ManageNotice = string.Empty;
        RenameText = _secrets.Name;
        NodeAddress = _secrets.DaemonAddress;
        ResetCertificateLine(); // also when the field already held this address
        SelectedNodePreset = null;
        NodePresets = IsLocalTestChain ? Array.Empty<object>() : RemoteNodes.Grouped((int)_secrets.Network, RemoteNodes.OnionListedFor(AppServices.Instance.DescribeRoute(null)));
        RebuildBackupRows();
        AccountRenameText = SelectedAccount?.Label ?? string.Empty;
        ShowManage = true;
    }

    [RelayCommand]
    private void CloseManage()
    {
        ShowManage = false;
        WipeRevealedSecrets();
        RevealPassword.Clear();
        RemovePassword.Clear();
        RemoveConfirmName = string.Empty;
    }

    /// <summary>Closes the sheet, by its button or because another wallet came on screen: the seed and keys are
    /// hidden and the passwords typed in it are discarded.</summary>
    partial void OnShowManageChanged(bool value)
    {
        if (!value)
        {
            WipeRevealedSecrets();
            RevealPassword.Clear();
            RemovePassword.Clear();
        }
    }

    private void Notice(string text, bool error = false)
    {
        bool same = text == ManageNotice;
        ManageNotice = text;
        ManageNoticeIsError = error;
        if (same)
        {
            OnPropertyChanged(nameof(ManageNotice)); // repeated (a second wrong password), so the sheet shows it again
        }
    }

    // ------------------------------------------------------------------ name

    [ObservableProperty] private string _renameText = string.Empty;

    [RelayCommand]
    private async Task RenameAsync()
    {
        if (await _profile.RenameAsync(WalletId, RenameText) is { } error)
        {
            Notice(error, error: true);
            return;
        }

        Notice("Renamed.");
    }

    // ------------------------------------------------------------------ node

    [ObservableProperty] private string _nodeAddress = string.Empty;

    /// <summary>Gets the public nodes for the network of this wallet only (a node on another network cannot serve
    /// it), under one heading, or none for a wallet on the user's own local test chain. The .onion nodes are listed only
    /// while the route is Tor or a proxy.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNodePresets))]
    private IReadOnlyList<object> _nodePresets = Array.Empty<object>();

    public bool HasNodePresets => NodePresets.Count > 0;

    /// <summary>Gets or sets the picked public node. Picking only fills the field; Test and Switch to this node still
    /// decide.</summary>
    [ObservableProperty] private RemoteNode? _selectedNodePreset;

    partial void OnSelectedNodePresetChanged(RemoteNode? value)
    {
        if (value is not null)
        {
            NodeAddress = value.Url;
        }
    }

    // The pick is cleared once the field no longer holds the picked address, so picking the same node again raises
    // the change and fills the field.
    partial void OnNodeAddressChanged(string value)
    {
        if (SelectedNodePreset is { } pick && !string.Equals(value, pick.Url, StringComparison.Ordinal))
        {
            SelectedNodePreset = null;
        }

        ResetCertificateLine();
    }

    /// <summary>Gets whether a node may be contacted. It is false while the settings wait for review and the node
    /// is on another computer, because nothing may be sent there until Settings are reviewed and saved (see
    /// AppSettings.NeedsReview).</summary>
    internal static bool CanReachNodeNow(string address) =>
        !AppServices.Instance.Settings.NeedsReview || DaemonAddress.IsLoopback(address);

    [RelayCommand]
    private async Task TestNodeAsync()
    {
        Notice("Reaching the node…");
        string address = NodeAddress.Trim();
        NodeTrust trust = FieldTrust; // as the backend would check it: pinned, not checked, or by the system's authorities while not pinned yet
        try
        {
            ulong height = ProbeNodeForCheck is { } probe
                ? (await probe(address, _cts.Token)).Height
                : await MoneroDiagnostics.ProbeDaemonAsync(address, await AppServices.Instance.GetNetworkProxyAsync(address, _cts.Token), trust, _cts.Token);
            Notice(string.Create(System.Globalization.CultureInfo.InvariantCulture, $"OK: the node is at height {height:N0}."));
        }
        catch (NodeCertificateChangedException ex)
        {
            if (FieldAddress == address)
            {
                NoteCertificateChange(address, ex.Fingerprint);
            }

            Notice("The node answered with another certificate than the pinned one, so this wallet would not sync from it.", error: true);
        }
        catch (Exception ex)
        {
            Notice(ex.Message, error: true);
        }
    }

    private static string NetworkName(int index) => index switch { 1 => "stagenet", 2 => "testnet", _ => "mainnet" };

    private const string SettingsNotRead =
        "The settings file could not be read, so Xrypt does not know the connection you picked (Tor, proxy). " +
        "A node on a different computer waits until you open Settings, review them and save.";

    /// <summary>Switches this wallet to another node: live (no rescan) and saved for next time, or by restarting
    /// the wallet backend when the new node uses another route (Tor or direct), or when the old node does not answer and
    /// holds the backend up. A backup node picked here trades
    /// places with the node it replaces (<see cref="WalletCredentials.UseNode"/>).</summary>
    [RelayCommand]
    private async Task ApplyNodeAsync()
    {
        string address = NodeAddress.Trim();
        if (!DaemonAddress.IsValid(address))
        {
            Notice("A node is an http(s) URL, for example http://127.0.0.1:18081.", error: true);
            return;
        }

        // Badly read settings keep the network closed (AppSettings.NeedsReview): the route to a node on another
        // computer is unknown and the defaults would mean a direct connection. Testing a node already refuses
        // (GetNetworkProxyAsync), and a live switch must refuse as well, or wallet-rpc would connect by itself.
        if (!CanReachNodeNow(address))
        {
            Notice(SettingsNotRead, error: true);
            return;
        }

        // A public node on another network cannot serve this wallet (the picker never offers one; a typed one is caught
        // here).
        if (WrongNetwork(address) is { } wrong)
        {
            Notice(wrong, error: true);
            return;
        }

        if (address == _secrets.DaemonAddress)
        {
            Notice("This wallet already uses that node.");
            return;
        }

        // An https:// node on another computer is pinned, or chosen to be used without checking, before it is used.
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
            (string Node, List<string> Backups, Dictionary<string, string> Pins, List<string> Unchecked) before =
                (_secrets.DaemonAddress, new List<string>(_secrets.BackupNodes), new Dictionary<string, string>(_secrets.NodePins, StringComparer.Ordinal),
                 new List<string>(_secrets.UncheckedNodes));
            string? pin = NodePin.CanPin(address) ? _fieldPin : null; // a pin set in the field goes with its address
            bool skip = NodePin.CanPin(address) && pin is null && _fieldUnchecked; // and so does a skip
            (NodeMoveResult result, string message) = await MoveToNodeAsync(address, pin,
                () =>
                {
                    _secrets.UseNode(address);
                    _secrets.SetPin(address, pin);
                    if (skip)
                    {
                        _secrets.MarkUnchecked(address, skip: true);
                    }
                },
                () => (_secrets.DaemonAddress, _secrets.BackupNodes, _secrets.NodePins, _secrets.UncheckedNodes) = before,
                progress: m => Notice(m),
                uncheckedTarget: skip);
            if (result == NodeMoveResult.Canceled)
            {
                return;
            }

            if (result is NodeMoveResult.Moved or NodeMoveResult.Restarted or NodeMoveResult.RestartFailed)
            {
                NoteNodeAnswered(); // a new node is judged from now on, not on the outage of the node it replaced
            }

            Notice(message, error: result is NodeMoveResult.HeldBack or NodeMoveResult.Failed or NodeMoveResult.Refused);
            RebuildBackupRows();
            RaiseCertificateLine();
        }
        finally
        {
            _nodeGate.Release();
        }
    }

    /// <summary>The outcome of a switch to another node (see <see
    /// cref="MoveToNodeAsync"/>).</summary>
    internal enum NodeMoveResult
    {
        /// <summary>Switched live.</summary>
        Moved,

        /// <summary>Saved, and the backend restarted for it.</summary>
        Restarted,

        /// <summary>Saved, but the backend failed to restart.</summary>
        RestartFailed,

        /// <summary>A payment is being confirmed or sent and the switch needs a restart, so nothing
        /// changed.</summary>
        HeldBack,

        /// <summary>Nothing changed because the vault could not save it.</summary>
        Failed,

        /// <summary>Nothing changed because the backend refused the node.</summary>
        Refused,

        /// <summary>Nothing changed, because the program locked or the switch was dropped first.</summary>
        Canceled,
    }

    /// <summary>Switches this wallet to <paramref name="address"/>, pinned to <paramref name="pin"/> when it is not null:
    /// live (no rescan) when the backend reaches it by its current route and neither node is pinned, otherwise by
    /// restarting the backend, which also happens when the old node holds the backend up, and saved for next time. <paramref
    /// name="commit"/> applies
    /// the change to the vault copy, and <paramref name="undo"/> reverts it when the vault cannot save. Switch to this
    /// node and the switch to a backup share this method, so both follow the same route and Tor rules.</summary> <param
    /// name="progress">Notified when a restart begins, since it takes a while.</param> <param name="stillWanted">Asked
    /// once more just before anything changes, and again just before a restart (when the change is already
    /// made).</param> <param name="uncheckedTarget">Whether the user chose to use <paramref name="address"/> without
    /// checking its certificate, so a live switch may reach it like an unpinned node.</param>
    private async Task<(NodeMoveResult Result, string Message)> MoveToNodeAsync(
        string address, string? pin, Action commit, Action undo, Action<string>? progress, Func<bool>? stillWanted = null, bool uncheckedTarget = false)
    {
        // While the wallet is starting (or restarting), its route is being decided for the node it has, and neither a
        // restart nor a live switch can follow a change, so the node would be saved but not used, and the checks of it
        // would take the old route. After a failed start, Retry starts from the new node, so that case goes ahead.
        if (!_starting.IsCompleted)
        {
            return (NodeMoveResult.HeldBack, "This wallet is still starting. Pick the node again once it has started.");
        }

        // The wallet keeps the connection it was opened with, and only that one.
        if (AppServices.Instance.Settings.StayOffline)
        {
            return (NodeMoveResult.Refused, AppServices.StaysOfflineText);
        }

        // The backend would look such a name up in DNS, or hand it to a Tor exit.
        if (AppServices.Instance.NodeRouteProblem(address) is { } problem)
        {
            return (NodeMoveResult.Refused, problem);
        }

        // The backend keeps its route to nodes (see NodeSwitchNeedsRestart). When the new node needs the other
        // route, the backend is restarted for it; a live switch never bypasses Tor. Not while a payment is being
        // confirmed or sent.
        string targetRoute = AppServices.Instance.DescribeRoute(address);
        bool routeRestart = IsReady && NodeSwitchNeedsRestart(RouteName, _route, targetRoute, ConfiguredProxy);

        // A move to or from a pinned node restarts the backend, which reads the pin of the new node at launch and offers
        // the read certificate to keep. (The installed wallet-rpc also pins through set_daemon, see
        // MoneroRpcClient.SetDaemonParameters, but the restart keeps one path for every certificate decision.) A backend
        // that runs under the certificate read at its start counts as pinned, and a node not pinned yet is never reached
        // by a live switch: the engine refuses it, and the restart reads its certificate first.
        bool pinRestart = IsReady && !routeRestart
                          && (pin is not null || EffectivePinFor(_secrets.DaemonAddress) is not null || (NodeTrust.ReadsFirst(address) && !uncheckedTarget));

        // The backend also keeps the mode it was started in: the user's own local test chain
        // (--allow-mismatched-daemon-version) or not. A node of the other kind also needs a restart, which sets the
        // network label of the wallet again; a node that cannot be asked leaves everything as it is.
        bool chainRestart = false;
        if (IsReady && !routeRestart && !pinRestart)
        {
            LocalTestChain chain;
            try
            {
                chain = await ProbeTestChain(address, _route, _cts.Token);
            }
            catch (OperationCanceledException)
            {
                return (NodeMoveResult.Canceled, string.Empty); // locked in the meantime
            }

            chainRestart = chain != LocalTestChain.Unknown && (chain == LocalTestChain.Yes) != IsLocalTestChain;
        }

        bool restart = routeRestart || chainRestart || pinRestart;
        if (restart && (ShowSendConfirm || Sending))
        {
            return (NodeMoveResult.HeldBack, routeRestart
                ? "A payment is being confirmed or sent. Let it finish first: that node is reached by another route, so the wallet must restart to use it."
                : pinRestart
                    ? "A payment is being confirmed or sent. Let it finish first: a pinned certificate is set when the wallet starts, so the wallet must restart to use that node."
                    : "A payment is being confirmed or sent. Let it finish first: that node is on a different chain, so the wallet must restart to use it.");
        }

        if (stillWanted is not null && !stillWanted())
        {
            return (NodeMoveResult.Canceled, string.Empty);
        }

        try
        {
            if (restart)
            {
                commit();
                if (await SaveProfileAsync() is { } saveError)
                {
                    undo();
                    return (NodeMoveResult.Failed, saveError);
                }

                return await RestartOnNodeAsync(routeRestart
                    ? "Restarting this wallet to reach that node by the route your network settings set…"
                    : pinRestart
                        ? "Restarting this wallet to use that node…"
                        : "Restarting this wallet for the chain of that node…", heldUp: false);
            }

            // Saved first, so the backend is never touched when the vault cannot accept the change (switching there
            // and back on every refresh turn would be a node change the user never sees).
            commit();
            if (await SaveProfileAsync() is { } error)
            {
                undo();
                return (NodeMoveResult.Failed, error);
            }

            // As on the restart path: a payment opened for review during the save, or a switch no longer wanted,
            // keeps its node, so the change is reverted.
            bool payingNow = PaymentInFlight;
            if (payingNow || (stillWanted is not null && !stillWanted()))
            {
                undo();
                await SaveProfileAsync(); // if this fails too, the saved node is still one the user approved
                return payingNow
                    ? (NodeMoveResult.HeldBack, "A payment is being confirmed or sent. Let it finish, then pick the node again.")
                    : (NodeMoveResult.Canceled, string.Empty);
            }

            bool heldUp = IsReady && RefreshIsHeldUp;
            if (IsReady && !heldUp)
            {
                using var call = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                try
                {
                    bool withoutCheck = uncheckedTarget && pin is null;
                    if (withoutCheck)
                    {
                        MoneroWalletService.RequireCertificateOptOut(_secrets, address); // the service's rule, also under a check
                    }

                    Task switched = SetDaemonForCheck?.Invoke(address, withoutCheck) ?? (withoutCheck
                        ? _wallet.SetDaemonWithoutCertificateCheckAsync(_secrets, address, call.Token)
                        : _wallet.SetDaemonAsync(address, call.Token));
                    heldUp = !await EndsByItselfAsync(switched);
                    if (heldUp)
                    {
                        _ = switched.ContinueWith(t => t.Exception, TaskScheduler.Default); // how it ends does not matter any more
                        await call.CancelAsync();
                    }
                    else
                    {
                        await switched;
                        _runsOn = (address, CheckTrustFor(address));
                    }
                }
                catch (TimeoutException)
                {
                    heldUp = true; // the backend never came to it
                }
                catch (Exception ex)
                {
                    undo();
                    await SaveProfileAsync(); // if this fails too, the saved node is still one the user approved
                    return (ex is OperationCanceledException && _cts.IsCancellationRequested
                        ? NodeMoveResult.Canceled : NodeMoveResult.Refused, "The switch to that node failed: " + Friendly(ex));
                }
            }

            if (heldUp)
            {
                // The backend waits for the node it is to leave and hears nothing else, so it is ended and started again on the
                // new one.
                return await RestartOnNodeAsync("Restarting this wallet, because its backend still waits for the old node…", heldUp: true);
            }

            OnPropertyChanged(nameof(CanRescanSpent));
            RequestRefreshSoon();
            return (NodeMoveResult.Moved, "This wallet uses that node from now on.");

            // Restarts the backend on the node just saved. Time has passed since the first questions, so a payment opened for
            // review in the meantime, or a switch no longer wanted, keeps its backend, and the change is reverted.
            async Task<(NodeMoveResult, string)> RestartOnNodeAsync(string doing, bool heldUp)
            {
                bool paying = PaymentInFlight;
                if (paying || (stillWanted is not null && !stillWanted()))
                {
                    undo();
                    await SaveProfileAsync(); // if this fails too, the saved node is still one the user approved
                    return paying
                        ? (NodeMoveResult.HeldBack, "A payment is being confirmed or sent. Let it finish, then pick the node again: the wallet must restart to use it.")
                        : (NodeMoveResult.Canceled, string.Empty);
                }

                progress?.Invoke(doing);
                await (RestartForCheck?.Invoke() ?? RestartBackendAsync(heldUp: heldUp));
                OnPropertyChanged(nameof(CanRescanSpent));
                return StartupFailed
                    ? (NodeMoveResult.RestartFailed, "The node is saved, but the wallet did not restart. Press Retry on the message at the top.")
                    : (NodeMoveResult.Restarted, "This wallet uses that node from now on." + ScanRestartsNote);
            }
        }
        catch (Exception ex)
        {
            return (NodeMoveResult.Failed, "The switch to that node failed: " + Friendly(ex));
        }
    }

    /// <summary>Gets or sets what a live switch tells the backend instead (for the checks, since a screen without a
    /// backend has none). It gets the address and whether the switch goes without a certificate check, the overload
    /// the backend would be called with.</summary>
    internal Func<string, bool, Task>? SetDaemonForCheck { get; set; }

    /// <summary>Gets or sets what identifies a node (see <see cref="MoneroDiagnostics.ProbeLocalTestChainAsync"/>); a
    /// check can answer for it.</summary>
    internal Func<string, string?, CancellationToken, Task<LocalTestChain>> ProbeTestChain { get; set; } = MoneroDiagnostics.ProbeLocalTestChainAsync;

    /// <summary>Gets or sets what a restart for a new node runs instead (for the checks, since a screen without a
    /// backend cannot start one).</summary>
    internal Func<Task>? RestartForCheck { get; set; }

    /// <summary>Stops the wallet-rpc of this wallet and starts it again, so its route to the node (Tor, proxy or
    /// direct) is decided anew. A refresh in progress finishes first and later ones wait for the new backend. The new
    /// backend resumes from the files of the old one (held in memory meanwhile) rather than from the restore height,
    /// unless <paramref name="goOn"/> is false, in which case it is restored and scans from the newly set restore
    /// height. A backend that a node which does not answer holds up (<paramref name="heldUp"/> when that is known already) is
    /// ended without waiting for it, and the new one resumes from what it stored last.</summary>
    private Task RestartBackendAsync(bool goOn = true, bool heldUp = false) => _starting = StopAndStartAsync(goOn, heldUp); // a start from the stop on, so no node switch comes in between

    /// <summary>Runs the restart a change of route or certificate runs (for the checks).</summary>
    internal Task RestartBackendForCheck() => RestartBackendAsync();

    /// <summary>Set while a restart ends the backend under a refresh that waits for it, which then says nothing about a
    /// backend that stopped.</summary>
    private bool _endsBackend;

    /// <summary>Whether the last restart was to go on with the scan and had nothing to go on from.</summary>
    private bool _scanRestarts;

    /// <summary>Gets what a notice about a restart adds when the scan was lost with the old backend; empty otherwise.</summary>
    private string ScanRestartsNote => _scanRestarts ? " The wallet scans again from its restore height." : string.Empty;

    private async Task StopAndStartAsync(bool goOn, bool heldUp)
    {
        _scanRestarts = false;
        Task gate = _refreshGate.WaitAsync(_cts.Token);
        if (!gate.IsCompleted && (heldUp || RefreshIsHeldUp || !await EndsByItselfAsync(gate, isExpendable: !goOn)))
        {
            // With the process gone, every call that waits for it ends, and the refresh gives the gate back.
            heldUp = _endsBackend = true;
            IsReady = false;
            _wallet.KillBackendNow();
        }

        try
        {
            await gate;
        }
        catch
        {
            // Locked in the meantime. What the ended backend stored goes to the lock, which keeps it like the files of one
            // that runs.
            _resume = heldUp && goOn ? await StoredFilesAsync() : _resume;
            _endsBackend = false;
            throw;
        }

        try
        {
            IsReady = false;
            _resume?.Dispose();
            _resume = null;
            if (goOn)
            {
                bool hadScan = _wallet.IsOpen;
                _resume = (heldUp ? null : await TakeFilesAsync()) ?? await StoredFilesAsync();
                _scanRestarts = hadScan && _resume is null;
            }

            try { await _wallet.DisposeAsync(); } catch { /* best effort */ }
        }
        finally
        {
            _endsBackend = false;
            try { _refreshGate.Release(); } catch (ObjectDisposedException) { }
        }

        await InitializeAsync();
    }

    /// <summary>Ends the backend and returns the files it stored last, or null when they hold no scan.</summary>
    private async Task<WalletFiles?> StoredFilesAsync()
    {
        try
        {
            return await _wallet.EndAndTakeStoredAsync(PrimaryAddress);
        }
        catch (Exception ex)
        {
            Log.InfoOnce("sync-take", "Sync progress of a wallet could not be taken: " + ex.GetType().Name);
            return null;
        }
    }

    // ------------------------------------------------------------------ backup: seed, keys and wallet info

    /// <summary>Gets the characters of the password field, in memory the app zeroes and never as a
    /// string.</summary>
    public SecretText RevealPassword { get; } = new();

    /// <summary>Gets whether the seed view is open (seed, offset if any, private keys).</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(KeysHidden))] private bool _secretsShown;

    /// <summary>Gets whether the wallet info view is open (<see cref="RevealedInfo"/> plus the private keys, which both
    /// views read from here).</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(KeysHidden))] private bool _infoShown;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(RevealedSeedWords)), NotifyPropertyChangedFor(nameof(HasMnemonic))]
    private string _revealedMnemonic = string.Empty;

    /// <summary>Gets the revealed seed, numbered, for the same grid the create screen uses for a new seed (empty while
    /// hidden).</summary>
    public IReadOnlyList<SeedWord> RevealedSeedWords =>
        RevealedMnemonic.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Select((w, i) => new SeedWord(i + 1, w)).ToList();
    [ObservableProperty] private string _revealedSeedOffset = string.Empty;

    /// <summary>Gets whether this wallet's seed passphrase restores a different wallet in other Monero software (a
    /// character above U+FFFF, stored by Xrypt 1.0.2 or earlier). Backup then says so in place of "restores anywhere".</summary>
    public bool SeedRestoresOnlyHere => PassphrasePolicy.RestoresDifferentlyElsewhere(_secrets.SeedOffset);

    /// <summary>Gets whether the seed alone opens a different wallet.</summary>
    private bool SeedNeedsPassphrase => _secrets.Kind == WalletKind.Seed && _secrets.SeedOffset.Length > 0;

    /// <summary>Gets the short line of the backup note: what restores this wallet, by its kind, and whether that works
    /// anywhere or only here.</summary>
    public string BackupNoteSummary =>
        SeedRestoresOnlyHere ? "The seed and passphrase restore this wallet only in Xrypt. Keep them offline."
        : SeedNeedsPassphrase ? "The seed restores this wallet only together with its passphrase. Keep both offline."
        : _secrets.Kind switch
        {
            WalletKind.Seed => "The seed restores this wallet anywhere. Keep it offline.",
            WalletKind.Keys => "The main address and both private keys restore this wallet anywhere. Keep them offline.",
            _ => "The main address and the private view key restore this watch-only wallet. They cannot spend.",
        };

    /// <summary>Gets the explanation behind the backup note.</summary>
    public string BackupNoteDetail =>
        SeedRestoresOnlyHere ? "Other Monero software restores a different wallet from this seed and passphrase. Move the funds to a new wallet. Write the seed down on paper and keep it offline; never enter it on a website or in a chat."
        : SeedNeedsPassphrase ? "Any Monero wallet can restore this wallet from the seed and its passphrase. The seed alone opens a different wallet. Write both down on paper and keep them offline; never enter them on a website or in a chat."
        : _secrets.Kind switch
        {
            WalletKind.Seed => "Any Monero wallet can restore this wallet from the seed. Write it down on paper and keep it offline; never enter it on a website or in a chat.",
            WalletKind.Keys => "This wallet was added from its keys. Any Monero wallet can restore it from its main address, private view key and private spend key, which Show wallet info lists. Write them down on paper and keep them offline; never enter them on a website or in a chat.",
            _ => "Any Monero wallet can watch the same payments with the main address and the private view key, which Show wallet info lists. Spending needs the seed or the spend key of this wallet, which this vault does not hold.",
        };

    [ObservableProperty] private string _revealedViewKey = string.Empty;
    [ObservableProperty] private string _revealedSpendKey = string.Empty;

    /// <summary>Gets what the wallet info view lists besides the private keys, or <see cref="WalletInfo.Empty"/> while
    /// hidden (never null, because the view bindings exist whether shown or not).</summary>
    [ObservableProperty] private WalletInfo _revealedInfo = WalletInfo.Empty;

    public bool HasMnemonic => RevealedMnemonic.Length > 0;

    /// <summary>Gets whether neither view is open, so the password field and its two buttons are
    /// shown.</summary>
    public bool KeysHidden => !SecretsShown && !InfoShown;

    /// <summary>Changes whenever the secrets are hidden, including when the sheet closes, so a
    /// reveal still waiting for the password check or wallet-rpc then shows nothing.</summary>
    private int _revealEpoch;

    /// <summary>Shows the seed and private keys of this wallet after the vault password, so someone
    /// at an unlocked computer cannot simply read them off the screen.</summary>
    [RelayCommand]
    private Task RevealSecretsAsync() => RevealAsync(info: false);

    /// <summary>Shows what identifies this wallet (its public and private keys, its address and a few facts) behind
    /// the same password check as the seed.</summary>
    [RelayCommand]
    private Task ShowInfoAsync() => RevealAsync(info: true);

    private async Task RevealAsync(bool info)
    {
        if (RevealPassword.IsEmpty)
        {
            Notice(info ? "Type your password to show the wallet info." : "Type your password to show the seed and keys.", error: true);
            return;
        }

        char[] password = RevealPassword.ToPinnedArray();
        RevealPassword.Clear();
        // One view at a time. A reveal still waiting for the password or wallet-rpc is dropped (its epoch is stale),
        // so pressing both buttons in a row cannot leave both panels open.
        WipeRevealedSecrets();
        int epoch = _revealEpoch;
        bool StillWanted() => epoch == _revealEpoch && ShowManage && !_disposed;
        if (await WrongPasswords.ProblemAsync(() => _profile.CheckPasswordAsync(password)) is { } problem)
        {
            if (StillWanted())
            {
                Notice(problem, error: true);
            }

            return;
        }

        try
        {
            string mnemonic = string.Empty;
            string viewKey;
            string spendKey;
            if (info || _secrets.Kind == WalletKind.Seed)
            {
                // The seed is not requested from wallet-rpc: this view does not use it, or (for a seed wallet) the vault's
                // own copy is shown, so a second copy would only cross the connection and linger in memory.
                (viewKey, spendKey) = IsReady ? await _wallet.GetPrivateKeysAsync(_cts.Token) : (_secrets.ViewKey, _secrets.SpendKey);
            }
            else
            {
                (mnemonic, viewKey, spendKey) = IsReady
                    ? await _wallet.GetKeysAsync(_cts.Token)
                    : (_secrets.Mnemonic, _secrets.ViewKey, _secrets.SpendKey);
            }

            if (!StillWanted())
            {
                return; // the sheet closed or the secrets were hidden while this ran
            }

            RevealedViewKey = viewKey.Length > 0 ? viewKey : _secrets.ViewKey;
            string spend = spendKey.Length > 0 ? spendKey : _secrets.SpendKey; // like the view key: the vault copy when wallet-rpc reports nothing
            RevealedSpendKey = _secrets.Kind == WalletKind.ViewOnly || spend.Trim('0').Length == 0 ? string.Empty : spend;
            if (info)
            {
                RevealedInfo = BuildInfo();
                InfoShown = true;
                Notice(CanSpend
                    ? "Whoever sees the spend key can take all the funds of this wallet. Hide it once you are finished."
                    : "Whoever sees the view key can see each payment this wallet received. Hide it once you are finished.", error: true);
                return;
            }

            RevealedMnemonic = _secrets.Kind == WalletKind.Seed ? _secrets.Mnemonic : mnemonic.Trim();
            RevealedSeedOffset = _secrets.SeedOffset;
            OnPropertyChanged(nameof(HasMnemonic));
            SecretsShown = true;
            Notice("Whoever sees the seed or the spend key can take all the funds of this wallet. Hide them once you are finished.", error: true);
        }
        catch (Exception ex) when (StillWanted())
        {
            Notice("The keys could not be read: " + Friendly(ex), error: true);
        }
        catch (Exception)
        {
            // closed, hidden or locked in the meantime, so nothing to report
        }
    }

    /// <summary>Builds what the wallet info view shows next to the private keys. Every wallet gets every row, whatever
    /// its kind and whichever password opened it; only a note differs (a watch-only wallet has no spend key).</summary>
    private WalletInfo BuildInfo()
    {
        const string NotYet = "Available after startup.";
        string address = PrimaryAddress.Length > 0 ? PrimaryAddress : _secrets.Address;
        MoneroAddressKeys? keys = MoneroAddressKeys.TryDecode(address);
        var invariant = System.Globalization.CultureInfo.InvariantCulture;
        return new WalletInfo(
            Kind: _secrets.Kind switch
            {
                WalletKind.Seed => "Full wallet, made from a seed",
                WalletKind.Keys => "Full wallet, made from its keys",
                _ => "Watch-only: sees incoming payments, cannot spend",
            },
            Network: NetworkLabel,
            Address: address.Length > 0 ? address : NotYet,
            PublicSpendKey: keys?.PublicSpendKey ?? NotYet,
            PublicViewKey: keys?.PublicViewKey ?? NotYet,
            RestoreHeight: _secrets.RestoreHeight.ToString("N0", invariant),
            Accounts: IsReady ? Accounts.Count.ToString(invariant) : NotYet, // the list holds one placeholder until the wallet has started
            NoSpendKeyNote: CanSpend ? NotYet : "This wallet cannot spend, so it holds no spend key.",
            HasAddress: address.Length > 0,
            HasPublicKeys: keys is not null);
    }

    [RelayCommand]
    private void HideSecrets()
    {
        WipeRevealedSecrets();
        ManageNotice = string.Empty;
    }

    private void WipeRevealedSecrets()
    {
        _revealEpoch++;
        if (SecretsShown || InfoShown)
        {
            DrawnText.ClearSoon(collect: true);
        }

        SecretsShown = false;
        InfoShown = false;
        RevealedInfo = WalletInfo.Empty;
        RevealedMnemonic = RevealedSeedOffset = RevealedViewKey = RevealedSpendKey = string.Empty;
        OnPropertyChanged(nameof(HasMnemonic));
        EditingRestoreHeight = false; // the restore height is set from the wallet info and goes away with it
        NewRestoreHeightText = RestoreHeightNotice = string.Empty;
        _raiseAccepted = null;
        ClearScanStart();
    }

    [RelayCommand]
    private void CopyViewKey() => Copy(new string(RevealedViewKey.AsSpan()), "View key"); // a text of its own, because a lock overwrites the vault's

    [RelayCommand]
    private void CopyInfoAddress() => Copy(RevealedInfo is { HasAddress: true } info ? info.Address : null, "Main address");

    [RelayCommand]
    private void CopyPublicSpendKey() => Copy(RevealedInfo is { HasPublicKeys: true } info ? info.PublicSpendKey : null, "Public spend key");

    [RelayCommand]
    private void CopyPublicViewKey() => Copy(RevealedInfo is { HasPublicKeys: true } info ? info.PublicViewKey : null, "Public view key");

    // ------------------------------------------------------------------ restore height (wallet info)

    /// <summary>Gets whether the field for a new restore height is open (Change, next to the height in the wallet
    /// info).</summary>
    [ObservableProperty] private bool _editingRestoreHeight;

    /// <summary>Gets or sets the new restore height as typed.</summary>
    [ObservableProperty] private string _newRestoreHeightText = string.Empty;

    /// <summary>Change opens the field; Cancel closes it and forgets the input and the
    /// message.</summary>
    [RelayCommand]
    private void ToggleRestoreHeightEdit()
    {
        EditingRestoreHeight = !EditingRestoreHeight && InfoShown;
        NewRestoreHeightText = RestoreHeightNotice = string.Empty;
        _raiseAccepted = null;
        if (EditingRestoreHeight)
        {
            _ = ShowScanStartAsync();
        }
        else
        {
            ClearScanStart();
        }
    }

    /// <summary>Gets the closable result of setting the height: done, refused, or what raising it
    /// hides.</summary>
    [ObservableProperty] private string _restoreHeightNotice = string.Empty;

    [ObservableProperty] private bool _restoreHeightNoticeIsWarning;

    /// <summary>The raise whose consequences the user was told about; pressing Set again with it raises the height, unless
    /// the coins have changed so that it does something else.</summary>
    private RaiseEffect? _raiseAccepted;

    private bool _settingRestoreHeight;

    partial void OnNewRestoreHeightTextChanged(string value) => _raiseAccepted = null;

    /// <summary>When the warning for the raise now accepted was shown.</summary>
    private DateTimeOffset _raiseWarnedAt;

    /// <summary>How long after the raise warning a second Set is ignored.</summary>
    internal static readonly TimeSpan RaiseConfirmDelay = TimeSpan.FromSeconds(1.5);

    /// <summary>Gets or sets the time at which the clock-based chain estimate is read (for the checks; the
    /// current time otherwise).</summary>
    internal Func<DateTimeOffset> NowForCheck { get; set; } = () => DateTimeOffset.UtcNow;

    private void RestoreHeightSays(string text, bool warning)
    {
        bool same = text == RestoreHeightNotice;
        RestoreHeightNotice = text;
        RestoreHeightNoticeIsWarning = warning;
        if (same)
        {
            OnPropertyChanged(nameof(RestoreHeightNotice)); // repeated, so a closed notice shows again
        }
    }

    private const string HeightWaitsForPayment =
        "A payment is being confirmed or sent. Let it finish first: a new restore height restarts the wallet.";

    /// <summary>Refuses a new restore height, and says so, while a payment is under way or waits to be checked.</summary>
    private bool RefusedForPayment()
    {
        if (PaymentInFlight || ReviewHeld)
        {
            RestoreHeightSays(HeightWaitsForPayment, warning: true);
            return true;
        }

        if (SendNeedsCheck)
        {
            // A scan from another height may lose the coins that payment spent and then cannot check it.
            RestoreHeightSays("A payment may have left and is not checked yet. Check it in History first: a new restore height restarts the wallet.", warning: true);
            return true;
        }

        return false;
    }

    /// <summary>Sets a new restore height for this wallet. A lower height restores the wallet and scans again from
    /// there (safe, but long on a long history). A higher height hides payments received before it, so the user is
    /// warned first and presses Set again. It is refused above the node tip and never allowed above the clock estimate
    /// of the chain (<see cref="RestoreHeights.HighestRaise"/>), so a node that lies about its height cannot hide
    /// payments that way, and it is refused while the tip is unknown. The height is sealed in the vault together with a
    /// new password for the wallet files, so files kept from the earlier scan (Remember sync progress) never open for
    /// it again: the next start scans from the new height, now or after a lock, even if the restart fails.</summary>
    [RelayCommand]
    private async Task SetRestoreHeightAsync()
    {
        if (!InfoShown)
        {
            return; // set only from the wallet info, which is behind the password
        }

        if (_settingRestoreHeight)
        {
            RestoreHeightSays("The wallet is still restarting from the restore height you just set. Try again after it has started.", warning: true);
            return;
        }

        if (_secure is not null)
        {
            // A secure wallet's keys open a single backend (see OpenBackendAsync) and never reach the vault.
            RestoreHeightSays("The restore height of a secure wallet stays fixed while it is open. Close it, then open it again with the new restore height.", warning: true);
            return;
        }

        if (!BlockHeight.TryParse(NewRestoreHeightText, out ulong height))
        {
            RestoreHeightSays("Type a block height, for example 3150000 (or 0 to scan the entire chain).", warning: true);
            return;
        }

        string heightText = height.ToString("N0", System.Globalization.CultureInfo.InvariantCulture); // grouped the way History groups it

        ulong current = _secrets.RestoreHeight;
        if (height == current)
        {
            RestoreHeightSays("This wallet already has that restore height.", warning: false);
            return;
        }

        if (RefusedForPayment())
        {
            return;
        }

        if (_retrying || !_starting.IsCompleted)
        {
            RestoreHeightSays("The wallet is still starting. Try again after it has started.", warning: true);
            return;
        }

        bool raise = height > current;
        WalletScan? scan = null;
        if (raise)
        {
            ulong highest = RestoreHeights.HighestRaise(DaemonHeight, _secrets.Network, NowForCheck());
            if (highest == 0)
            {
                RestoreHeightSays("The height of the node is not known yet, so a higher restore height cannot be compared with the chain. " +
                                  "Try again after the wallet connects.", warning: true);
                return;
            }

            if (height > highest)
            {
                string tip = highest.ToString("N0", System.Globalization.CultureInfo.InvariantCulture);
                RestoreHeightSays($"That is above the height Xrypt can confirm for the chain ({tip}). " +
                                  "A restore height past the tip would hide all payments.", warning: true);
                return;
            }

            // Read at both presses, because a payment, a reorganization or another node in between can change which coins
            // are unspent, and the user agreed to what the first press said. The form stays live meanwhile.
            int epoch = _revealEpoch;
            string typed = NewRestoreHeightText;
            scan = await ReadScanAsync();
            if (epoch != _revealEpoch || _disposed || typed != NewRestoreHeightText || RefusedForPayment())
            {
                return;
            }

            if (scan is null)
            {
                RestoreHeightSays("Your coins could not be read just now, so Xrypt cannot say what a higher restore height hides. " +
                                  "Wait until the wallet is connected, then try again.", warning: true);
                return;
            }

            RaiseEffect effect = EffectOf(height, scan);
            if (_raiseAccepted != effect)
            {
                _raiseAccepted = effect;
                _raiseWarnedAt = NowForCheck();
                RestoreHeightSays(RaiseWarning(effect, scan), warning: true);
                return;
            }

            // A second press that follows the warning at once (a double click, a held Enter) is not a decision made
            // after reading it.
            if (NowForCheck() - _raiseWarnedAt < RaiseConfirmDelay)
            {
                return;
            }
        }

        _settingRestoreHeight = true;
        string passwordBefore = _secrets.EphemeralWalletPassword;
        ulong? firstBefore = _secrets.FirstRestoreHeight;
        try
        {
            _secrets.MoveRestoreHeight(height);
            // The skipped blocks are also where the scan learned of addresses that another copy of this wallet issued.
            // Without them it would not recognize a coin at such an address, even one after the new height. The counts
            // stay when the save fails, because those addresses exist either way.
            // A wallet without a connection scans nothing, and what it lists beyond the saved addresses came from a file.
            foreach ((uint account, uint count) in IsOffline || scan is null ? new Dictionary<uint, uint>() : scan.AddressCounts)
            {
                _secrets.SubaddressCounts[account] = Math.Max(_secrets.SubaddressCounts.GetValueOrDefault(account), count);
            }

            // Files kept at a lock are bound to this password (see ScanCache.Fingerprint), so a new password means the
            // files of the earlier scan never open again, and wallet-rpc could not open them with it either.
            _secrets.EphemeralWalletPassword = Convert.ToHexString(Xrypt.Engine.Vault.VaultCipher.RandomBytes(24));
            if (await SaveProfileAsync() is { } error)
            {
                _secrets.RestoreHeight = current;
                _secrets.FirstRestoreHeight = firstBefore;
                _secrets.EphemeralWalletPassword = passwordBefore;
                RestoreHeightSays(error, warning: true);
                return;
            }

            // The save took time, and a payment opened for review meanwhile must not lose its backend: it names its coins by
            // their place in this scan.
            if (PaymentInFlight)
            {
                _secrets.RestoreHeight = current;
                _secrets.FirstRestoreHeight = firstBefore;
                _secrets.EphemeralWalletPassword = passwordBefore;
                await SaveProfileAsync(); // if this fails too, the next unlock scans from the height the user set
                RestoreHeightSays(HeightWaitsForPayment, warning: true);
                return;
            }

            _raiseAccepted = null;
            NewRestoreHeightText = string.Empty;
            EditingRestoreHeight = false;
            ClearScanStart();
            OnPropertyChanged(nameof(HasFirstHeight));
            OnPropertyChanged(nameof(FirstHeightText));
            if (InfoShown)
            {
                RevealedInfo = RevealedInfo with { RestoreHeight = heightText };
            }

            RestoreHeightSays(raise
                ? $"The restore height is now {heightText}. The wallet restarts from that block."
                : $"The restore height is now {heightText}. The wallet scans again from that block, which can take hours on a long history.",
                warning: false);
            await (RestartForCheck?.Invoke() ?? RestartBackendAsync(goOn: false));
            if (StartupFailed)
            {
                RestoreHeightSays("The new restore height is saved, but the wallet did not start again. Press Retry on the message at the top.", warning: true);
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
        {
            // locked in the meantime (a lock disposes the refresh gate the restart waits on); the height is saved
            // and the next unlock scans from it
        }
        finally
        {
            _settingRestoreHeight = false;
        }
    }

    // ------------------------------------------------------------------ accounts

    [ObservableProperty] private string _newAccountLabel = string.Empty;
    [ObservableProperty] private string _accountRenameText = string.Empty;

    partial void OnSelectedAccountChanging(AccountChoice? value) => AccountRenameText = value?.Label ?? string.Empty;

    /// <summary>Creates an account, a separate balance within the same wallet and seed.</summary>
    [RelayCommand]
    private async Task CreateAccountAsync()
    {
        if (!IsReady)
        {
            return;
        }

        string label = NewAccountLabel.Trim();
        if (label.Length > MaxLabelLength)
        {
            Notice($"Names are limited to {MaxLabelLength} characters.", error: true);
            return;
        }

        try
        {
            uint index = await NextAccountAsync(_cts.Token);
            _secrets.SubaddressCounts[index] = Math.Max(_secrets.SubaddressCounts.GetValueOrDefault(index), 1);
            if (label.Length > 0)
            {
                _secrets.AccountLabels[index] = label;
            }

            // A failed save keeps the account in memory on purpose, as with a new subaddress: it
            // already exists in the wallet, and the next successful save records it.
            if (await SaveProfileAsync() is { } error)
            {
                Notice("The account is usable, but the vault has not stored it yet, so after you lock it can be missing "
                       + "until a later change is saved. " + error, error: true);
            }
            else
            {
                Notice("The account is created.");
            }

            NewAccountLabel = string.Empty;
            await RefreshAccountsAsync(_cts.Token);
            SelectedAccount = Accounts.FirstOrDefault(a => a.Index == index) ?? SelectedAccount;
        }
        catch (OperationCanceledException)
        {
            // locked in the meantime
        }
        catch (Exception ex)
        {
            Notice("No account could be created: " + Friendly(ex), error: true);
        }
    }

    /// <summary>Gets or sets what counts the accounts of the backend instead of asking it (for the checks).</summary>
    internal Func<int>? AccountCountForCheck { get; set; }

    /// <summary>Returns the index of a new account. On the computer that signs, an imported file has already added the
    /// accounts of the other computer to the running wallet, and the vault saves them only when the user makes them here.
    /// The next one of those is then taken, so that both computers count the same.</summary>
    internal async Task<uint> NextAccountAsync(CancellationToken ct)
    {
        if (OfflineSigns)
        {
            uint next = 0;
            while (_secrets.SavedAddresses(next) > 0)
            {
                next++;
            }

            if (next < (AccountCountForCheck?.Invoke() ?? (await _wallet.GetAccountsAsync(ct)).Accounts.Count))
            {
                return next;
            }
        }

        return (await _wallet.NewAccountAsync(ct)).index;
    }

    [RelayCommand]
    private async Task RenameAccountAsync()
    {
        if (SelectedAccount is not { } account)
        {
            return;
        }

        string label = AccountRenameText.Trim();
        if (label.Length > MaxLabelLength)
        {
            Notice($"Names are limited to {MaxLabelLength} characters.", error: true);
            return;
        }

        string? before = _secrets.AccountLabels.GetValueOrDefault(account.Index);
        if (label.Length == 0)
        {
            _secrets.AccountLabels.Remove(account.Index);
        }
        else
        {
            _secrets.AccountLabels[account.Index] = label;
        }

        if (await SaveProfileAsync() is { } error)
        {
            if (before is null)
            {
                _secrets.AccountLabels.Remove(account.Index);
            }
            else
            {
                _secrets.AccountLabels[account.Index] = before;
            }

            Notice(error, error: true);
            return;
        }

        account.Label = label;
        RebuildHistoryRows(); // arrival names carry the account
        Notice("The account is renamed.");
    }

    // ------------------------------------------------------------------ removal

    /// <summary>Gets the characters of the password field, in memory the app zeroes and never as a
    /// string.</summary>
    public SecretText RemovePassword { get; } = new();

    [ObservableProperty] private string _removeConfirmName = string.Empty;

    /// <summary>Gets what removing the wallet loses and what brings it back, by its kind. Its payment records go with it, and
    /// their proof keys cannot be computed again from the seed or the keys, so the warning counts them, and the payments still
    /// waiting to be checked.</summary>
    public string RemoveWarning
    {
        get
        {
            string text = "The wallet is taken out of this vault. " + (
                SeedRestoresOnlyHere ? "Its funds remain on the blockchain, but you can only reach them again in Xrypt, with both the seed and its passphrase written down."
                : SeedNeedsPassphrase ? "Its funds remain on the blockchain, but you can only reach them again with both the seed and its passphrase written down. The seed alone opens a different wallet."
                : _secrets.Kind switch
                {
                    WalletKind.Seed => "Its funds remain on the blockchain, but you can only reach them again with the seed written down.",
                    WalletKind.Keys => "Its funds remain on the blockchain, but you can only reach them again with its main address and both private keys written down, or with its seed if you have it.",
                    _ => "It only watches, so its funds are not touched. To watch them here again you need its main address and private view key.",
                });
            string backup = _secrets.Kind == WalletKind.Seed ? "the seed" : "the keys";
            int records = _secrets.Payments.Count;
            int toCheck = _secrets.Payments.Values.Count(p => p.NeedsCheck);
            if (records > 0)
            {
                text += records == 1
                    ? $" The proof key of the 1 payment it recorded goes with it, and {backup} cannot recreate it."
                    : $" The proof keys of the {records} payments it recorded go with it, and {backup} cannot recreate them.";
            }

            if (toCheck > 0)
            {
                text += toCheck == 1
                    ? " 1 payment may have left and is not checked yet: check it in History first."
                    : $" {toCheck} payments may have left and are not checked yet: check them in History first.";
            }

            return text + " The last wallet in a vault cannot be removed.";
        }
    }

    /// <summary>Removes this wallet from the vault. It needs both the password and the typed name,
    /// because the seed or the keys are lost for good unless they were written down somewhere.</summary>
    [RelayCommand]
    private async Task RemoveWalletAsync()
    {
        if (!string.Equals(RemoveConfirmName.Trim(), _secrets.Name, StringComparison.Ordinal))
        {
            Notice($"To confirm, type the name of the wallet (“{_secrets.Name}”).", error: true);
            return;
        }

        if (RemovePassword.IsEmpty)
        {
            Notice("Type your password to remove this wallet.", error: true);
            return;
        }

        char[] password = RemovePassword.ToPinnedArray();
        RemovePassword.Clear();
        if (await _profile.RemoveAsync(WalletId, password) is { } error)
        {
            Notice(error, error: true);
            return;
        }

        ShowManage = false;
    }
}

/// <summary>The rows of the wallet info view other than the private keys, which stay in fields of the view model so
/// the two views never hold two copies. Plain text, created when the view opens and dropped when it closes.</summary>
public sealed record WalletInfo(
    string Kind,
    string Network,
    string Address,
    string PublicSpendKey,
    string PublicViewKey,
    string RestoreHeight,
    string Accounts,
    string NoSpendKeyNote,
    bool HasAddress,
    bool HasPublicKeys)
{
    /// <summary>The empty value held while the wallet info is hidden.</summary>
    public static WalletInfo Empty { get; } = new(string.Empty, string.Empty, string.Empty, string.Empty, string.Empty, string.Empty, string.Empty, string.Empty, false, false);
}
