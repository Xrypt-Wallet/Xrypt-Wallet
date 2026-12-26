using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>The certificate of an https:// node in Manage, Name &amp; node: read it, pin it, use the node without checking
/// it, remove the pin, or trust the new certificate after the node changed it. A pin is the SHA-256 of the node's
/// certificate (<see cref="NodePin"/>), and the backend and the node checks then accept that node only with that
/// certificate. A node that is neither pinned nor skipped is read first when the backend starts on it, runs pinned to what
/// it showed for that session, and the wallet screen offers to keep the pin (<see cref="ShowNodeCertOffer"/>). A pin of
/// this wallet's own node other than the one the backend runs under takes effect through a restart, because wallet-rpc
/// reads a pin only when it starts. A pin or a skip set for an address that is neither the node nor a backup stays with
/// the field until Switch to this node or Add to backups keeps it. Nothing is ever pinned by itself.</summary>
public sealed partial class WalletViewModel
{
    /// <summary>The pin that goes with the address in the node field: the stored pin when the field holds this wallet's
    /// node or one of its backups, or one set in the field for an address not kept yet.</summary>
    private string? _fieldPin;

    /// <summary>Whether the address in the node field is used without checking its certificate: stored for this wallet's
    /// node or one of its backups, or chosen in the field for an address not kept yet.</summary>
    private bool _fieldUnchecked;

    /// <summary>The certificate this wallet's node showed when the backend started, read because the node was not pinned
    /// yet; the backend runs pinned to it for this session. Null otherwise.</summary>
    private NodeCertificate? _sessionCertificate;

    /// <summary>The pin the backend of this wallet runs under: the stored pin of its node at the start, or the
    /// fingerprint of <see cref="_sessionCertificate"/>; null when it checks no certificate or is not running.</summary>
    private string? _runningPin;

    /// <summary>The last certificate a pinned node showed in place of its pinned one (its pin, or an empty string when it
    /// showed none), by node address; null while none did.</summary>
    private (string Address, string Fingerprint)? _certificateChange;

    /// <summary>The certificate change the notice last reported, so a repeated check does not show it again.</summary>
    private (string Address, string Fingerprint)? _certificateChangeShown;

    /// <summary>Gets the certificate the node in the field showed to Check certificate, or the one this wallet's node
    /// showed at the start of the session, or null.</summary>
    [ObservableProperty] private NodeCertificate? _readCertificate;

    /// <summary>Gets or sets a fingerprint pasted to compare with the certificate the node showed.</summary>
    [ObservableProperty] private string _pastedFingerprint = string.Empty;

    /// <summary>Gets or sets whether the whole pin is shown rather than its first groups.</summary>
    [ObservableProperty] private bool _showFullPin;

    /// <summary>Gets whether the wallet screen offers to pin the certificate this wallet's node showed at the start of
    /// the session. It is set at each start that read one, so a closed offer returns at the next start.</summary>
    [ObservableProperty] private bool _showNodeCertOffer;

    partial void OnReadCertificateChanged(NodeCertificate? value) => RaiseCertificateLine();

    partial void OnShowFullPinChanged(bool value) => RaiseCertificateLine();

    /// <summary>Gets or sets what reads a node's certificate instead of contacting it over the network (for the
    /// checks).</summary>
    internal Func<string, CancellationToken, Task<NodeCertificate>>? ReadCertificateForCheck { get; set; }

    /// <summary>Gets the pin that goes with the address in the node field (for the checks).</summary>
    internal string? FieldPin => _fieldPin;

    /// <summary>Gets whether the address in the node field is used without checking its certificate (for the
    /// checks).</summary>
    internal bool FieldUnchecked => _fieldUnchecked;

    /// <summary>Gets the pin the backend runs under (for the checks).</summary>
    internal string? RunningPin => _runningPin;

    private string FieldAddress => NodeAddress.Trim();

    /// <summary>Gets whether the node field holds an https:// node that can be pinned, so the certificate line
    /// shows.</summary>
    public bool ShowCertificateLine => !IsSecureWallet && NodePin.CanPin(FieldAddress);

    /// <summary>Gets whether the node in the field is used without checking its certificate, by the user's choice or
    /// because it is on this computer and not pinned.</summary>
    private bool FieldNotChecked => _fieldUnchecked || !NodeTrust.ReadsFirst(FieldAddress);

    /// <summary>Gets the pin the checks of the node in the field apply: its own, or for this wallet's node the one the
    /// backend runs under, unless the user chose not to check it.</summary>
    private string? FieldEffectivePin =>
        _fieldPin ?? (!_fieldUnchecked && WalletCredentials.SameNode(FieldAddress, _secrets.DaemonAddress) ? _runningPin : null);

    /// <summary>Gets how Test and Add to backups check the node in the field: under its pin, accepting any certificate
    /// when it is not checked, and by the system's authorities while it is not pinned yet.</summary>
    private NodeTrust FieldTrust => FieldEffectivePin is { } pin ? NodeTrust.Pinned(pin) : NodeTrust.For(FieldAddress, null, _fieldUnchecked);

    /// <summary>Gets the certificate change of the node in the field while it is pinned, or null.</summary>
    private (string Address, string Fingerprint)? FieldChange =>
        FieldEffectivePin is { } pin && _certificateChange is { } change && WalletCredentials.SameNode(change.Address, FieldAddress) && change.Fingerprint != pin
            ? change
            : null;

    public bool CertificateNotPinned => ShowCertificateLine && _fieldPin is null && !FieldNotChecked && ReadCertificate is null && FieldChange is null;

    public bool CertificateNotChecked => ShowCertificateLine && _fieldPin is null && FieldNotChecked && ReadCertificate is null && FieldChange is null;

    /// <summary>Gets whether the line shows one of the two states without a certificate read, which share the Check
    /// certificate button.</summary>
    public bool CertificateUnread => CertificateNotPinned || CertificateNotChecked;

    public bool CertificateRead => ShowCertificateLine && _fieldPin is null && ReadCertificate is not null && FieldChange is null;

    /// <summary>Gets whether a certificate read in the line can be skipped, which it cannot when the node is not checked
    /// already.</summary>
    public bool CanSkipCertificate => CertificateRead && !FieldNotChecked;

    public bool CertificatePinned => ShowCertificateLine && _fieldPin is not null && FieldChange is null;

    public bool CertificateChanged => ShowCertificateLine && FieldChange is not null;

    /// <summary>Gets whether the changed certificate is that of this wallet's node not pinned yet, which ran under the
    /// certificate read at its start: its choices are to trust the new one or to use the node without checking.</summary>
    public bool CertificateChangedSession => CertificateChanged && _fieldPin is null;

    public bool CertificateChangedPinned => CertificateChanged && _fieldPin is not null;

    public string PinnedText => _fieldPin is { } pin
        ? ShowFullPin ? "Pinned:\n" + InTwoRows(pin) : "Pinned: " + NodePin.Grouped(pin)[..14] + " …"
        : string.Empty;

    public string ShowPinLabel => ShowFullPin ? "Hide" : "Show";

    public string ChangedText => FieldChange is { } change
        ? change.Fingerprint.Length == 0 ? "The node shows no certificate." : "The node shows another certificate:"
        : string.Empty;

    public string ChangedFingerprint => FieldChange is { Fingerprint.Length: > 0 } change ? InTwoRows(change.Fingerprint) : string.Empty;

    public bool CanTrustNewCertificate => FieldChange is { Fingerprint.Length: > 0 };

    public string ReadFingerprint => ReadCertificate is { } shown ? InTwoRows(shown.Fingerprint) : string.Empty;

    /// <summary>Returns a pin as two rows of eight groups, so a fingerprint never wraps in the middle of a row.</summary>
    internal static string InTwoRows(string pin) => NodePin.Grouped(pin[..32]) + "\n" + NodePin.Grouped(pin[32..]);

    public string ReadIssuedTo => ReadCertificate is { } shown ? NameOrNone(shown.IssuedTo) : string.Empty;

    public string ReadIssuedBy => ReadCertificate is { } shown ? NameOrNone(shown.IssuedBy) : string.Empty;

    public string ReadValidUntil => ReadCertificate is { } shown ? shown.ValidUntil.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : string.Empty;

    public string ReadVouchText => ReadCertificate is { Vouched: true }
        ? "A public certificate authority vouches for this address"
        : "Self-signed, or not made for this address";

    private static string NameOrNone(string name) => name.Length > 0 ? name : "(no name)";

    private void RaiseCertificateLine()
    {
        foreach (string name in new[]
                 {
                     nameof(ShowCertificateLine), nameof(CertificateNotPinned), nameof(CertificateNotChecked), nameof(CertificateUnread), nameof(CertificateRead),
                     nameof(CanSkipCertificate), nameof(CertificatePinned), nameof(CertificateChanged), nameof(CertificateChangedSession), nameof(CertificateChangedPinned),
                     nameof(PinnedText), nameof(ShowPinLabel), nameof(ChangedText), nameof(ChangedFingerprint), nameof(CanTrustNewCertificate),
                     nameof(ReadFingerprint), nameof(ReadIssuedTo), nameof(ReadIssuedBy), nameof(ReadValidUntil), nameof(ReadVouchText),
                 })
        {
            OnPropertyChanged(name);
        }

        RaiseNodeProtection();
    }

    /// <summary>Shows the certificate line for the address now in the node field: its stored pin or skip, nothing pasted,
    /// and for this wallet's node not pinned yet the certificate it showed at the start of the session, without a new
    /// read.</summary>
    private void ResetCertificateLine()
    {
        _fieldPin = _secrets.PinFor(FieldAddress);
        _fieldUnchecked = _secrets.IsUnchecked(FieldAddress);
        ShowFullPin = false;
        PastedFingerprint = string.Empty;
        ReadCertificate = OfferedCertificate is { } shown && WalletCredentials.SameNode(FieldAddress, _secrets.DaemonAddress) ? shown : null;
        RaiseCertificateLine();
    }

    /// <summary>Reads the certificate of the node in the field, by the route a check of that node takes. Only the TLS
    /// handshake runs, so the node receives no request.</summary>
    [RelayCommand]
    private async Task CheckCertificateAsync()
    {
        string address = FieldAddress;
        if (!NodePin.CanPin(address) || IsSecureWallet)
        {
            return;
        }

        if (!CanReachNodeNow(address))
        {
            Notice(SettingsNotRead, error: true);
            return;
        }

        Notice("Reading the certificate of the node…");
        try
        {
            NodeCertificate shown = await (ReadCertificateForCheck?.Invoke(address, _cts.Token) ?? ReadNodeCertificateAsync(address, _cts.Token, startTor: true));
            if (FieldAddress != address)
            {
                return; // the field changed in the meantime, so the certificate belongs to another address
            }

            ReadCertificate = shown;
            Notice(string.Empty);
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
            // locked in the meantime
        }
        catch (Exception ex)
        {
            Notice(ex is OperationCanceledException or TimeoutException ? "The node took too long to answer." : ex.Message, error: true);
        }
    }

    private async Task<NodeCertificate> ReadNodeCertificateAsync(string address, CancellationToken ct, bool startTor) =>
        await MoneroDiagnostics.ReadCertificateAsync(address, await NodeProxyAsync(address, ct, startTor), ct);

    /// <summary>Pins the certificate the node showed. A pasted fingerprint must be that same certificate, so a value
    /// read from the node's operator confirms what the node showed instead of replacing it.</summary>
    [RelayCommand]
    private async Task PinCertificateAsync()
    {
        if (ReadCertificate is not { } shown)
        {
            return;
        }

        if (PastedFingerprint.Trim().Length > 0)
        {
            if (!NodePin.TryParse(PastedFingerprint, out string pasted))
            {
                Notice("That is not a SHA-256 fingerprint. It has 64 hex digits, with or without colons.", error: true);
                return;
            }

            if (pasted != shown.Fingerprint)
            {
                Notice("The node answered with a different certificate.", error: true);
                return;
            }
        }

        await SetFieldPinAsync(shown.Fingerprint);
    }

    [RelayCommand]
    private Task RemovePinAsync() => SetFieldPinAsync(null);

    /// <summary>Pins the certificate the node showed in place of its pinned one, on the user's word.</summary>
    [RelayCommand]
    private Task TrustNewCertificateAsync() =>
        FieldChange is { Fingerprint.Length: > 0 } change ? SetFieldPinAsync(change.Fingerprint) : Task.CompletedTask;

    [RelayCommand]
    private void ShowPin() => ShowFullPin = !ShowFullPin;

    /// <summary>The notice after Use without checking on this wallet's own node, whose backend keeps its certificate check
    /// until it starts again.</summary>
    internal const string SkipNextStartText = "This wallet uses that node without checking its certificate from the next start.";

    /// <summary>Uses the node in the field without checking its certificate, on the user's word: any pin of it goes, and
    /// the node is no longer read first. For this wallet's node or a backup it is saved at once (nothing changes when the
    /// vault cannot save it), and the backend of this wallet keeps its check until it starts again, so nothing restarts,
    /// unless its node already shows another certificate than the one read at the start: then nothing could sync, and the
    /// backend restarts at once. For any other address it stays with the field.</summary>
    [RelayCommand]
    private async Task SkipCertificateAsync()
    {
        string address = FieldAddress;
        if (!NodePin.CanPin(address) || IsSecureWallet)
        {
            return;
        }

        bool isCurrent = WalletCredentials.SameNode(address, _secrets.DaemonAddress);
        string? backup = isCurrent ? null : _secrets.BackupNodes.FirstOrDefault(n => WalletCredentials.SameNode(n, address));
        if (!isCurrent && backup is null)
        {
            _fieldPin = null;
            _fieldUnchecked = true;
            ForgetCertificateChange(address);
            ReadCertificate = null;
            PastedFingerprint = string.Empty;
            RaiseCertificateLine();
            Notice("Not checked. It is kept once you press Switch to this node or Add to backups.");
            return;
        }

        if (!_nodeGate.Wait(0))
        {
            Notice(NodeBusy, error: true);
            return;
        }

        try
        {
            // This wallet's node already showing another certificate than the one read at the start syncs nothing while
            // the backend keeps checking, so the choice then restarts it at once, as Trust the new certificate does.
            bool restart = isCurrent && IsReady && _runningPin is not null && FieldChange is not null;
            if (restart && PaymentInFlight)
            {
                Notice("A payment is being confirmed or sent. Let it finish first: the wallet restarts to stop checking the certificate.", error: true);
                return;
            }

            if (await KeepTrustAsync(isCurrent ? _secrets.DaemonAddress : backup!, pin: null, skip: true, restart) is { } error)
            {
                Notice(error, error: true);
                return;
            }

            _fieldPin = null;
            _fieldUnchecked = true;
            if (!isCurrent || restart)
            {
                ForgetCertificateChange(address); // otherwise the backend of this wallet still runs under its pin, so a change of its own node stays known
            }

            ReadCertificate = null;
            PastedFingerprint = string.Empty;
            if (isCurrent)
            {
                ShowNodeCertOffer = false;
            }

            RebuildBackupRows();
            RaiseCertificateLine();
            if (!restart)
            {
                Notice(isCurrent ? SkipNextStartText : "This wallet uses that node without checking its certificate.");
                return;
            }

            Notice("Restarting this wallet to stop checking the certificate…");
            try
            {
                await (RestartForCheck?.Invoke() ?? RestartBackendAsync());
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                return; // locked in the meantime; the next opening starts without the check
            }
            catch (Exception ex)
            {
                Notice("The choice is saved, but the wallet did not restart: " + Friendly(ex), error: true);
                return;
            }

            Notice(StartupFailed
                ? "The choice is saved, but the wallet did not restart. Press Retry on the message at the top."
                : "This wallet uses that node without checking its certificate." + ScanRestartsNote);
        }
        finally
        {
            _nodeGate.Release();
        }
    }

    /// <summary>Sets or removes the pin of the address in the node field. For this wallet's node or a backup it is saved
    /// at once (nothing changes when the vault cannot save it), and for this wallet's node the backend restarts when the
    /// pin differs from the one it runs under, since wallet-rpc reads a pin only when it starts. Pinning the certificate
    /// read at the start of the session therefore needs no restart, and removing a pin starts the backend again, which
    /// reads the node first. For any other address it stays with the field.</summary>
    private async Task SetFieldPinAsync(string? pin)
    {
        string address = FieldAddress;
        if (!NodePin.CanPin(address) || IsSecureWallet)
        {
            return;
        }

        bool isCurrent = WalletCredentials.SameNode(address, _secrets.DaemonAddress);
        string? backup = isCurrent ? null : _secrets.BackupNodes.FirstOrDefault(n => WalletCredentials.SameNode(n, address));
        if (!isCurrent && backup is null)
        {
            _fieldPin = pin;
            _fieldUnchecked = false;
            ForgetCertificateChange(address);
            ReadCertificate = null;
            PastedFingerprint = string.Empty;
            RaiseCertificateLine();
            Notice(pin is null
                ? "The pin is removed."
                : "Pinned. It is kept once you press Switch to this node or Add to backups.");
            return;
        }

        if (!_nodeGate.Wait(0))
        {
            Notice(NodeBusy, error: true);
            return;
        }

        try
        {
            bool restart = isCurrent && IsReady && pin != _runningPin;
            if (isCurrent && !_starting.IsCompleted)
            {
                Notice("This wallet is still starting. Change the pin once it has started.", error: true);
                return;
            }

            if (restart && PaymentInFlight)
            {
                Notice("A payment is being confirmed or sent. Let it finish first: the wallet restarts to apply the pin.", error: true);
                return;
            }

            if (await KeepTrustAsync(isCurrent ? _secrets.DaemonAddress : backup!, pin, skip: false, restart) is { } error)
            {
                Notice(error, error: true);
                return;
            }

            _fieldPin = pin;
            _fieldUnchecked = false;
            ForgetCertificateChange(address);
            ReadCertificate = null;
            PastedFingerprint = string.Empty;
            if (isCurrent && pin is not null)
            {
                ShowNodeCertOffer = false;
            }

            RebuildBackupRows();
            RaiseCertificateLine();
            if (!restart)
            {
                Notice(pin is null ? "The pin is removed." : "Pinned. Only this certificate is accepted from that node.");
                return;
            }

            Notice("Restarting this wallet to apply the pin…");
            try
            {
                await (RestartForCheck?.Invoke() ?? RestartBackendAsync());
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                return; // locked in the meantime; the next opening starts with the saved pin
            }
            catch (Exception ex)
            {
                Notice("The pin is saved, but the wallet did not restart: " + Friendly(ex), error: true);
                return;
            }

            OnPropertyChanged(nameof(CanRescanSpent));
            Notice(StartupFailed
                ? "The pin is saved, but the wallet did not restart. Press Retry on the message at the top."
                : (pin is null
                    ? "The pin is removed. Until you pin a certificate or choose Use without checking, each start accepts only the certificate the node shows then."
                    : "Pinned. This wallet accepts only this certificate from that node.") + ScanRestartsNote);
        }
        finally
        {
            _nodeGate.Release();
        }
    }

    /// <summary>Keeps a pin or a skip for <paramref name="node"/>, this wallet's node or one of its backups, in the vault.
    /// A pin or a skip that would leave the vault too little room is refused, as a backup is, and one that needs a
    /// <paramref name="restart"/> is taken back when a payment was opened for review during the save. Returns null once
    /// saved, and otherwise the message to show; then nothing has changed.</summary>
    private async Task<string?> KeepTrustAsync(string node, string? pin, bool skip, bool restart = false)
    {
        var pinsBefore = new Dictionary<string, string>(_secrets.NodePins, StringComparer.Ordinal);
        List<string> uncheckedBefore = [.. _secrets.UncheckedNodes];
        void Undo()
        {
            _secrets.NodePins = pinsBefore;
            _secrets.UncheckedNodes = uncheckedBefore;
        }

        if (skip)
        {
            _secrets.MarkUnchecked(node, skip: true);
        }
        else
        {
            _secrets.SetPin(node, pin);
        }

        if ((pin is not null || skip) && (VaultRoomForCheck?.Invoke() ?? _profile.VaultRoomLeft()) is { } room && room < RoomToKeepAfterABackup)
        {
            Undo();
            return skip
                ? "Not changed: the vault is almost full, and this choice would leave too little space for changes to this wallet. Remove a wallet, contacts or notes first."
                : "Not pinned: the vault is almost full, and a pin would leave too little space for changes to this wallet. Remove a wallet, contacts or notes first.";
        }

        if (await SaveProfileAsync() is { } error)
        {
            Undo();
            return error;
        }

        if (restart && PaymentInFlight)
        {
            Undo();
            await SaveProfileAsync(); // if this fails too, the saved choice is still one the user made
            return PaymentOpenedMeanwhile;
        }

        RaiseNodeProtection(); // a pin or a skip kept from the offer changes the words of the pill at once
        return null;
    }

    /// <summary>Said when a payment was opened for review while a choice that restarts the wallet was being saved.</summary>
    internal const string PaymentOpenedMeanwhile =
        "Not changed: a payment is being confirmed or sent, and this restarts the wallet. Let the payment finish, then try again.";

    /// <summary>Records that the pinned node at <paramref name="address"/> showed the certificate with pin <paramref
    /// name="fingerprint"/> instead of its pinned one.</summary>
    private void NoteCertificateChange(string address, string fingerprint)
    {
        _certificateChange = (address, fingerprint);
        RaiseCertificateLine();
    }

    private void ForgetCertificateChange(string address)
    {
        if (_certificateChange is { } change && WalletCredentials.SameNode(change.Address, address))
        {
            _certificateChange = null;
            _certificateChangeShown = null;
        }
    }

    /// <summary>Returns the pin the program's checks of <paramref name="address"/> apply: its stored pin, or for this
    /// wallet's node the pin the backend runs under (the certificate read at this start while the node is not pinned
    /// yet), so a check agrees with the backend.</summary>
    private string? EffectivePinFor(string address) =>
        _secrets.PinFor(address) ?? (WalletCredentials.SameNode(address, _secrets.DaemonAddress) ? _runningPin : null);

    /// <summary>Returns how the program checks <paramref name="address"/>, the way the backend would reach it: under its
    /// effective pin, accepting any certificate when it is not checked, and by the system's authorities while it is not
    /// pinned yet.</summary>
    private NodeTrust CheckTrustFor(string address) =>
        EffectivePinFor(address) is { } pin ? NodeTrust.Pinned(pin) : _secrets.TrustFor(address);

    /// <summary>Gets whether this wallet's own node is pinned, or runs under the certificate read at its start, and showed
    /// another certificate at its last check.</summary>
    private bool NodeCertificateChanged =>
        _certificateChange is { } change
        && WalletCredentials.SameNode(change.Address, _secrets.DaemonAddress)
        && EffectivePinFor(_secrets.DaemonAddress) is { } pin
        && change.Fingerprint != pin;

    /// <summary>Handles a check of this wallet's node that met another certificate than the pinned one, or than the one
    /// read at the start of the session. Nothing syncs from that node: wallet-rpc refuses it as well. The change is
    /// reported once in the closable notice, and the check counts as a failed one, so after the usual wait the wallet moves
    /// to its first backup that answers.</summary>
    private void OnNodeCertificateChanged(string fingerprint)
    {
        NoteCertificateChange(_secrets.DaemonAddress, fingerprint);
        if (!Equals(_certificateChangeShown, _certificateChange))
        {
            _certificateChangeShown = _certificateChange;
            bool stored = _secrets.PinFor(_secrets.DaemonAddress) is not null;
            ShowNodeSwitchNotice(
                (fingerprint.Length == 0
                    ? "The node of this wallet showed no certificate where one is pinned, so nothing syncs from it."
                    : $"The certificate of the node of this wallet changed, so nothing syncs from it. It now shows {NodePin.Grouped(fingerprint)}.")
                + (IsSecureWallet
                    ? stored
                        ? " The pin comes from the stored wallet this one was made from: trust the new certificate or remove the pin there, then open this secure wallet again."
                        : " Check the node in the stored wallet's Manage, then open this secure wallet again."
                    : stored
                        ? " In Manage wallet, Name & node, trust the new certificate or remove the pin."
                        : " In Manage wallet, Name & node, trust the new certificate or choose Use without checking."),
                noneAnswered: true, warns: true);
        }
    }

    // ------------------------------------------------------------------ the offer after a start that read the certificate

    /// <summary>Gets the certificate the offer is about: the one this wallet's node showed at the start of the session,
    /// while the backend runs under it and the node is neither pinned nor skipped; null otherwise.</summary>
    private NodeCertificate? OfferedCertificate =>
        _sessionCertificate is { } shown && shown.Fingerprint == _runningPin
        && _secrets.PinFor(_secrets.DaemonAddress) is null && !_secrets.IsUnchecked(_secrets.DaemonAddress)
            ? shown
            : null;

    public string NodeCertOfferFingerprint => _sessionCertificate is { } shown ? InTwoRows(shown.Fingerprint) : string.Empty;

    /// <summary>Gets the advice under the fingerprint; a secure wallet keeps nothing, so its pin is set in the stored
    /// wallet.</summary>
    public string NodeCertOfferAdvice => "Compare it with the one your node's operator gives. Pin it to keep it for every session."
                                         + (IsSecureWallet ? " Pin it in the stored wallet's Manage." : string.Empty);

    /// <summary>Takes what the backend started under, once it has started: the certificate it read from a node not pinned
    /// yet, which it now runs pinned to, or the stored pin of its node. The offer shows once per start that read a
    /// certificate, so an offer closed without a choice returns at the next start.</summary>
    private void OnBackendStarted(NodeCertificate? session)
    {
        _sessionCertificate = session is not null && NodePin.IsPin(session.Fingerprint) ? session : null;
        _runningPin = _sessionCertificate?.Fingerprint ?? _secrets.PinFor(_secrets.DaemonAddress);
        _runsOn = (_secrets.DaemonAddress, CheckTrustFor(_secrets.DaemonAddress));
        if (WalletCredentials.SameNode(FieldAddress, _secrets.DaemonAddress))
        {
            ResetCertificateLine();
        }
        else
        {
            RaiseCertificateLine();
        }

        OnPropertyChanged(nameof(NodeCertOfferFingerprint));
        OnPropertyChanged(nameof(NodeCertOfferAdvice));
        ShowNodeCertOffer = OfferedCertificate is not null;
        OnPropertyChanged(nameof(ShowNodeCertOffer)); // reported again after being closed, so it shows again
    }

    /// <summary>Forgets what the last backend ran under, as a new start begins.</summary>
    private void OnBackendStarting()
    {
        _sessionCertificate = null;
        _runningPin = null;
        ShowNodeCertOffer = false;
        RaiseNodeProtection();
    }

    /// <summary>Stands in for a backend that started, having read <paramref name="session"/> from a node not pinned yet
    /// (for the checks, which have no backend).</summary>
    internal void StartedForCheck(NodeCertificate? session) => OnBackendStarted(session);

    /// <summary>Pins the certificate of the offer for this wallet's node. The backend already runs under exactly that
    /// certificate, so nothing restarts. When the vault cannot save it, nothing changes and the offer stays.</summary>
    [RelayCommand]
    private async Task PinSessionCertificateAsync()
    {
        if (IsSecureWallet || OfferedCertificate is not { } shown)
        {
            return;
        }

        if (!_nodeGate.Wait(0))
        {
            Toast(NodeBusy, ok: false);
            return;
        }

        try
        {
            if (await KeepTrustAsync(_secrets.DaemonAddress, shown.Fingerprint, skip: false) is { } error)
            {
                Toast(error, ok: false);
                return;
            }

            ShowNodeCertOffer = false;
            if (WalletCredentials.SameNode(FieldAddress, _secrets.DaemonAddress))
            {
                ResetCertificateLine();
            }

            Toast("Pinned. This wallet accepts only this certificate from that node.");
        }
        finally
        {
            _nodeGate.Release();
        }
    }

    /// <summary>Uses this wallet's node without checking its certificate from the next start, on the user's word. The
    /// backend keeps the certificate it read until then. When the vault cannot save it, nothing changes and the offer
    /// stays.</summary>
    [RelayCommand]
    private async Task SkipSessionCertificateAsync()
    {
        if (IsSecureWallet || OfferedCertificate is null)
        {
            return;
        }

        if (!_nodeGate.Wait(0))
        {
            Toast(NodeBusy, ok: false);
            return;
        }

        try
        {
            if (await KeepTrustAsync(_secrets.DaemonAddress, pin: null, skip: true) is { } error)
            {
                Toast(error, ok: false);
                return;
            }

            ShowNodeCertOffer = false;
            if (WalletCredentials.SameNode(FieldAddress, _secrets.DaemonAddress))
            {
                ResetCertificateLine();
            }

            Toast(SkipNextStartText);
        }
        finally
        {
            _nodeGate.Release();
        }
    }

    /// <summary>Returns whether the node in the field may be kept by Switch to this node or Add to backups. An https://
    /// node on another computer has to be pinned, or chosen to be used without checking, first. The first press reads its
    /// certificate, so the choice can be made in the line; nothing else changes.</summary>
    private async Task<bool> FieldTrustDecidedAsync()
    {
        if (!NodeTrust.ReadsFirst(FieldAddress) || _fieldPin is not null || _fieldUnchecked)
        {
            return true;
        }

        if (ReadCertificate is null)
        {
            await CheckCertificateAsync();
            if (ReadCertificate is null)
            {
                return false; // the read failed, and its notice says why
            }
        }

        Notice("Pin this certificate, or choose Use without checking, then press this button again.", error: true);
        return false;
    }
}
