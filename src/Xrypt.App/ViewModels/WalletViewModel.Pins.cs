using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>The certificate of an https:// node in Manage, Name &amp; node: read it, pin it, remove the pin, or trust the
/// new certificate after the node changed it. A pin is the SHA-256 of the node's certificate (<see cref="NodePin"/>), and
/// the backend and the node checks then accept that node only with that certificate. A pin of this wallet's own node
/// takes effect through a restart of the backend, because wallet-rpc reads a pin only when it starts. A pin set for an
/// address that is neither the node nor a backup stays with the field until Switch to this node or Add to backups keeps
/// it. Nothing is ever pinned again by itself.</summary>
public sealed partial class WalletViewModel
{
    /// <summary>The pin that goes with the address in the node field: the stored pin when the field holds this wallet's
    /// node or one of its backups, or one set in the field for an address not kept yet.</summary>
    private string? _fieldPin;

    /// <summary>The last certificate a pinned node showed in place of its pinned one (its pin, or an empty string when it
    /// showed none), by node address; null while none did.</summary>
    private (string Address, string Fingerprint)? _certificateChange;

    /// <summary>The certificate change the notice last reported, so a repeated check does not show it again.</summary>
    private (string Address, string Fingerprint)? _certificateChangeShown;

    /// <summary>Gets the certificate the node in the field showed to Check certificate, or null.</summary>
    [ObservableProperty] private NodeCertificate? _readCertificate;

    /// <summary>Gets or sets a fingerprint pasted to compare with the certificate the node showed.</summary>
    [ObservableProperty] private string _pastedFingerprint = string.Empty;

    /// <summary>Gets or sets whether the whole pin is shown rather than its first groups.</summary>
    [ObservableProperty] private bool _showFullPin;

    partial void OnReadCertificateChanged(NodeCertificate? value) => RaiseCertificateLine();

    partial void OnShowFullPinChanged(bool value) => RaiseCertificateLine();

    /// <summary>Gets or sets what reads a node's certificate instead of contacting it over the network (for the
    /// checks).</summary>
    internal Func<string, CancellationToken, Task<NodeCertificate>>? ReadCertificateForCheck { get; set; }

    /// <summary>Gets the pin that goes with the address in the node field (for the checks).</summary>
    internal string? FieldPin => _fieldPin;

    private string FieldAddress => NodeAddress.Trim();

    /// <summary>Gets whether the node field holds an https:// node that can be pinned, so the certificate line
    /// shows.</summary>
    public bool ShowCertificateLine => !IsSecureWallet && NodePin.CanPin(FieldAddress);

    /// <summary>Gets the certificate change of the node in the field while it is pinned, or null.</summary>
    private (string Address, string Fingerprint)? FieldChange =>
        _fieldPin is { } pin && _certificateChange is { } change && WalletCredentials.SameNode(change.Address, FieldAddress) && change.Fingerprint != pin
            ? change
            : null;

    public bool CertificateNotPinned => ShowCertificateLine && _fieldPin is null && ReadCertificate is null;

    public bool CertificateRead => ShowCertificateLine && _fieldPin is null && ReadCertificate is not null;

    public bool CertificatePinned => ShowCertificateLine && _fieldPin is not null && FieldChange is null;

    public bool CertificateChanged => ShowCertificateLine && FieldChange is not null;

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
                     nameof(ShowCertificateLine), nameof(CertificateNotPinned), nameof(CertificateRead), nameof(CertificatePinned),
                     nameof(CertificateChanged), nameof(PinnedText), nameof(ShowPinLabel), nameof(ChangedText), nameof(ChangedFingerprint), nameof(CanTrustNewCertificate),
                     nameof(ReadFingerprint), nameof(ReadIssuedTo), nameof(ReadIssuedBy), nameof(ReadValidUntil), nameof(ReadVouchText),
                 })
        {
            OnPropertyChanged(name);
        }
    }

    /// <summary>Shows the certificate line for the address now in the node field: its stored pin, and nothing read or
    /// pasted yet.</summary>
    private void ResetCertificateLine()
    {
        _fieldPin = _secrets.PinFor(FieldAddress);
        ShowFullPin = false;
        PastedFingerprint = string.Empty;
        ReadCertificate = null;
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
            NodeCertificate shown = await (ReadCertificateForCheck?.Invoke(address, _cts.Token) ?? ReadNodeCertificateAsync(address, _cts.Token));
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

    private async Task<NodeCertificate> ReadNodeCertificateAsync(string address, CancellationToken ct) =>
        await MoneroDiagnostics.ReadCertificateAsync(address, await NodeProxyAsync(address, ct, startTor: true), ct);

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

    /// <summary>Sets or removes the pin of the address in the node field. For this wallet's node or a backup it is saved
    /// at once (nothing changes when the vault cannot save it), and for this wallet's node the backend restarts, since
    /// wallet-rpc reads a pin only when it starts. For any other address it stays with the field.</summary>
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
            bool restart = isCurrent && IsReady;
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

            var before = new Dictionary<string, string>(_secrets.NodePins, StringComparer.Ordinal);
            _secrets.SetPin(isCurrent ? _secrets.DaemonAddress : backup!, pin);
            if (pin is not null && (VaultRoomForCheck?.Invoke() ?? _profile.VaultRoomLeft()) is { } room && room < RoomToKeepAfterABackup)
            {
                _secrets.NodePins = before;
                Notice("Not pinned: the vault is almost full, and a pin would leave too little space for changes to this wallet. Remove a wallet, contacts or notes first.",
                    error: true);
                return;
            }

            if (await SaveProfileAsync() is { } error)
            {
                _secrets.NodePins = before;
                Notice(error, error: true);
                return;
            }

            _fieldPin = pin;
            ForgetCertificateChange(address);
            ReadCertificate = null;
            PastedFingerprint = string.Empty;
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
                : pin is null
                    ? "The pin is removed. This wallet syncs from that node without checking its certificate."
                    : "Pinned. This wallet accepts only this certificate from that node.");
        }
        finally
        {
            _nodeGate.Release();
        }
    }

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

    /// <summary>Gets whether this wallet's own node is pinned and showed another certificate at its last check.</summary>
    private bool NodeCertificateChanged =>
        _certificateChange is { } change
        && WalletCredentials.SameNode(change.Address, _secrets.DaemonAddress)
        && _secrets.PinFor(_secrets.DaemonAddress) is { } pin
        && change.Fingerprint != pin;

    /// <summary>Handles a check of this wallet's node that met another certificate than the pinned one. Nothing syncs
    /// from that node: wallet-rpc refuses it as well. The change is reported once in the closable notice, and the
    /// check counts as a failed one, so after the usual wait the wallet moves to its first backup that answers.</summary>
    private void OnNodeCertificateChanged(string fingerprint)
    {
        NoteCertificateChange(_secrets.DaemonAddress, fingerprint);
        if (!Equals(_certificateChangeShown, _certificateChange))
        {
            _certificateChangeShown = _certificateChange;
            ShowNodeSwitchNotice(
                (fingerprint.Length == 0
                    ? "The node of this wallet showed no certificate where one is pinned, so nothing syncs from it."
                    : $"The certificate of the node of this wallet changed, so nothing syncs from it. It now shows {NodePin.Grouped(fingerprint)}.")
                + (IsSecureWallet
                    ? " The pin comes from the stored wallet this one was made from: trust the new certificate or remove the pin there, then open this secure wallet again."
                    : " In Manage wallet, Name & node, trust the new certificate or remove the pin."),
                noneAnswered: true);
        }
    }
}
