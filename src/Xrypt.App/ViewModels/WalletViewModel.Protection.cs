using CommunityToolkit.Mvvm.ComponentModel;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>How the connection to the node of this wallet is protected, as the pill beside the route says it, and the same
/// words for the address in the node field of Manage, Name &amp; node. Both follow the trust rules of the node (its stored
/// pin, a choice to use it without checking, the certificate this session runs under), so they change when the wallet
/// switches node, by hand or to a backup, and when a pin or a choice is set.</summary>
public sealed partial class WalletViewModel
{
    /// <summary>Gets how the node of this wallet is protected. A pin counts once the backend runs under it: a pin set while
    /// the backend runs under the certificate it read at its start takes effect through a restart, and until then the
    /// session still runs under that certificate.</summary>
    public NodeProtectionView NodeProtectionNow
    {
        get
        {
            if (IsOffline)
            {
                return new NodeProtectionView(NodeProtection.None); // there is no connection to protect
            }

            string node = _secrets.DaemonAddress;
            string? stored = _secrets.PinFor(node);
            bool skipped = _secrets.IsUnchecked(node);
            bool runsUnderStored = stored is not null && (_runningPin is null || _runningPin == stored);
            bool readThisSession = _sessionCertificate is { } shown && shown.Fingerprint == _runningPin;
            return new NodeProtectionView(NodeProtections.Of(node, runsUnderStored ? stored : null, skipped, readThisSession));
        }
    }

    /// <summary>Gets how the address in the node field is protected, which is what Switch to this node would give it.</summary>
    public NodeProtectionView FieldProtection
    {
        get
        {
            bool sameNode = WalletCredentials.SameNode(FieldAddress, _secrets.DaemonAddress);
            return new NodeProtectionView(NodeProtections.Of(FieldAddress, _fieldPin, _fieldUnchecked, readThisSession: sameNode && OfferedCertificate is not null));
        }
    }

    /// <summary>Gets whether the node field holds a plain http:// node on another computer, which gets the closable
    /// note under it.</summary>
    [ObservableProperty] private bool _showPlainHttpNote;

    private void RaiseNodeProtection()
    {
        OnPropertyChanged(nameof(NodeProtectionNow));
        OnPropertyChanged(nameof(FieldProtection));
        bool plain = NodeProtections.IsPlainHttp(FieldAddress);
        if (plain != ShowPlainHttpNote)
        {
            ShowPlainHttpNote = plain;
        }
    }
}
