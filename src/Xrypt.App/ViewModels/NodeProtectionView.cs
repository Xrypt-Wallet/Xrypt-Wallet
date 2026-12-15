using Xrypt.Engine.Rpc;

namespace Xrypt.App.ViewModels;

/// <summary>What the wallet screen says about how the connection to a node is protected (<see cref="NodeProtection"/>): the
/// words of the label beside the route, the short explanation behind it, and the style it takes. The same words stand under the
/// node address in Manage, Name &amp; node. Nothing here is drawn from what the node says.</summary>
public sealed record NodeProtectionView(NodeProtection Kind)
{
    /// <summary>The note under a node field that holds a plain http:// address. It is closable wherever it shows.</summary>
    public const string PlainHttpNote = "HTTP is unencrypted. Network operators and Tor exit relays can read or change node traffic.";

    /// <summary>Gets whether anything is shown at all.</summary>
    public bool Visible => Kind != NodeProtection.None;

    /// <summary>Gets the words of the label.</summary>
    public string Text => Kind switch
    {
        NodeProtection.HttpsPinned => "HTTPS (pinned)",
        NodeProtection.HttpsReadThisSession => "HTTPS (session only)",
        NodeProtection.HttpsNotChecked => "HTTPS (unchecked)",
        NodeProtection.HttpPlain => "HTTP (unencrypted)",
        NodeProtection.Onion => "Onion",
        NodeProtection.I2p => "I2P",
        NodeProtection.Local => "Local",
        _ => string.Empty,
    };

    /// <summary>Gets the explanation shown when the label is pressed, and as its tooltip.</summary>
    public string Explanation => Kind switch
    {
        NodeProtection.HttpsPinned => "Xrypt checks the certificate against the saved fingerprint.",
        NodeProtection.HttpsReadThisSession => "The certificate is trusted for this session only. Pin it in Manage wallet to detect changes next time.",
        NodeProtection.HttpsNotChecked => "HTTPS encrypts traffic, but the node’s identity is unchecked. Pin its certificate in Manage wallet.",
        NodeProtection.HttpPlain => PlainHttpNote + " Choose HTTPS, an onion address or a local node in Manage wallet.",
        NodeProtection.Onion => "Tor encrypts the connection and verifies the onion address.",
        NodeProtection.I2p => "I2P encrypts the connection and verifies the I2P address.",
        NodeProtection.Local => "The node runs on this computer.",
        _ => string.Empty,
    };

    /// <summary>Gets the name a screen reader reads for the label.</summary>
    public string Name => Visible ? $"Node connection, {Text}. Show details." : string.Empty;

    /// <summary>Gets whether the label takes the green style (the node is authenticated).</summary>
    public bool Good => Kind is NodeProtection.HttpsPinned or NodeProtection.Onion or NodeProtection.I2p;

    /// <summary>Gets whether the label takes the blue style (authenticated for this session only).</summary>
    public bool Info => Kind == NodeProtection.HttpsReadThisSession;

    /// <summary>Gets whether the label takes the warning style (nothing authenticates the node).</summary>
    public bool Warns => Kind is NodeProtection.HttpsNotChecked or NodeProtection.HttpPlain;
}
