using Xrypt.Engine.Rpc;

namespace Xrypt.App.ViewModels;

/// <summary>What the wallet screen says about how the connection to a node is protected (<see cref="NodeProtection"/>): the
/// words of the pill beside the route, the short explanation behind it, and the style it takes. The same words stand under the
/// node address in Manage, Name &amp; node. Nothing here is drawn from what the node says.</summary>
public sealed record NodeProtectionView(NodeProtection Kind)
{
    /// <summary>The note under a node field that holds a plain http:// address. It is closable wherever it shows.</summary>
    public const string PlainHttpNote = "Plain http. Whoever carries the connection (a Tor exit relay, your network) can read and change what this node sends.";

    /// <summary>Gets whether anything is shown at all.</summary>
    public bool Visible => Kind != NodeProtection.None;

    /// <summary>Gets the words of the pill.</summary>
    public string Text => Kind switch
    {
        NodeProtection.HttpsPinned => "HTTPS · PINNED",
        NodeProtection.HttpsReadThisSession => "HTTPS · READ THIS SESSION",
        NodeProtection.HttpsNotChecked => "HTTPS · NOT CHECKED",
        NodeProtection.HttpPlain => "HTTP · PLAIN",
        NodeProtection.Onion => "ONION",
        NodeProtection.I2p => "I2P",
        NodeProtection.Local => "LOCAL",
        _ => string.Empty,
    };

    /// <summary>Gets the explanation shown when the pill is pressed, and as its tooltip.</summary>
    public string Explanation => Kind switch
    {
        NodeProtection.HttpsPinned => "The connection to this node is encrypted, and the wallet accepts only the certificate you pinned, so no other server can pass for it.",
        NodeProtection.HttpsReadThisSession => "The connection to this node is encrypted. This session accepts only the certificate the node showed when the wallet started, but it is not pinned, so a change from one session to the next goes unnoticed. Pin it in Manage wallet.",
        NodeProtection.HttpsNotChecked => "You chose to use this node without checking its certificate. The connection is encrypted, but nothing checks who answers. Pin the certificate in Manage wallet to change that.",
        NodeProtection.HttpPlain => PlainHttpNote + " Pick an .onion or https node, or run your own, in Manage wallet.",
        NodeProtection.Onion => "The .onion address authenticates this node by itself, and Tor encrypts the connection.",
        NodeProtection.I2p => "The .i2p address authenticates this node by itself, and I2P encrypts the connection.",
        NodeProtection.Local => "This node runs on this computer, so its traffic stays on this machine.",
        _ => string.Empty,
    };

    /// <summary>Gets the name a screen reader reads for the pill.</summary>
    public string Name => Visible ? $"Node connection: {Text}. Press for what it means." : string.Empty;

    /// <summary>Gets whether the pill takes the green style (the node is authenticated).</summary>
    public bool Good => Kind is NodeProtection.HttpsPinned or NodeProtection.Onion or NodeProtection.I2p;

    /// <summary>Gets whether the pill takes the blue style (authenticated for this session only).</summary>
    public bool Info => Kind == NodeProtection.HttpsReadThisSession;

    /// <summary>Gets whether the pill takes the warning style (nothing authenticates the node).</summary>
    public bool Warns => Kind is NodeProtection.HttpsNotChecked or NodeProtection.HttpPlain;
}
