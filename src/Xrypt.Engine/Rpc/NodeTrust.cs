using System.Security.Cryptography.X509Certificates;

namespace Xrypt.Engine.Rpc;

/// <summary>The ways the certificate of a node can be checked (see <see cref="NodeTrust"/>).</summary>
public enum NodeTrustKind
{
    /// <summary>Only the pinned certificate is accepted.</summary>
    Pinned,

    /// <summary>Any certificate is accepted: the user chose to use the node without checking, or nothing could check it
    /// (an http:// node, an .onion or .i2p name, or a node on this computer that is not pinned).</summary>
    NotChecked,

    /// <summary>The node is not pinned yet: a launch reads its certificate first and runs pinned to it for the session.
    /// A check of the node itself uses the system's certificate authorities and the node's name, as for any address
    /// that was never decided.</summary>
    ReadFirst,
}

/// <summary>
/// Describes how the certificate of a node is checked: pinned, not checked, or read first (trust on first use). It is
/// derived from what the wallet holds (<see cref="Vault.WalletCredentials.TrustFor"/>), never stored as a name. A
/// launch that meets a node not pinned yet reads its leaf certificate by the backend's own route and runs the backend
/// pinned to that certificate (<see cref="MoneroProcessManager.SessionCertificate"/>); nothing is pinned by itself.
/// </summary>
public readonly record struct NodeTrust
{
    private NodeTrust(NodeTrustKind kind, string? pin)
    {
        Kind = kind;
        Pin = pin;
    }

    /// <summary>Gets how the certificate is checked. The default value of the type reads as pinned without a pin, which
    /// every user of it refuses, so an unset trust never turns into an unchecked one.</summary>
    public NodeTrustKind Kind { get; }

    /// <summary>Gets the pin of a <see cref="NodeTrustKind.Pinned"/> trust (see <see cref="NodePin"/>), and null
    /// otherwise.</summary>
    public string? Pin { get; }

    /// <summary>Returns the trust of a node pinned to <paramref name="pin"/>.</summary>
    /// <exception cref="ArgumentException">The pin is not in the stored form, 64 lower-case hex digits.</exception>
    public static NodeTrust Pinned(string pin) =>
        NodePin.IsPin(pin)
            ? new NodeTrust(NodeTrustKind.Pinned, pin)
            : throw new ArgumentException("A certificate pin has 64 lower-case hex digits.", nameof(pin));

    /// <summary>Gets the trust of a node whose certificate is not checked.</summary>
    public static NodeTrust NotChecked => new(NodeTrustKind.NotChecked, null);

    /// <summary>Gets the trust of a node not pinned yet, whose certificate a launch reads first.</summary>
    public static NodeTrust ReadFirst => new(NodeTrustKind.ReadFirst, null);

    /// <summary>Returns whether a node at <paramref name="address"/> that is neither pinned nor skipped is read first: an
    /// https:// node that can be pinned (<see cref="NodePin.CanPin"/>) and is not on this computer. A node on this computer
    /// is reached without crossing a network, and another account on its port is what the owner check already handles,
    /// so it is not checked unless the user pins it.</summary>
    public static bool ReadsFirst(string? address) => NodePin.CanPin(address) && !DaemonAddress.IsLoopback(address);

    /// <summary>Returns the trust a launch or a check of <paramref name="address"/> applies. A stored pin wins; then a
    /// skip (<paramref name="skipped"/>); then read first, only for an address that <see cref="ReadsFirst"/>. Anything
    /// else has no trust state and is not checked.</summary>
    /// <exception cref="ArgumentException"><paramref name="storedPin"/> is not in the stored form.</exception>
    public static NodeTrust For(string? address, string? storedPin, bool skipped) =>
        storedPin is not null ? Pinned(storedPin)
        : skipped ? NotChecked
        : ReadsFirst(address) ? ReadFirst
        : NotChecked;
}

/// <summary>Accepts any certificate a node shows, the check of a node the wallet backend reaches with
/// <c>--daemon-ssl-allow-any-cert</c>, so the program's own checks of that node agree with the backend. The counterpart
/// of <see cref="PinCheck"/>.</summary>
internal static class AcceptAnyCheck
{
    /// <summary>Returns whether the node showed a certificate at all; which one it is does not matter.</summary>
    public static bool Accept(X509Certificate? certificate) => certificate is not null;
}

/// <summary>
/// Signals that the certificate of a node not pinned yet could not be read when the wallet backend was to start, so the
/// launch stopped before anything connected to the node (fail closed). The message is fixed text for the screen; the node's
/// own words are not in it.
/// </summary>
public sealed class NodeCertificateUnreadableException : InvalidOperationException
{
    /// <summary>The first sentence of the message, which a screen without Retry shows alone.</summary>
    public const string Reason = "The certificate of the node could not be read, so the wallet did not connect to it.";

    public NodeCertificateUnreadableException(Exception? inner)
        : base(Reason + " Check the node and press Retry, or pick another node in Manage wallet.", inner)
    {
    }
}
