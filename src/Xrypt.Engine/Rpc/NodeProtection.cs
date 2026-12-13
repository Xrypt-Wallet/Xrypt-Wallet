namespace Xrypt.Engine.Rpc;

/// <summary>How the connection between a wallet and its node is protected, as the wallet screen names it. It follows from the
/// address and from the trust rules (<see cref="NodeTrust"/>), never from what the node says about itself.</summary>
public enum NodeProtection
{
    /// <summary>Nothing to say: no valid address, or an https:// node on another computer whose certificate has not been read
    /// or decided yet (nothing is connected to it before it is).</summary>
    None,

    /// <summary>An https:// node whose certificate is pinned, and the wallet runs under that pin.</summary>
    HttpsPinned,

    /// <summary>An https:// node that is not pinned: this session accepts only the certificate it showed when the wallet
    /// started.</summary>
    HttpsReadThisSession,

    /// <summary>An https:// node that the user chose to use without checking its certificate: encrypted, but nothing
    /// checks who answers.</summary>
    HttpsNotChecked,

    /// <summary>An http:// node on another computer: whoever carries the connection can read and change what it
    /// carries.</summary>
    HttpPlain,

    /// <summary>An .onion address, which authenticates the node by itself (reached through Tor).</summary>
    Onion,

    /// <summary>An .i2p address, which authenticates the node by itself (reached through I2P).</summary>
    I2p,

    /// <summary>A node on this computer, whose traffic never leaves it.</summary>
    Local,
}

/// <summary>Works out the <see cref="NodeProtection"/> of a node address from what the wallet holds about it.</summary>
public static class NodeProtections
{
    /// <summary>Returns how the connection to <paramref name="address"/> is protected. <paramref name="storedPin"/> is the pin
    /// the wallet runs under (null when it has none), <paramref name="skipped"/> whether the user chose to use the node
    /// without checking its certificate, and <paramref name="readThisSession"/> whether the wallet runs under the certificate
    /// it read from the node at its start. A pin wins over a skip, and a skip over a read, as in
    /// <see cref="NodeTrust.For"/>; a node whose trust is still open is <see cref="NodeProtection.None"/>, which is never
    /// reported as protected.</summary>
    public static NodeProtection Of(string? address, string? storedPin, bool skipped, bool readThisSession)
    {
        if (!DaemonAddress.TryParse(address, out Uri uri))
        {
            return NodeProtection.None;
        }

        string host = uri.IdnHost;
        if (host.EndsWith(".onion", StringComparison.OrdinalIgnoreCase))
        {
            return NodeProtection.Onion;
        }

        if (host.EndsWith(".i2p", StringComparison.OrdinalIgnoreCase))
        {
            return NodeProtection.I2p;
        }

        if (uri.Scheme != Uri.UriSchemeHttps)
        {
            return DaemonAddress.IsLoopback(address) ? NodeProtection.Local : NodeProtection.HttpPlain;
        }

        if (storedPin is not null)
        {
            return NodeProtection.HttpsPinned;
        }

        if (DaemonAddress.IsLoopback(address))
        {
            return NodeProtection.Local;
        }

        if (skipped)
        {
            return NodeProtection.HttpsNotChecked;
        }

        return readThisSession ? NodeProtection.HttpsReadThisSession : NodeProtection.None;
    }

    /// <summary>Returns whether <paramref name="address"/> is a plain http:// node on another computer, the case that gets
    /// the note about what whoever carries the connection can do.</summary>
    public static bool IsPlainHttp(string? address) => Of(address, null, false, false) == NodeProtection.HttpPlain;
}
