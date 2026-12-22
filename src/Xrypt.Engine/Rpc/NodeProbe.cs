using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Xrypt.Engine.Rpc;

/// <summary>
/// Describes the route a node test uses for connection settings that are still unsaved on screen. It follows the same
/// rule the wallet applies after saving: a node on this computer is always reached directly, and any other node only
/// through the selected route (built-in Tor, the user's SOCKS proxy, or a direct connection). A test that used a
/// different rule would describe a route the wallet never takes, and with a proxy selected but left blank it would
/// leave from the user's own address.
/// </summary>
/// <param name="StartBuiltInTor">True when the test goes through the built-in Tor, which is started and whose SOCKS address is used.</param>
/// <param name="Proxy">The user's SOCKS proxy as "IP address:port" (spoken to as SOCKS4a), or null for a direct connection or the built-in Tor.</param>
public readonly record struct NodeProbe(bool StartBuiltInTor, string? Proxy)
{
    /// <summary>The mode value for a direct connection.</summary>
    public const int ModeDirect = 0;

    /// <summary>The mode value for the built-in Tor.</summary>
    public const int ModeBuiltInTor = 1;

    /// <summary>The mode value for the user's SOCKS proxy.</summary>
    public const int ModeOwnProxy = 2;

    /// <summary>Returns the route to <paramref name="daemonAddress"/> for <paramref name="networkMode"/>
    /// (<see cref="ModeDirect"/>, <see cref="ModeBuiltInTor"/> or <see cref="ModeOwnProxy"/>) and the text in the
    /// proxy field.</summary>
    /// <exception cref="InvalidOperationException">Thrown when the user's proxy is selected for a node that is not on
    /// this computer and the proxy field is empty or not IP address:port, in which case nothing may be sent.</exception>
    public static NodeProbe ForUnsavedSettings(int networkMode, string? proxyField, string? daemonAddress)
    {
        if (DaemonAddress.IsLoopback(daemonAddress))
        {
            return new NodeProbe(false, null); // a local node is reached directly, as the wallet's own traffic is
        }

        if (networkMode == ModeOwnProxy)
        {
            string proxy = (proxyField ?? string.Empty).Trim();
            if (!IsSocksHostPort(proxy))
            {
                throw new InvalidOperationException(
                    "Enter your SOCKS proxy as IP address:port (for example 127.0.0.1:9050) before testing the node.");
            }

            return new NodeProbe(false, proxy);
        }

        if (RouteProblem(daemonAddress, builtInTor: networkMode == ModeBuiltInTor, ownProxy: false) is { } problem)
        {
            throw new InvalidOperationException(problem);
        }

        return new NodeProbe(networkMode == ModeBuiltInTor, null);
    }

    /// <summary>Returns why the node at <paramref name="address"/> may not be contacted by the chosen route, or null when it
    /// may. An .onion name means something only to Tor, and an .i2p name only to an I2P proxy. On another route the name
    /// goes to a DNS server or a Tor exit, which can answer with a server of its own, while the program trusts such a node
    /// by its name alone.</summary>
    public static string? RouteProblem(string? address, bool builtInTor, bool ownProxy)
    {
        if (ownProxy || !DaemonAddress.TryParse(address, out Uri uri))
        {
            return null;
        }

        string host = uri.IdnHost.TrimEnd('.');
        if (host.EndsWith(".i2p", StringComparison.OrdinalIgnoreCase))
        {
            return "An .i2p node needs an I2P proxy. Set it as your own SOCKS proxy in Settings, or choose another node.";
        }

        return !builtInTor && host.EndsWith(".onion", StringComparison.OrdinalIgnoreCase)
            ? "An .onion node needs Tor. Choose the built-in Tor or your own SOCKS proxy in Settings, or choose another node."
            : null;
    }

    /// <summary>Returns true for host:port without a scheme and with a port from 1 to 65535, the only form the
    /// monero-wallet-rpc <c>--proxy</c> option accepts. The port is plain digits (no sign or spaces) and the host is an
    /// IPv4 address in dotted form or a bracketed IPv6 address; wallet-rpc refuses a host name there ("Invalid address
    /// specified for --proxy"). Anything else (a name, user info before an @, a path, a space) is rejected, because the
    /// program's own SOCKS connections parse the same text as a URI and could read it differently from wallet-rpc.</summary>
    public static bool IsSocksHostPort(string? proxy)
    {
        if (string.IsNullOrEmpty(proxy))
        {
            return false;
        }

        int colonAt = proxy.LastIndexOf(':');
        return colonAt > 0
               && colonAt < proxy.Length - 1
               && !proxy.Contains("://", StringComparison.Ordinal)
               && int.TryParse(proxy[(colonAt + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int port)
               && port is >= 1 and <= 65535
               && IsProxyHost(proxy[..colonAt]);
    }

    // A zone id ("%eth0") is refused: the program's own SOCKS connections parse the text as a URI, which rejects it.
    private static bool IsProxyHost(string host) =>
        host is ['[', .. var inner, ']']
            ? !inner.Contains('%', StringComparison.Ordinal)
              && IPAddress.TryParse(inner, out IPAddress? address) && address.AddressFamily == AddressFamily.InterNetworkV6
            : IPAddress.TryParse(host, out IPAddress? v4) && v4.AddressFamily == AddressFamily.InterNetwork
              && v4.ToString() == host; // dotted form only, not "127.1" or a single number
}
