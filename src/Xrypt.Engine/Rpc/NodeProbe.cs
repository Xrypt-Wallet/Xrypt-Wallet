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
/// <param name="Proxy">The user's SOCKS proxy as "host:port", or null for a direct connection or the built-in Tor.</param>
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
    /// this computer and the proxy field is empty or not host:port, in which case nothing may be sent.</exception>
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
                    "Enter your SOCKS proxy as host:port (for example 127.0.0.1:9050) before testing the node.");
            }

            return new NodeProbe(false, proxy);
        }

        return new NodeProbe(networkMode == ModeBuiltInTor, null);
    }

    /// <summary>Returns true for host:port without a scheme and with a port from 1 to 65535, the only form the
    /// monero-wallet-rpc <c>--proxy</c> option accepts. The port is plain digits (no sign or spaces) and the host is a
    /// name, an IPv4 address or a bracketed IPv6 address. Anything else (user info before an @, a path, a space) is
    /// rejected, because the program's own SOCKS connections parse the same text as a URI and could read it
    /// differently from wallet-rpc.</summary>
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

    private static bool IsProxyHost(string host) =>
        host is ['[', .. var inner, ']']
            ? IPAddress.TryParse(inner, out IPAddress? address) && address.AddressFamily == AddressFamily.InterNetworkV6
            : Uri.CheckHostName(host) is UriHostNameType.Dns or UriHostNameType.IPv4;
}
