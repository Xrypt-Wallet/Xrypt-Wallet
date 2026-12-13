namespace Xrypt.App;

/// <summary>How a listed node is reached and what authenticates it.</summary>
public enum NodeTransport
{
    /// <summary>An .onion address: Tor carries the connection and the address authenticates the node.</summary>
    Onion,

    /// <summary>https://: encrypted, and the wallet pins or reads the certificate at first use.</summary>
    Https,

    /// <summary>Plain http://: nothing authenticates the node, and whoever carries the connection can read and change it.</summary>
    Http,
}

/// <summary>A public remote node that can be picked from a list. <paramref name="Source"/> says where the address was
/// confirmed and when (for the maintainer list in RELEASE.md); the screen does not show it.</summary>
public sealed record RemoteNode(string Name, string Url, int NetworkIndex, string Source)
{
    // Dropdown text, for example "MoneroDevs, http://node.monerodevs.org:28089"
    public string Display => $"{Name} · {Url}";

    /// <summary>Gets how the node is reached, read from its address, so it cannot disagree with it.</summary>
    public NodeTransport Transport => RemoteNodes.TransportOf(Url);

    /// <summary>Gets the word the picker shows beside the entry.</summary>
    public string TransportLabel => Transport switch
    {
        NodeTransport.Onion => "ONION",
        NodeTransport.Https => "HTTPS",
        _ => "HTTP",
    };

    /// <summary>Gets what a screen reader reads for the entry.</summary>
    public string SpokenName => $"{Display}, " + Transport switch
    {
        NodeTransport.Onion => "onion address, needs Tor",
        NodeTransport.Https => "https",
        _ => "plain http, not authenticated",
    };

    /// <summary>Gets the text the picker draws: an .onion address is long, so the middle of its name is left out (the
    /// whole address is what a pick puts in the field).</summary>
    public string PickerText => Transport == NodeTransport.Onion ? $"{Name} · {ShortOnion(Url)}" : Display;

    private static string ShortOnion(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || uri.IdnHost.Length < 30)
        {
            return url;
        }

        string host = uri.IdnHost;
        return $"{host[..8]}…{host[^12..]}:{uri.Port}";
    }
}

/// <summary>A heading in a node selector, one per network and never selectable. <see cref="First"/> has no separator
/// line above it. A <see cref="Minor"/> heading sits inside a network (the plain http group) and is drawn lighter, with no
/// line.</summary>
public sealed record NodeGroup(string Title, bool First, bool Minor = false);

/// <summary>A short list of well-known community Monero nodes, grouped by network, with the entries that authenticate the
/// node first.
///
/// They are run by third parties. They are convenient, but their operators see your IP address (unless the route hides it) and the transactions you
/// broadcast, and they may go offline or change. The Test node button in Settings shows whether a node answers, so confirm that before relying on
/// one. Running your own node is the private option on mainnet.
///
/// Each network lists .onion entries first (Tor carries them and the address authenticates the node, so they are shown only
/// while a route that can reach them is set), then https:// entries, then, under "Plain http (not authenticated)", the
/// http:// ones, which anyone carrying the connection (a Tor exit relay, your network) can read and change. No https:// entry
/// carries a certificate pin: a pin goes stale when the operator renews, so the first use of the node reads its certificate
/// and the wallet offers to pin it, as for a typed address (MoneroProcessManager.DaemonSslMode). An entry is added only
/// from an address its operator publishes or answers on, with the place and date recorded in <see cref="RemoteNode.Source"/>;
/// RELEASE.md has the step that checks each one again before a release. Ports follow what each operator publishes.</summary>
public static class RemoteNodes
{
    private const string CakeSource = "Cake Wallet repository, github.com/cake-tech/cake_wallet, assets/node_list.yml (main), checked 2026-12-12";
    private const string SethSource = "sethforprivacy.com/about, High-Performance Monero Nodes, checked 2026-12-12";
    private const string AnsweredSource = "answered get_info 2026-12-12";

    public static IReadOnlyList<RemoteNode> All { get; } = new[]
    {
        // Mainnet (real money): .onion, then https, then plain http
        new RemoteNode("Cake Wallet (mainnet)",    "http://cakexmrl7bonq7ovjka5kuwuyd3f7qnkz6z6s6dmsy3uckwra7bvggyd.onion:18081", 0, CakeSource),
        new RemoteNode("SethForPrivacy (mainnet)", "http://sfprpc5klzs5vyitq2mrooicgk2wcs5ho2nm3niqduvzn5o6ylaslaqd.onion:18089", 0, SethSource),
        new RemoteNode("Cake Wallet (mainnet)",    "https://xmr-node.cakewallet.com:18081", 0, "Cake node_list.yml marks it useSSL (see the .onion entry); CA-valid, " + AnsweredSource),
        new RemoteNode("SethForPrivacy (mainnet)", "https://node.sethforprivacy.com:443", 0, "sethforprivacy.com/about says to use https whenever possible; CA-valid, " + AnsweredSource),
        new RemoteNode("Cake Wallet (mainnet)",    "http://xmr-node.cakewallet.com:18081",  0, AnsweredSource),
        new RemoteNode("MoneroDevs (mainnet)",     "http://node.monerodevs.org:18089",      0, AnsweredSource),
        new RemoteNode("SethForPrivacy (mainnet)", "http://node.sethforprivacy.com:18089",  0, SethSource + "; " + AnsweredSource),
        new RemoteNode("HashVault (mainnet)",      "http://nodes.hashvault.pro:18081",      0, AnsweredSource),

        // Stagenet (mainnet-like, worthless coins)
        new RemoteNode("MoneroDevs (stagenet)",    "http://node.monerodevs.org:38089",        1, AnsweredSource),
        new RemoteNode("SethForPrivacy (stagenet)", "http://node.sethforprivacy.com:38089",   1, SethSource + "; " + AnsweredSource),

        // Testnet (developer network, worthless coins)
        new RemoteNode("MoneroDevs (testnet)",     "http://node.monerodevs.org:28089",     2, AnsweredSource),
        new RemoteNode("SethForPrivacy (testnet)", "http://node.sethforprivacy.com:28089", 2, SethSource + "; " + AnsweredSource),
    };

    private static readonly string[] GroupTitles = { "Mainnet (real money)", "Stagenet (worthless coins)", "Testnet (worthless coins)" };

    /// <summary>The heading over the http:// entries of a network.</summary>
    public const string PlainHttpTitle = "Plain http (not authenticated)";

    /// <summary>Returns how the node at <paramref name="url"/> is reached. Anything that is not https:// or an .onion
    /// name counts as plain http, so a listing that cannot be read is never taken for a protected one.</summary>
    public static NodeTransport TransportOf(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri))
        {
            return NodeTransport.Http;
        }

        return uri.IdnHost.EndsWith(".onion", StringComparison.OrdinalIgnoreCase) ? NodeTransport.Onion
            : uri.Scheme == Uri.UriSchemeHttps ? NodeTransport.Https
            : NodeTransport.Http;
    }

    /// <summary>Returns whether the .onion entries are offered for the route <paramref name="routeName"/> (see
    /// <c>AppServices.DescribeRoute</c>): on Direct nothing carries an .onion address, so they are left out of the
    /// list.</summary>
    public static bool OnionListedFor(string routeName) => routeName is "Tor" or "SOCKS proxy";

    /// <summary>Returns the network of a listed address, or null for an address that is not listed.</summary>
    public static int? NetworkOf(string address)
    {
        string wanted = (address ?? string.Empty).Trim().TrimEnd('/');
        foreach (RemoteNode node in All)
        {
            if (string.Equals(node.Url, wanted, StringComparison.OrdinalIgnoreCase))
            {
                return node.NetworkIndex;
            }
        }

        return null;
    }

    /// <summary>Returns the items of a node selector: the nodes of each network under its own <see cref="NodeGroup"/>
    /// heading, in the order Mainnet, Stagenet, Testnet, and in each network the .onion nodes, the https:// nodes, and under
    /// a lighter plain http heading the http:// nodes. With <paramref name="onlyNetwork"/> set, only that network is listed;
    /// with <paramref name="withOnion"/> false the .onion nodes are left out (the route cannot reach them).</summary>
    public static IReadOnlyList<object> Grouped(int? onlyNetwork = null, bool withOnion = true)
    {
        var items = new List<object>();
        for (int network = 0; network < GroupTitles.Length; network++)
        {
            if (onlyNetwork is { } only && only != network)
            {
                continue;
            }

            var nodes = All.Where(n => n.NetworkIndex == network && (withOnion || n.Transport != NodeTransport.Onion)).ToList();
            if (nodes.Count == 0)
            {
                continue;
            }

            items.Add(new NodeGroup(GroupTitles[network], items.Count == 0));
            items.AddRange(nodes.Where(n => n.Transport == NodeTransport.Onion));
            items.AddRange(nodes.Where(n => n.Transport == NodeTransport.Https));
            var plain = nodes.Where(n => n.Transport == NodeTransport.Http).ToList();
            if (plain.Count > 0)
            {
                items.Add(new NodeGroup(PlainHttpTitle, First: false, Minor: true));
                items.AddRange(plain);
            }
        }

        return items;
    }

    /// <summary>The node a new wallet on a network without a node of its own is offered, when a protected one exists: on the
    /// built-in Tor the Cake Wallet .onion node, otherwise its https:// node. Only mainnet has such nodes; a stagenet or
    /// testnet wallet keeps the node on this computer.</summary>
    public static RemoteNode? DefaultFor(int network, bool builtInTor)
    {
        NodeTransport wanted = builtInTor ? NodeTransport.Onion : NodeTransport.Https;
        return All.FirstOrDefault(n => n.NetworkIndex == network && n.Transport == wanted && n.Name.StartsWith("Cake Wallet", StringComparison.Ordinal));
    }

    /// <summary>Returns whether the node field of a new wallet still holds what the program put there (a stock address on
    /// this computer, or nothing) while the default node in Settings was never changed. Only such a field is moved to
    /// <see cref="DefaultFor"/>; a node the user chose stays.</summary>
    internal static bool IsStockField(string? field, string? settingsDefault) =>
        IsStockLocal(field) && (string.IsNullOrWhiteSpace(settingsDefault) || string.Equals(settingsDefault.Trim(), StockSettingsDefault, StringComparison.Ordinal));

    /// <summary>The address Settings holds until the user picks another default node (see
    /// <c>AppSettings.DefaultDaemonAddress</c>).</summary>
    internal const string StockSettingsDefault = "http://127.0.0.1:38081";

    private static bool IsStockLocal(string? field) =>
        (field ?? string.Empty).Trim() is "" or "http://127.0.0.1:18081" or "http://127.0.0.1:38081" or "http://127.0.0.1:28081"
            or "http://localhost:18081" or "http://localhost:38081" or "http://localhost:28081";
}
