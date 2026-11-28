namespace Xrypt.App;

/// <summary>A public remote node that can be picked from a list.</summary>
public sealed record RemoteNode(string Name, string Url, int NetworkIndex)
{
    // Dropdown text, for example "MoneroDevs, http://node.monerodevs.org:28089"
    public string Display => $"{Name} · {Url}";
}

/// <summary>A heading in a node selector, one per network and never selectable. <see cref="First"/> has no separator
/// line above it.</summary>
public sealed record NodeGroup(string Title, bool First);

/// <summary>A short list of well-known community Monero nodes, grouped by network.
///
/// They are run by third parties. They are convenient, but their operators see your IP address and the transactions you
/// broadcast, and they may go offline or change. The Test node button in Settings shows whether a node answers, so
/// confirm that before relying on one. Running your own node is the private option on mainnet.
///
/// Ports follow what each operator publishes (Rino uses the defaults 18081 and 38081; MoneroDevs and Cake expose public
/// RPC on 18089, 28089 and 38089).
///
/// Every entry uses plain http://, so the operator network and anyone in between see the wallet traffic. An https://
/// address typed by the user is held to TLS with no plain HTTP fallback and an unverified certificate
/// (MoneroProcessManager.DaemonSslMode). https:// and .onion entries are added only once their address and certificate
/// are confirmed with the operator.</summary>
public static class RemoteNodes
{
    public static IReadOnlyList<RemoteNode> All { get; } = new[]
    {
        // Mainnet (real money)
        new RemoteNode("Cake Wallet (mainnet)",   "http://xmr-node.cakewallet.com:18081",  0),
        new RemoteNode("Rino (mainnet)",          "http://node.community.rino.io:18081",   0),
        new RemoteNode("MoneroDevs (mainnet)",    "http://node.monerodevs.org:18089",      0),
        new RemoteNode("SethForPrivacy (mainnet)","http://node.sethforprivacy.com:18089",  0),
        new RemoteNode("HashVault (mainnet)",     "http://nodes.hashvault.pro:18081",      0),

        // Stagenet (mainnet-like, worthless coins)
        new RemoteNode("Rino (stagenet)",         "http://stagenet.community.rino.io:38081", 1),
        new RemoteNode("MoneroDevs (stagenet)",   "http://node.monerodevs.org:38089",        1),

        // Testnet (developer network, worthless coins)
        new RemoteNode("MoneroDevs (testnet)",    "http://node.monerodevs.org:28089",     2),
    };

    private static readonly string[] GroupTitles = { "Mainnet (real money)", "Stagenet (worthless coins)", "Testnet (worthless coins)" };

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
    /// heading, in the order Mainnet, Stagenet, Testnet. With <paramref name="onlyNetwork"/> set, only that network is
    /// listed.</summary>
    public static IReadOnlyList<object> Grouped(int? onlyNetwork = null)
    {
        var items = new List<object>();
        for (int network = 0; network < GroupTitles.Length; network++)
        {
            if (onlyNetwork is { } only && only != network)
            {
                continue;
            }

            var nodes = All.Where(n => n.NetworkIndex == network).ToList();
            if (nodes.Count == 0)
            {
                continue;
            }

            items.Add(new NodeGroup(GroupTitles[network], items.Count == 0));
            items.AddRange(nodes);
        }

        return items;
    }
}
