namespace Xrypt.App.ViewModels;

/// <summary>The yellow warning at the top of Create your vault and Add a wallet when the wallet is
/// created on a test network. Someone who downloads the app and keeps the network it starts on must not
/// end up handing a stagenet address to someone paying real Monero.</summary>
internal static class TestNetwork
{
    /// <summary>Returns "STAGENET" or "TESTNET" when a test network is selected, and null on mainnet (which
    /// has its own warning) and on a local regtest chain (explained by the regtest notice).</summary>
    /// <param name="networkIndex">The network list selection: 0 mainnet, 1 stagenet, 2 testnet.</param>
    internal static string? Name(int networkIndex, bool localTestChain) =>
        localTestChain ? null : networkIndex switch
        {
            1 => "STAGENET",
            2 => "TESTNET",
            _ => null,
        };

    internal static string Title(string name) => $"THIS WALLET IS ON {name}.";

    internal static string Text(string name) =>
        $"This wallet is being created on {name.ToLowerInvariant()}, a Monero test network whose coins are worthless. " +
        "Do not send real Monero to it, and do not hand its address to anyone paying you. For real money, pick Mainnet as the network.";
}
