using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the bundled public nodes: each one's transport matches its address, each carries the source and date it was
/// confirmed on, every http node sits in the plain http group after every .onion and https node of its network, the picker
/// leaves the .onion nodes out on Direct, a wallet saved with a node that is no longer listed (Rino) works as one with a typed
/// address, and a new mainnet wallet starts on the Cake Wallet .onion node on the built-in Tor and on its https node on Direct.</summary>
internal static partial class Program
{
    private const string RinoMainnet = "http://node.community.rino.io:18081";
    private const string RinoStagenet = "http://stagenet.community.rino.io:38081";
    private const string CakeOnion = "http://cakexmrl7bonq7ovjka5kuwuyd3f7qnkz6z6s6dmsy3uckwra7bvggyd.onion:18081";
    private const string SethOnion = "http://sfprpc5klzs5vyitq2mrooicgk2wcs5ho2nm3niqduvzn5o6ylaslaqd.onion:18089";
    private const string CakeHttps = "https://xmr-node.cakewallet.com:18081";

    private static void CheckNodePresets()
    {
        var failed = new List<string>();
        CheckPresetTransports(failed);
        CheckPresetOrder(failed);
        CheckRemovedPresetStillWorks(failed);
        CheckNewWalletDefaults(failed);
        Expect(failed.Count == 0,
            "Node presets ok: every preset's transport matches its address and carries its source and date; the .onion and https nodes come first and every http node sits under Plain http (not authenticated); the .onion nodes are left out on Direct; a wallet saved with a removed preset (Rino) works as one with a typed address; a new mainnet wallet starts on the Cake Wallet .onion node on the built-in Tor and on its https node on Direct, and one added beside a mainnet wallet keeps that wallet's node.",
            "Node presets: " + string.Join("; ", failed));
    }

    private static void CheckPresetTransports(List<string> failed)
    {
        foreach (RemoteNode node in RemoteNodes.All)
        {
            bool onion = node.Url.Contains(".onion:", StringComparison.Ordinal);
            NodeTransport expected = onion ? NodeTransport.Onion : node.Url.StartsWith("https://", StringComparison.Ordinal) ? NodeTransport.Https : NodeTransport.Http;
            if (node.Transport != expected || node.TransportLabel != (onion ? "ONION" : expected == NodeTransport.Https ? "HTTPS" : "HTTP"))
            {
                failed.Add($"{node.Url} reads as {node.Transport}/{node.TransportLabel}, expected {expected}");
            }

            if (onion && !node.Url.StartsWith("http://", StringComparison.Ordinal))
            {
                failed.Add($"{node.Url}: an .onion address is reached over http (the address authenticates the node)");
            }

            if (!DaemonAddress.IsValid(node.Url) || RemoteNodes.NetworkOf(node.Url) != node.NetworkIndex)
            {
                failed.Add($"{node.Url} is not a valid address of its network");
            }

            if (node.Source.Length < 10 || !node.Source.Contains("2026-12-12", StringComparison.Ordinal))
            {
                failed.Add($"{node.Url} has no source and date");
            }

            if (node.Url.Contains("rino.io", StringComparison.OrdinalIgnoreCase))
            {
                failed.Add($"{node.Url} is a Rino node, which no longer exists");
            }

            string label = node.PickerText + node.SpokenName + node.Display + node.Name + node.Source;
            if (label.Contains((char)0x2014) || label.Contains("programme", StringComparison.OrdinalIgnoreCase))
            {
                failed.Add($"{node.Url}: an em dash or 'programme' in its text");
            }
        }

        if (RemoteNodes.All.Select(n => n.Url.ToLowerInvariant()).Distinct().Count() != RemoteNodes.All.Count)
        {
            failed.Add("an address is listed twice");
        }

        // Only the two .onion addresses the owner chose, each from its operator's own page.
        string[] onions = RemoteNodes.All.Where(n => n.Transport == NodeTransport.Onion).Select(n => n.Url).ToArray();
        if (!onions.SequenceEqual([CakeOnion, SethOnion]))
        {
            failed.Add($".onion presets are [{string.Join(", ", onions)}]");
        }

        if (RemoteNodes.All.Count(n => n.Transport == NodeTransport.Https) != 2 || RemoteNodes.All.Any(n => n.Transport == NodeTransport.Https && n.NetworkIndex != 0))
        {
            failed.Add("the https presets are not the two mainnet ones");
        }

        if (RemoteNodes.TransportOf("not a url") != NodeTransport.Http || RemoteNodes.TransportOf("ftp://x.example.org:21") != NodeTransport.Http)
        {
            failed.Add("an address that cannot be read is not taken for plain http");
        }
    }

    /// <summary>Every http preset sits in the plain http group, after every .onion and https preset of its network; the plain
    /// heading is there exactly when the network has an http node.</summary>
    private static void CheckPresetOrder(List<string> failed)
    {
        foreach (bool withOnion in new[] { true, false })
        {
            IReadOnlyList<object> items = RemoteNodes.Grouped(withOnion: withOnion);
            int network = -1;
            bool inPlain = false;
            int rank = 0;
            foreach (object item in items)
            {
                switch (item)
                {
                    case NodeGroup { Minor: true } plain:
                        if (inPlain || plain.Title != "Plain http (not authenticated)")
                        {
                            failed.Add("the plain http heading repeats or is named otherwise");
                        }

                        inPlain = true;
                        break;
                    case NodeGroup:
                        network++;
                        inPlain = false;
                        rank = 0;
                        break;
                    case RemoteNode node:
                        int at = node.Transport switch { NodeTransport.Onion => 0, NodeTransport.Https => 1, _ => 2 };
                        if (node.NetworkIndex != network || at < rank || (node.Transport == NodeTransport.Http) != inPlain || (!withOnion && at == 0))
                        {
                            failed.Add($"{node.Url} is out of order (network {node.NetworkIndex} under {network}, plain group {inPlain}, onion kept {!withOnion})");
                        }

                        rank = at;
                        break;
                }
            }

            int listed = items.OfType<RemoteNode>().Count();
            int expected = RemoteNodes.All.Count(n => withOnion || n.Transport != NodeTransport.Onion);
            if (listed != expected || items.OfType<NodeGroup>().Count(g => g.Minor) != 3 || items.OfType<NodeGroup>().Count(g => !g.Minor) != 3)
            {
                failed.Add($"the list holds {listed} of {expected} nodes with {items.OfType<NodeGroup>().Count()} headings (onion {withOnion})");
            }
        }

        // The routes that carry an .onion address list them; Direct does not.
        if (!RemoteNodes.OnionListedFor("Tor") || !RemoteNodes.OnionListedFor("SOCKS proxy") || RemoteNodes.OnionListedFor("Direct") || RemoteNodes.OnionListedFor("Local node"))
        {
            failed.Add("the .onion nodes are listed for the wrong routes");
        }

        // Manage, Name & node lists the .onion nodes while the route is Tor and not on Direct.
        AppSettings settings = AppServices.Instance.Settings;
        (bool tor, string proxy) = (settings.UseBuiltInTor, settings.ProxyAddress);
        try
        {
            foreach (bool onTor in new[] { true, false })
            {
                settings.UseBuiltInTor = onTor;
                settings.ProxyAddress = string.Empty;
                WalletViewModel vm = Wallet();
                vm.OpenManageCommand.Execute(null);
                bool hasOnion = vm.NodePresets.OfType<RemoteNode>().Any(n => n.Transport == NodeTransport.Onion);
                if (hasOnion)
                {
                    failed.Add($"a stagenet wallet is offered an .onion node (Tor {onTor})");
                }
            }

            // A mainnet wallet is offered the .onion nodes on Tor only.
            foreach (bool onTor in new[] { true, false })
            {
                settings.UseBuiltInTor = onTor;
                var mainnet = new WalletCredentials { Name = "Main", Network = MoneroNetwork.Mainnet, DaemonAddress = CakeHttps, Kind = WalletKind.ViewOnly, Address = SampleAddress('4', 61) };
                var profile = new WalletProfile { Wallets = { mainnet }, ActiveWalletId = mainnet.Id };
                WalletViewModel vm = Fill(ProfileViewModel.ForPreview(profile).Start());
                vm.OpenManageCommand.Execute(null);
                var offered = vm.NodePresets.OfType<RemoteNode>().ToList();
                bool hasOnion = offered.Any(n => n.Transport == NodeTransport.Onion);
                if (hasOnion != onTor || offered.Any(n => n.NetworkIndex != 0) || offered.Count < 6)
                {
                    failed.Add($"a mainnet wallet on {(onTor ? "Tor" : "Direct")} is offered {offered.Count} nodes, onion listed {hasOnion}");
                }
            }
        }
        finally
        {
            (settings.UseBuiltInTor, settings.ProxyAddress) = (tor, proxy);
        }
    }

    /// <summary>A wallet saved with a node that is no longer a preset keeps working as with a typed address: it is just a URL.</summary>
    private static void CheckRemovedPresetStillWorks(List<string> failed)
    {
        if (RemoteNodes.NetworkOf(RinoMainnet) is not null || RemoteNodes.NetworkOf(RinoStagenet) is not null)
        {
            failed.Add("a removed preset is still known as a listed node");
        }

        // Its own node: Manage opens on it, nothing is picked, the pill reads it as plain http, and a listed node can replace it.
        (WalletViewModel vm, WalletCredentials secrets, Dictionary<string, Func<DaemonProbe>> nodes, List<string> switched, Func<long> advance) = NodeWalletOn(RinoStagenet, NodeDevs);
        nodes[NodeDevs] = () => Answer("stagenet");
        vm.OpenManageCommand.Execute(null);
        bool opens = vm.NodeAddress == RinoStagenet && vm.SelectedNodePreset is null && vm.HasNodePresets
                     && vm.NodeProtectionNow.Kind == NodeProtection.HttpPlain && vm.FieldProtection.Kind == NodeProtection.HttpPlain && vm.ShowPlainHttpNote;
        vm.SelectedNodePreset = RemoteNodes.All.First(n => n.Url == NodeSeth);
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool replaced = secrets.DaemonAddress == NodeSeth && !vm.ManageNoticeIsError && vm.NodeProtectionNow.Kind == NodeProtection.HttpPlain;

        // Kept as a backup, listed and removable, and left by the failover to the next node like any other.
        (WalletViewModel list, WalletCredentials listSecrets, _, _, _) = NodeWalletOn(NodeStart, RinoStagenet);
        list.OpenManageCommand.Execute(null);
        bool listed = list.BackupNodes.Count == 1 && list.BackupNodes[0].Address == RinoStagenet;
        Run(list.RemoveBackupNodeCommand.ExecuteAsync(list.BackupNodes[0]));
        bool removed = list.BackupNodes.Count == 0 && listSecrets.BackupNodes.Count == 0;

        (WalletViewModel quiet, WalletCredentials quietSecrets, Dictionary<string, Func<DaemonProbe>> quietNodes, List<string> quietSwitched, Func<long> quietAdvance) = NodeWalletOn(RinoStagenet, NodeDevs);
        quietNodes[NodeDevs] = () => Answer("stagenet");
        NodeGoesQuiet(quiet, quietAdvance, 3);
        bool movedOn = quietSecrets.DaemonAddress == NodeDevs && quietSwitched.SequenceEqual([NodeDevs]) && quietSecrets.BackupNodes.SequenceEqual([RinoStagenet]);

        // A saved mainnet one is no wrong-network case either (the check only knows listed nodes).
        var mainnet = new WalletCredentials { Name = "Main", Network = MoneroNetwork.Mainnet, DaemonAddress = RinoMainnet, Kind = WalletKind.ViewOnly, Address = SampleAddress('4', 62) };
        var profile = new WalletProfile { Wallets = { mainnet }, ActiveWalletId = mainnet.Id };
        WalletViewModel main = Fill(ProfileViewModel.ForPreview(profile).Start());
        main.OpenManageCommand.Execute(null);
        bool mainOpens = main.NodeAddress == RinoMainnet && main.NodeProtectionNow.Kind == NodeProtection.HttpPlain && main.SelectedNodePreset is null && main.HasNodePresets;

        if (!opens || !replaced || !listed || !removed || !movedOn || !mainOpens)
        {
            failed.Add($"a wallet saved with Rino: opens={opens}, replaced={replaced} '{vm.ManageNotice}', listed={listed}, removed={removed}, failover moved on={movedOn}, mainnet opens={mainOpens}");
        }
    }

    private static void CheckNewWalletDefaults(List<string> failed)
    {
        if (RemoteNodes.DefaultFor(0, builtInTor: true)?.Url != CakeOnion || RemoteNodes.DefaultFor(0, builtInTor: false)?.Url != CakeHttps
            || RemoteNodes.DefaultFor(1, builtInTor: true) is not null || RemoteNodes.DefaultFor(2, builtInTor: false) is not null)
        {
            failed.Add("DefaultFor: the Cake Wallet .onion node on Tor, its https node on Direct, nothing off mainnet");
        }

        AppSettings settings = AppServices.Instance.Settings;
        (bool tor, string proxy, string daemon, int network) = (settings.UseBuiltInTor, settings.ProxyAddress, settings.DefaultDaemonAddress, settings.DefaultNetworkIndex);
        try
        {
            settings.ProxyAddress = string.Empty;
            settings.DefaultDaemonAddress = "http://127.0.0.1:38081"; // what a new install holds
            settings.DefaultNetworkIndex = 1;

            string Offered(bool onTor, Action<CreateWalletViewModel>? act = null, int on = 0)
            {
                settings.UseBuiltInTor = onTor;
                var create = new CreateWalletViewModel();
                create.NetworkIndex = on;
                act?.Invoke(create);
                return create.DaemonAddress;
            }

            string tor0 = Offered(true), direct0 = Offered(false);
            bool create = tor0 == CakeOnion && direct0 == CakeHttps;

            // Back to stagenet, the node returns to this computer's; a node the user typed or picked stays.
            string back = Offered(true, c => c.NetworkIndex = 1, on: 0);
            bool returns = back == "http://127.0.0.1:38081";
            string typed = Offered(true, c => { c.NetworkIndex = 1; c.DaemonAddress = "http://typed.example.org:38081"; c.NetworkIndex = 0; }, on: 1);
            bool keepsTyped = typed == "http://typed.example.org:38081";
            string stagenet = Offered(true, on: 1);
            bool stagenetLocal = stagenet == "http://127.0.0.1:38081";

            // A default node chosen in Settings is never replaced.
            settings.DefaultDaemonAddress = "http://127.0.0.1:18081";
            bool keepsSettings = Offered(true) == "http://127.0.0.1:18081";
            settings.DefaultDaemonAddress = "http://127.0.0.1:38081";

            // The picker follows the route: on Direct no .onion node is listed.
            settings.UseBuiltInTor = true;
            bool torList = new CreateWalletViewModel().PresetNodes.OfType<RemoteNode>().Any(n => n.Transport == NodeTransport.Onion);
            settings.UseBuiltInTor = false;
            bool directList = new CreateWalletViewModel().PresetNodes.OfType<RemoteNode>().Any(n => n.Transport == NodeTransport.Onion);

            // The route chosen on this screen moves the node it offered, and the list.
            settings.UseBuiltInTor = true;
            var onScreen = new CreateWalletViewModel { NetworkIndex = 0 };
            bool followsRoute = true;
            if (onScreen.Route.CanChoose)
            {
                onScreen.Route.RouteMode = 0;
                followsRoute = onScreen.DaemonAddress == CakeHttps && !onScreen.PresetNodes.OfType<RemoteNode>().Any(n => n.Transport == NodeTransport.Onion);
                onScreen.Route.RouteMode = 1;
                followsRoute &= onScreen.DaemonAddress == CakeOnion && onScreen.PresetNodes.OfType<RemoteNode>().Any(n => n.Transport == NodeTransport.Onion);
            }

            // Add wallet takes the same offer.
            settings.UseBuiltInTor = true;
            WalletViewModel host = Wallet();
            var add = new AddWalletViewModel(host.Profile) { NetworkIndex = 0 };
            bool addOnion = add.DaemonAddress == CakeOnion && add.PresetNodes.OfType<RemoteNode>().Any(n => n.Transport == NodeTransport.Onion);
            settings.UseBuiltInTor = false;
            var addDirect = new AddWalletViewModel(host.Profile) { NetworkIndex = 0 };
            bool addHttps = addDirect.DaemonAddress == CakeHttps && !addDirect.PresetNodes.OfType<RemoteNode>().Any(n => n.Transport == NodeTransport.Onion);
            add.NetworkIndex = 1;
            bool addReturns = add.DaemonAddress == "http://127.0.0.1:38081";

            // Beside a mainnet wallet on the user's own node at the stock port, a new wallet keeps that node, also after a
            // trip to another network: the node of the wallet on screen is one the user chose (the Windows end-to-end test
            // of 1.0.8 caught it being replaced by the offered node).
            var ownNode = new WalletCredentials { Name = "Own node", Network = MoneroNetwork.Mainnet, DaemonAddress = "http://127.0.0.1:18081", Kind = WalletKind.ViewOnly, Address = SampleAddress('4', 62) };
            WalletViewModel ownHost = ProfileViewModel.ForPreview(new WalletProfile { Wallets = { ownNode }, ActiveWalletId = ownNode.Id }).Start();
            var beside = new AddWalletViewModel(ownHost.Profile);
            bool keepsOwn = beside.DaemonAddress == "http://127.0.0.1:18081";
            beside.NetworkIndex = 1;
            beside.NetworkIndex = 0;
            keepsOwn &= beside.DaemonAddress == "http://127.0.0.1:18081";

            if (!create || !returns || !keepsTyped || !stagenetLocal || !keepsSettings || !torList || directList || !followsRoute || !addOnion || !addHttps || !addReturns || !keepsOwn)
            {
                failed.Add($"new wallet defaults: Tor '{tor0}', Direct '{direct0}', back to stagenet={returns}, typed node kept={keepsTyped}, stagenet local={stagenetLocal}, " +
                           $"Settings default kept={keepsSettings}, list with onion on Tor={torList} on Direct={directList}, follows the route={followsRoute}, " +
                           $"Add wallet onion={addOnion} https={addHttps} returns={addReturns}, own mainnet node kept beside its wallet={keepsOwn} ('{beside.DaemonAddress}')");
            }
        }
        finally
        {
            (settings.UseBuiltInTor, settings.ProxyAddress, settings.DefaultDaemonAddress, settings.DefaultNetworkIndex) = (tor, proxy, daemon, network);
        }
    }
}
