using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.VisualTree;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the public-node selector. Each network sits under a heading that cannot be picked, the arrow keys
/// skip the headings, the Manage sheet offers its own network alone and only fills the box, and a node of another
/// network is never applied.</summary>
internal static partial class Program
{
    private static void CheckNodePicker(string outDir)
    {
        var failed = new List<string>();

        // The list has one heading per network followed by the nodes of that network, with nothing mixed. Inside a network the
        // plain http nodes sit under a lighter heading of their own.
        IReadOnlyList<object> all = RemoteNodes.Grouped();
        int heading = -1;
        int headings = 0;
        foreach (object item in all)
        {
            if (item is NodeGroup { Minor: true } plain)
            {
                if (plain.Title != RemoteNodes.PlainHttpTitle || plain.First)
                {
                    failed.Add("the plain http heading is not the one that is meant");
                }
            }
            else if (item is NodeGroup group)
            {
                headings++;
                if (group.First != (headings == 1))
                {
                    failed.Add("only the first heading has no line above it");
                }

                heading = headings - 1;
            }
            else if (item is RemoteNode node && node.NetworkIndex != heading)
            {
                failed.Add($"{node.Name} (network {node.NetworkIndex}) sits under heading {heading}");
            }
        }

        if (headings != 3 || all.OfType<RemoteNode>().Count() != RemoteNodes.All.Count)
        {
            failed.Add($"{headings} headings, {all.OfType<RemoteNode>().Count()} of {RemoteNodes.All.Count} nodes listed");
        }

        // The Manage sheet offers the network of the wallet alone, and a pick fills the box without applying anything.
        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            WalletViewModel vm = Wallet(); // on stagenet
            vm.OpenManageCommand.Execute(null);
            Window window = ShowWallet(vm);
            try
            {
                var offered = vm.NodePresets.OfType<RemoteNode>().ToList();
                if (!vm.HasNodePresets || offered.Count == 0 || offered.Any(n => n.NetworkIndex != 1) || vm.NodePresets.OfType<NodeGroup>().Count(g => !g.Minor) != 1)
                {
                    failed.Add($"{theme}: a stagenet wallet is offered {offered.Count} nodes, {offered.Count(n => n.NetworkIndex != 1)} of another network");
                }

                ComboBox box = Find<ComboBox>(window, "Manage.PresetNodes");
                Settle();
                RemoteNode pick = offered[0];
                string before = vm.NodeAddress;
                vm.SelectedNodePreset = pick;
                Settle();
                if (vm.NodeAddress != pick.Url || vm.ManageNotice.Length != 0)
                {
                    failed.Add($"{theme}: picking filled '{vm.NodeAddress}', notice '{vm.ManageNotice}'");
                }

                box.IsDropDownOpen = true;
                Settle();
                SaveFrame(window, outDir, $"manage-node-picker-{theme.ToLowerInvariant()}");
                box.IsDropDownOpen = false;
                if (before == pick.Url)
                {
                    failed.Add("the picked node was already the wallet's node: the check proves nothing");
                }

                // A typed node of another network is refused and nothing is saved.
                vm.NodeAddress = RemoteNodes.All.First(n => n.NetworkIndex == 0).Url;
                Run(vm.ApplyNodeCommand.ExecuteAsync(null));
                if (!vm.ManageNoticeIsError || !vm.ManageNotice.Contains("mainnet", StringComparison.Ordinal))
                {
                    failed.Add($"{theme}: a mainnet node was not refused on a stagenet wallet ('{vm.ManageNotice}')");
                }
            }
            finally
            {
                window.Close();
            }
        }

        // A standalone selector with every network, whose headings the arrow keys cannot pick or reach.
        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            var combo = new NodeComboBox { ItemsSource = RemoteNodes.Grouped(), Width = 420, PlaceholderText = "Or choose a public node…" };
            var window = new Window { Content = new Border { Padding = new Avalonia.Thickness(30, 30, 30, 700), Child = combo }, Width = 520, Height = 820 };
            window.Show();
            Settle();
            try
            {
                combo.Focus();
                var seen = new List<string>();
                for (int i = 0; i < RemoteNodes.All.Count + 6; i++)
                {
                    Tap(window, PhysicalKey.ArrowDown);
                    if (combo.SelectedItem is RemoteNode n)
                    {
                        seen.Add(n.Url);
                    }
                    else if (combo.SelectedItem is not null)
                    {
                        failed.Add($"{theme}: a heading was selected with the arrow keys");
                    }
                }

                if (seen.Distinct().Count() != RemoteNodes.All.Count)
                {
                    failed.Add($"{theme}: the arrow keys reached {seen.Distinct().Count()} of {RemoteNodes.All.Count} nodes");
                }

                for (int i = 0; i < RemoteNodes.All.Count + 6; i++)
                {
                    Tap(window, PhysicalKey.ArrowUp);
                    if (combo.SelectedItem is not RemoteNode)
                    {
                        failed.Add($"{theme}: arrow up landed on {combo.SelectedItem?.GetType().Name ?? "nothing"}");
                        break;
                    }
                }

                // The row of a heading cannot take the selection by any route.
                combo.SelectedItem = null;
                combo.IsDropDownOpen = true;
                Settle();
                var headingRows = new List<Control>();
                for (int i = 0; i < RemoteNodes.Grouped().Count; i++)
                {
                    if (combo.ItemsSource is System.Collections.IList items && items[i] is NodeGroup && combo.ContainerFromIndex(i) is { } row)
                    {
                        headingRows.Add(row);
                    }
                }

                if (headingRows.Count != RemoteNodes.Grouped().OfType<NodeGroup>().Count() || headingRows.Any(r => r.IsEnabled || r.Focusable))
                {
                    failed.Add($"{theme}: {headingRows.Count} heading rows, {headingRows.Count(r => r.IsEnabled)} enabled");
                }

                SaveFrame(window, outDir, $"node-picker-all-{theme.ToLowerInvariant()}");
            }
            finally
            {
                window.Close();
            }
        }

        Expect(failed.Count == 0,
            "Node picker ok: each network has a heading that the arrow keys cannot pick or reach, Manage offers its own network and only fills the box, and a node of another network is refused.",
            "Node picker: " + string.Join("; ", failed));
    }
}
