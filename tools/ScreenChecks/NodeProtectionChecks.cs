using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.VisualTree;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the pill beside the route that says how the connection to the node is protected: every state from the trust
/// rules (HTTPS pinned, read this session, not checked, HTTP plain, ONION, LOCAL) in the words of the spec, readable in every
/// theme, laid out without overlap, explained in a flyout that links to Manage, Name &amp; node; the same words under the
/// address in Manage; and the pill following a switch of node and a failover.</summary>
internal static partial class Program
{
    private static void CheckNodeProtection(string outDir)
    {
        var failed = new List<string>();
        CheckProtectionStates(failed);
        AppSettings settings = AppServices.Instance.Settings;
        (bool tor, string proxy) = (settings.UseBuiltInTor, settings.ProxyAddress);
        try
        {
            (settings.UseBuiltInTor, settings.ProxyAddress) = (false, "127.0.0.1:9050"); // an .onion node needs a route that carries it
            CheckProtectionFollowsTheNode(failed);
        }
        finally
        {
            (settings.UseBuiltInTor, settings.ProxyAddress) = (tor, proxy);
        }

        CheckProtectionScreens(outDir, failed);
        Expect(failed.Count == 0,
            "Node protection ok: the status label names each connection state, follows a switch of node and a failover, is readable and laid out in every theme, explains itself in a flyout that links to Manage, Name & node, and Manage shows the same words under the address.",
            "Node protection: " + string.Join("; ", failed));
    }

    /// <summary>One wallet per state, started the way the backend would start it.</summary>
    private static (string Name, NodeProtection Kind, string Text, WalletViewModel Vm)[] ProtectionWallets()
    {
        (WalletViewModel session, _, _, _, _, _) = TofuWallet(TofuNode);

        (WalletViewModel pinned, _, _, _, _, _) = TofuWallet(TofuNode);
        Run(pinned.PinSessionCertificateCommand.ExecuteAsync(null));

        (WalletViewModel skipped, _, _, _, _, _) = TofuWallet(TofuNode);
        Run(skipped.SkipSessionCertificateCommand.ExecuteAsync(null));

        (WalletViewModel plain, _, _, _, _) = NodeWalletOn(NodeStart);
        plain.ShowRouteForPreview("Tor"); // the case the pill is for: plain http through a Tor exit relay

        (WalletViewModel onion, _, _, _, _) = NodeWalletOn(ProtectionOnion);
        onion.ShowRouteForPreview("Tor");

        (WalletViewModel local, _, _, _, _) = NodeWalletOn(NodeLocal);

        session.ShowRouteForPreview("Tor");
        pinned.ShowRouteForPreview("Direct");
        skipped.ShowRouteForPreview("Direct");

        return
        [
            ("read-this-session", NodeProtection.HttpsReadThisSession, "HTTPS (session only)", session),
            ("pinned", NodeProtection.HttpsPinned, "HTTPS (pinned)", pinned),
            ("not-checked", NodeProtection.HttpsNotChecked, "HTTPS (unchecked)", skipped),
            ("plain", NodeProtection.HttpPlain, "HTTP (unencrypted)", plain),
            ("onion", NodeProtection.Onion, "Onion", onion),
            ("local", NodeProtection.Local, "Local", local),
        ];
    }

    private static void CheckProtectionStates(List<string> failed)
    {
        foreach ((string name, NodeProtection kind, string text, WalletViewModel vm) in ProtectionWallets())
        {
            NodeProtectionView now = vm.NodeProtectionNow;
            if (now.Kind != kind || now.Text != text || !now.Visible || now.Explanation.Length < 20 || now.Name.Length == 0)
            {
                failed.Add($"{name}: reads {now.Kind} '{now.Text}'");
            }

            if (now.Text.Contains((char)0x2014) || now.Explanation.Contains((char)0x2014) || now.Explanation.Contains("programme", StringComparison.OrdinalIgnoreCase))
            {
                failed.Add($"{name}: an em dash or 'programme' in its words");
            }

            bool warns = kind is NodeProtection.HttpPlain or NodeProtection.HttpsNotChecked;
            bool good = kind is NodeProtection.HttpsPinned or NodeProtection.Onion;
            if (now.Warns != warns || now.Good != good || now.Info != (kind == NodeProtection.HttpsReadThisSession))
            {
                failed.Add($"{name}: warns={now.Warns}, good={now.Good}, info={now.Info}");
            }
        }

        // An https node whose certificate has not been read or decided (nothing is connected to it) says nothing, and a
        // listed node without a valid address says nothing either; a node on this computer is local whatever its scheme.
        (WalletViewModel unread, _, _, _, _) = NodeWalletOn(TofuNode);
        (WalletViewModel loopback, _, _, _, _) = NodeWalletOn("https://127.0.0.1:38081");
        (WalletViewModel typedOnion, _, _, _, _) = NodeWalletOn("https://stagenetexampleonionaddressabcdefghijklmnopqrstuvwxyz234567.onion:38081");
        if (unread.NodeProtectionNow.Kind != NodeProtection.None || unread.NodeProtectionNow.Visible || unread.NodeProtectionNow.Text.Length != 0
            || loopback.NodeProtectionNow.Kind != NodeProtection.Local || typedOnion.NodeProtectionNow.Kind != NodeProtection.Onion)
        {
            failed.Add($"unread https is {unread.NodeProtectionNow.Kind}, loopback https {loopback.NodeProtectionNow.Kind}, https .onion {typedOnion.NodeProtectionNow.Kind}");
        }

        // A pin set while the backend runs under the certificate it read takes effect at the next start: until then the pill
        // keeps saying that this session runs under the one it read, and it says PINNED once the wallet starts under the pin.
        (WalletViewModel late, WalletCredentials lateSecrets, _, _, _, TofuCounts lateCounts) = TofuWallet(TofuNode);
        lateSecrets.SetPin(TofuNode, TofuOtherPin);
        late.OpenManageCommand.Execute(null);
        bool before = late.NodeProtectionNow.Kind == NodeProtection.HttpsReadThisSession;
        lateCounts.Shows = TofuOtherPin;
        Run(late.RestartForCheck!());
        bool after = late.NodeProtectionNow.Kind == NodeProtection.HttpsPinned;
        if (!before || !after)
        {
            failed.Add($"a pin set under another running certificate: before restart {before}, after {after}");
        }
    }

    /// <summary>The pill follows the node of the wallet: a switch by hand, a pin or a skip chosen in Manage, a switch to a
    /// backup after the node went quiet. Rendered, the pill's words change with it.</summary>
    private static void CheckProtectionFollowsTheNode(List<string> failed)
    {
        // By hand: from plain http to an .onion node.
        (WalletViewModel vm, WalletCredentials secrets, _, _, _) = NodeWalletOn(NodeStart);
        Window window = ShowWallet(vm);
        try
        {
            string Pill() => FindIn<TextBlock>(window, "Wallet.NodePill.Text") is { IsEffectivelyVisible: true } t ? t.Text ?? string.Empty : "(hidden)";
            bool starts = Pill() == "HTTP (unencrypted)";
            vm.OpenManageCommand.Execute(null);
            vm.NodeAddress = ProtectionOnion;
            Settle();
            string under = FindIn<TextBlock>(window, "Manage.Protection.Text")?.Text ?? "(none)";
            bool fieldFirst = under == "Onion" && Pill() == "HTTP (unencrypted)"; // the field says what Switch would give, the wallet still has its node
            Run(vm.ApplyNodeCommand.ExecuteAsync(null));
            Settle();
            bool switched = secrets.DaemonAddress == ProtectionOnion && Pill() == "Onion" && FindIn<TextBlock>(window, "Manage.Protection.Text")?.Text == "Onion";

            // Back to plain http, and to a node on this computer.
            vm.NodeAddress = NodeStart;
            Run(vm.ApplyNodeCommand.ExecuteAsync(null));
            Settle();
            bool back = Pill() == "HTTP (unencrypted)";
            vm.NodeAddress = NodeLocal;
            Run(vm.ApplyNodeCommand.ExecuteAsync(null));
            Settle();
            bool local = Pill() == "Local";

            if (!starts || !fieldFirst || !switched || !back || !local)
            {
                failed.Add($"a switch by hand: starts={starts}, field first={fieldFirst} ('{under}'), onion={switched}, plain again={back}, local={local} ('{Pill()}', '{vm.ManageNotice}')");
            }
        }
        finally
        {
            window.Close();
        }

        // After the node went quiet: plain http to an .onion backup, and a read-this-session node to a pinned backup.
        (WalletViewModel quiet, WalletCredentials quietSecrets, Dictionary<string, Func<DaemonProbe>> quietNodes, _, Func<long> advance) = NodeWalletOn(NodeStart, ProtectionOnion);
        quietNodes[ProtectionOnion] = () => Answer("stagenet");
        Window quietWindow = ShowWallet(quiet);
        try
        {
            string Pill() => FindIn<TextBlock>(quietWindow, "Wallet.NodePill.Text")?.Text ?? "(hidden)";
            bool starts = Pill() == "HTTP (unencrypted)";
            NodeGoesQuiet(quiet, advance, 3);
            Settle();
            bool moved = quietSecrets.DaemonAddress == ProtectionOnion && Pill() == "Onion";
            if (!starts || !moved)
            {
                failed.Add($"a failover to an .onion backup: starts={starts}, moved={moved} ('{Pill()}')");
            }
        }
        finally
        {
            quietWindow.Close();
        }

        (WalletViewModel pinned, WalletCredentials pinnedSecrets, Dictionary<string, Func<DaemonProbe>> pinnedNodes, _, Func<long> pinnedAdvance, _) = TofuWallet(TofuNode, TofuPinnedBackup);
        pinnedSecrets.SetPin(TofuPinnedBackup, TofuShownPin);
        pinnedNodes[TofuPinnedBackup] = () => Answer("stagenet");
        Window pinnedWindow = ShowWallet(pinned);
        try
        {
            string Pill() => FindIn<TextBlock>(pinnedWindow, "Wallet.NodePill.Text")?.Text ?? "(hidden)";
            bool starts = Pill() == "HTTPS (session only)";
            NodeGoesQuiet(pinned, pinnedAdvance, 3);
            Settle();
            bool moved = pinnedSecrets.DaemonAddress == TofuPinnedBackup && Pill() == "HTTPS (pinned)";
            if (!starts || !moved)
            {
                failed.Add($"a failover to a pinned backup: starts={starts}, moved={moved} ('{Pill()}')");
            }
        }
        finally
        {
            pinnedWindow.Close();
        }

        // A pin and a skip chosen from the offer change the words at once.
        (WalletViewModel offer, _, _, _, _, _) = TofuWallet(TofuNode);
        Window offerWindow = ShowWallet(offer);
        try
        {
            string Pill() => FindIn<TextBlock>(offerWindow, "Wallet.NodePill.Text")?.Text ?? "(hidden)";
            bool starts = Pill() == "HTTPS (session only)";
            Run(offer.PinSessionCertificateCommand.ExecuteAsync(null));
            Settle();
            bool pinnedNow = Pill() == "HTTPS (pinned)";
            offer.OpenManageCommand.Execute(null);
            Run(offer.RemovePinCommand.ExecuteAsync(null));
            Settle();
            bool unpinned = Pill() == "HTTPS (session only)";
            Run(offer.SkipCertificateCommand.ExecuteAsync(null));
            Settle();
            bool skippedNow = Pill() == "HTTPS (unchecked)";
            if (!starts || !pinnedNow || !unpinned || !skippedNow)
            {
                failed.Add($"a pin and a skip: starts={starts}, pinned={pinnedNow}, pin removed={unpinned}, skipped={skippedNow} ('{Pill()}', '{offer.ManageNotice}')");
            }
        }
        finally
        {
            offerWindow.Close();
        }
    }

    /// <summary>Renders every state in every theme: the pill reads as it should, stays inside the bar and clear of the other
    /// badges, its text meets 4.5:1, a press opens its explanation and the link opens Manage, Name &amp; node.</summary>
    private static void CheckProtectionScreens(string outDir, List<string> failed)
    {
        foreach (string theme in AllThemes)
        {
            AppTheme.Apply(theme);
            string suffix = SuffixOf(theme);
            bool shoot = theme is AppTheme.Dark or AppTheme.Light;
            foreach ((string name, NodeProtection kind, string text, WalletViewModel vm) in ProtectionWallets())
            {
                var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 900, Height = 760 };
                window.Show();
                Settle();
                try
                {
                    Button? button = FindIn<Button>(window, "Wallet.NodePill");
                    TextBlock? label = FindIn<TextBlock>(window, "Wallet.NodePill.Text");
                    if (button is not { IsEffectivelyVisible: true } || label is null || label.Text != text)
                    {
                        failed.Add($"{theme} {name}: pill is '{label?.Text}'");
                        continue;
                    }

                    // State text should read as part of the toolbar, without a filled badge.
                    if (label.FindAncestorOfType<Border>() is not { } status
                        || status.BorderThickness != default || status.CornerRadius != default
                        || status.Background is not Avalonia.Media.ISolidColorBrush { Color.A: 0 })
                    {
                        failed.Add($"{theme} {name}: unexpected node status frame");
                    }

                    (double p5, _) = MeasuredContrast(window, label);
                    if (p5 < 4.5)
                    {
                        failed.Add($"{theme} {name}: {p5:0.00}:1, needs 4.5:1");
                    }

                    // Inside the window, clear of the route, the network badge and Refresh; the name read by a screen reader.
                    Rect box = BoxIn(button, window);
                    var neighbours = new[] { "Wallet.RouteBadge", "Wallet.RouteDirect", "Wallet.NetworkBadge", "Wallet.MainnetBadge", "Wallet.WatchOnlyBadge", "Wallet.Refresh", "Wallet.Lock", "Wallet.Manage", "Wallet.Switcher" };
                    foreach (string id in neighbours)
                    {
                        if (FindIn<Control>(window, id) is { IsEffectivelyVisible: true } other && BoxIn(other, window).Intersects(box.Deflate(0.5)))
                        {
                            failed.Add($"{theme} {name}: the pill overlaps {id}");
                        }
                    }

                    if (box.Right > window.Bounds.Width - 4 || box.Left < 0 || Trimmed(label))
                    {
                        failed.Add($"{theme} {name}: the pill ends at {box.Right:F0} of {window.Bounds.Width:F0} or is trimmed");
                    }

                    string announced = Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(button).GetName();
                    if (!announced.Contains(text, StringComparison.Ordinal))
                    {
                        failed.Add($"{theme} {name}: announced as '{announced}'");
                    }

                    if (shoot)
                    {
                        SaveFrame(window, outDir, $"wallet-node-pill-{name}{suffix}");
                        CheckAccessibleNames($"wallet-node-pill-{name}{suffix}", window);
                    }

                    // The same words under the address in Manage.
                    if (name is "plain" or "pinned" or "onion")
                    {
                        vm.OpenManageCommand.Execute(null);
                        Settle();
                        TextBlock? under = FindIn<TextBlock>(window, "Manage.Protection.Text");
                        if (under is not { IsEffectivelyVisible: true } || under.Text != text)
                        {
                            failed.Add($"{theme} {name}: Manage says '{under?.Text}'");
                        }
                        else
                        {
                            (double underP5, _) = MeasuredContrast(window, under);
                            if (underP5 < 4.5)
                            {
                                failed.Add($"{theme} {name}: the words under the address {underP5:0.00}:1, needs 4.5:1");
                            }
                        }

                        if (shoot && name == "plain")
                        {
                            SaveFrame(window, outDir, $"manage-protection-plain{suffix}");
                            if (FindIn<TextBlock>(window, "Manage.PlainHttpNote.Text") is { IsEffectivelyVisible: true } note)
                            {
                                (double noteP5, _) = MeasuredContrast(window, note);
                                if (noteP5 < 4.5)
                                {
                                    failed.Add($"{theme}: the plain http note {noteP5:0.00}:1, needs 4.5:1");
                                }
                            }
                            else
                            {
                                failed.Add($"{theme}: the plain http note is not shown in Manage");
                            }
                        }

                        vm.CloseManageCommand.Execute(null);
                        Settle();
                    }

                    // A press opens the explanation; its link opens Manage on the first section and closes the explanation.
                    if (name == "plain")
                    {
                        var flyout = (Flyout)button.Flyout!;
                        button.Focus();
                        flyout.ShowAt(button);
                        Settle();
                        bool open = flyout.IsOpen && flyout.Content is StackPanel panel
                                    && panel.Children.OfType<TextBlock>().Any(t => t.Text == vm.NodeProtectionNow.Explanation && t.Text!.Length > 0);
                        if (shoot)
                        {
                            SaveFrame(window, outDir, $"wallet-node-pill-flyout{suffix}");
                        }

                        Button? link = (flyout.Content as StackPanel)?.Children.OfType<Button>().FirstOrDefault();
                        if (link?.Command is { } open1 && open1.CanExecute(null))
                        {
                            open1.Execute(null); // what a press does besides the Click event below
                        }

                        link?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
                        Settle();
                        if (!open || link is null || !vm.ShowManage || vm.ManageSection != 0 || flyout.IsOpen)
                        {
                            failed.Add($"{theme}: the explanation: open={open}, link={link is not null}, Manage open={vm.ShowManage} on section {vm.ManageSection}, explanation closed={!flyout.IsOpen}");
                        }
                    }
                }
                finally
                {
                    window.Close();
                }
            }
        }
    }
}
