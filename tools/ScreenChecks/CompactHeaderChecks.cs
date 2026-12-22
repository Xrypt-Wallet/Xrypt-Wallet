using Avalonia;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the compact balance header of a short window (under 680 px high): the balance and its maturing and
/// frozen amounts share one line, the label is left out, and the sync bar and the rows around it tighten, so the Receive QR and
/// the main button of Send show without scrolling at 900 by 560. At 900 by 680 and above the header is the one of before.
/// Nothing overlaps or leaves the card, and the text stays readable, in every theme.</summary>
internal static partial class Program
{
    private static void CheckCompactHeader(string outDir)
    {
        var failed = new List<string>();
        if (!WalletView.IsCompactHeight(560) || !WalletView.IsCompactHeight(679) || WalletView.IsCompactHeight(680) || WalletView.IsCompactHeight(760))
        {
            failed.Add("the threshold is not 680 px");
        }

        foreach (string theme in AllThemes)
        {
            AppTheme.Apply(theme);
            string suffix = SuffixOf(theme);
            bool shoot = theme is AppTheme.Dark or AppTheme.Light;
            foreach (string variant in new[] { "sample", "worst" })
            {
                double tall = HeaderCardHeight(variant, 900, 760);
                foreach (double height in new[] { 560d, 680d })
                {
                    bool compact = WalletView.IsCompactHeight(height);
                    WalletViewModel vm = CompactWallet(variant);
                    var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 900, Height = height };
                    window.Show();
                    Settle();
                    string what = $"{theme} {variant} 900x{height:F0}";
                    try
                    {
                        Grid root = window.GetVisualDescendants().OfType<Grid>().First(g => g.Name == "WalletRoot");
                        Border card = window.GetVisualDescendants().OfType<Border>().First(b => b.Name == "HeaderCard");
                        if (root.Classes.Contains("compact") != compact)
                        {
                            failed.Add($"{what}: compact is {root.Classes.Contains("compact")}, expected {compact}");
                        }

                        Rect cardBox = BoxIn(card, window);
                        if (compact && cardBox.Height >= tall - 20)
                        {
                            failed.Add($"{what}: the header is {cardBox.Height:F0} px high, {tall:F0} px when tall");
                        }

                        if (!compact && Math.Abs(cardBox.Height - tall) > 0.5)
                        {
                            failed.Add($"{what}: the header is {cardBox.Height:F0} px high, {tall:F0} px when tall");
                        }

                        // Nothing overlaps and nothing leaves the card.
                        Control Named(string name) => window.GetVisualDescendants().OfType<Control>().First(c => c.Name == name);
                        Control Caption() => window.GetVisualDescendants().OfType<TextBlock>().First(t => t.Classes.Contains("balanceCaption"));
                        var parts = new List<(string Name, Rect Box)>();
                        foreach (string name in new[] { "Switcher", "BarActions", "BarBadges", "BalanceBlock", "BalanceBadges", "SyncLine" })
                        {
                            Control part = Named(name);
                            if (part.IsEffectivelyVisible && part.Bounds.Width > 0)
                            {
                                parts.Add((name, BoxIn(part, window)));
                            }
                        }

                        foreach ((string name, Rect box) in parts)
                        {
                            if (box.Left < cardBox.Left - 0.5 || box.Right > cardBox.Right + 0.5 || box.Top < cardBox.Top - 0.5 || box.Bottom > cardBox.Bottom + 0.5)
                            {
                                failed.Add($"{what}: {name} {box} leaves the card {cardBox}");
                            }
                        }

                        for (int i = 0; i < parts.Count; i++)
                        {
                            for (int j = i + 1; j < parts.Count; j++)
                            {
                                if (parts[i].Box.Deflate(0.5).Intersects(parts[j].Box.Deflate(0.5)))
                                {
                                    failed.Add($"{what}: {parts[i].Name} {parts[i].Box} overlaps {parts[j].Name} {parts[j].Box}");
                                }
                            }
                        }

                        // The text of every badge stays whole and readable.
                        foreach (string id in new[] { "Wallet.NodePill.Text", "Wallet.RouteText", "Wallet.Maturing", "Wallet.SyncText" })
                        {
                            TextBlock? text = FindIn<TextBlock>(window, id);
                            if (text is not { IsEffectivelyVisible: true })
                            {
                                failed.Add($"{what}: {id} is not shown");
                                continue;
                            }

                            (double p5, _) = MeasuredContrast(window, text);
                            if (p5 < 4.5 || (Trimmed(text) && id != "Wallet.SyncText"))
                            {
                                failed.Add($"{what}: {id} {p5:0.00}:1 or trimmed ({text.Text})");
                            }
                        }

                        // Manage keeps its word while the bar has room for the wallet name, and only its icon when it has not.
                        if (Named("ManageLabel").IsVisible == (variant == "worst"))
                        {
                            failed.Add($"{what}: the word beside the Manage icon shows={Named("ManageLabel").IsVisible}");
                        }

                        if (compact)
                        {
                            Control block = Named("BalanceBlock"), badges = Named("BalanceBadges");
                            Rect b1 = BoxIn(block, window), b2 = BoxIn(badges, window);
                            if (badges.IsEffectivelyVisible && (Math.Abs((b1.Top + b1.Bottom) / 2 - (b2.Top + b2.Bottom) / 2) > b1.Height / 2 + 1 || b2.Left < b1.Right - 0.5))
                            {
                                failed.Add($"{what}: the amounts {b2} are not beside the balance {b1}");
                            }

                            // It stays when it says what the amount is: not updated, or received by a watch-only wallet.
                            if (Caption().IsEffectivelyVisible != vm.BalanceIsQualified)
                            {
                                failed.Add($"{what}: the balance label shows={Caption().IsEffectivelyVisible}, expected {vm.BalanceIsQualified}");
                            }
                        }
                        else if (!Caption().IsEffectivelyVisible)
                        {
                            failed.Add($"{what}: the balance label is gone from the normal header");
                        }

                        if (variant == "worst")
                        {
                            string status = vm.SyncText;
                            vm.SyncText = new string('W', 150);
                            Pump(60);
                            TextBlock sync = FindIn<TextBlock>(window, "Wallet.SyncText")!;
                            if (BoxIn(sync, window).Right > BoxIn(Named("SyncLine"), window).Right + 0.5)
                            {
                                failed.Add($"{what}: a long status extends beyond the sync line");
                            }

                            vm.SyncText = status;
                        }

                        // The Receive QR and the main button of Send show without scrolling.
                        SelectTab(window, 0);
                        Settle();
                        Control qr = FindIn<Control>(window, "Receive.Qr")!;
                        ScrollViewer receiveViewer = qr.GetVisualAncestors().OfType<ScrollViewer>().First();
                        if (!FullyInView(qr, receiveViewer))
                        {
                            failed.Add($"{what}: the Receive QR {BoxIn(qr, receiveViewer)} is not whole in the tab ({receiveViewer.Bounds.Height:F0} px high)");
                        }

                        if (shoot && variant == "sample")
                        {
                            SaveFrame(window, outDir, $"wallet-compact-{height:F0}-receive{suffix}");
                        }

                        // A watch-only wallet (the worst case) cannot send: its Send tab is the notice and a disabled form.
                        SelectTab(window, 1);
                        Settle();
                        if (variant == "sample")
                        {
                            Control review = FindIn<Control>(window, "Send.Review")!;
                            ScrollViewer sendViewer = review.GetVisualAncestors().OfType<ScrollViewer>().First();
                            if (!FullyInView(review, sendViewer) || BoxIn(review, window).Bottom > window.Bounds.Height)
                            {
                                failed.Add($"{what}: Review & send {BoxIn(review, sendViewer)} is not whole in the tab ({sendViewer.Bounds.Height:F0} px high)");
                            }

                            if (shoot)
                            {
                                SaveFrame(window, outDir, $"wallet-compact-{height:F0}-send{suffix}");
                            }
                        }

                        SelectTab(window, 2);
                        Settle();
                        if (shoot)
                        {
                            SaveFrame(window, outDir, $"wallet-compact-{height:F0}-{variant}{suffix}");
                        }
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        Expect(failed.Count == 0,
            "Compact header ok: under 680 px the balance and its status labels share a line and the rows tighten, so the Receive QR and Review & send show without scrolling at 900 by 560 and 680; the header is unchanged above 680; nothing overlaps or leaves the card and every badge reads at 4.5:1, in every theme.",
            "Compact header: " + string.Join("; ", failed));
    }

    /// <summary>Builds a wallet for the header checks: <c>sample</c> is the usual one with a frozen coin on Tor; <c>worst</c> is a
    /// watch-only mainnet wallet with a long name, on Tor, on an https node read this session, the longest words the bar
    /// carries.</summary>
    private static WalletViewModel CompactWallet(string variant)
    {
        if (variant == "sample")
        {
            WalletViewModel vm = WalletCoins();
            vm.ShowRouteForPreview("Tor");
            return vm;
        }

        var watch = new WalletCredentials
        {
            Name = "Cold storage watch for the shop",
            Network = MoneroNetwork.Mainnet,
            Kind = WalletKind.ViewOnly,
            Address = SampleAddress('4', 60),
            DaemonAddress = TofuNode,
        };
        var profile = new WalletProfile { Wallets = { watch }, ActiveWalletId = watch.Id };
        WalletViewModel worst = Fill(ProfileViewModel.ForPreview(profile).Start());
        worst.StartedForCheck(TofuShown());
        worst.ShowNodeCertOffer = false; // the offer is a closable callout; closed, the tab has the room these checks measure
        worst.ShowRouteForPreview("Tor");
        return worst;
    }

    private static double HeaderCardHeight(string variant, double width, double height)
    {
        var window = new MainWindow { DataContext = new MainWindowViewModel(CompactWallet(variant)), Width = width, Height = height };
        window.Show();
        Settle();
        try
        {
            return window.GetVisualDescendants().OfType<Border>().First(b => b.Name == "HeaderCard").Bounds.Height;
        }
        finally
        {
            window.Close();
        }
    }
}
