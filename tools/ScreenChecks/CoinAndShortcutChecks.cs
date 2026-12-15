using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;
using Xrypt.App;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

internal static partial class Program
{
    /// <summary>
    /// Checks coin control. The frozen list of the vault decides what shows as frozen (the flag of wallet-rpc lags
    /// until the freeze is applied again after an open), the frozen total reaches the balance card, Hide amounts
    /// masks coins as well, and a watch-only wallet offers no freeze.
    /// </summary>
    private static void CheckCoinControl()
    {
        WalletViewModel vm = Wallet();
        string frozen = SampleKeyImage(41);
        vm.FreezeForPreview(frozen);
        List<OwnedOutput> coins = SampleCoins(frozen);
        coins[0].Frozen = false; // what a fresh backend reports before the freeze is applied again
        vm.SetCoins(coins);
        bool marked = vm.Coins[0].IsFrozen && vm.Coins.Skip(1).All(c => !c.IsFrozen);
        bool total = vm.HasFrozen && vm.FrozenDisplay == "8 XMR frozen";
        bool summary = vm.CoinsSummary.StartsWith("4 coins · 1 frozen", StringComparison.Ordinal);

        vm.Profile.SetHideBalances(true);
        bool masked = vm.Coins.All(c => !c.AmountText.Contains("XMR", StringComparison.Ordinal))
                      && !vm.FrozenDisplay.Contains("8 XMR", StringComparison.Ordinal)
                      && !vm.CoinsSummary.Contains("XMR", StringComparison.Ordinal);
        vm.Profile.SetHideBalances(false);

        WalletViewModel watch = WalletViewModel.ForPreview(new WalletCredentials { Network = MoneroNetwork.Stagenet, Kind = WalletKind.ViewOnly, Address = SampleAddress('5', 22) });
        watch.SetCoins([new OwnedOutput { Amount = 1, KeyImage = string.Empty, TxHash = SampleTxId(7), BlockHeight = 10, Unlocked = true }]);
        bool watchOnly = watch.Coins.Count == 1 && !watch.Coins[0].CanFreeze;

        Expect(marked && total && summary && masked && watchOnly,
            "Coins ok: the vault's frozen list marks coins, the total reaches the balance card, Hide amounts masks coins, watch-only offers no freeze.",
            $"Coin control: marked={marked}, total={total} ('{vm.FrozenDisplay}'), summary={summary} ('{vm.CoinsSummary}'), " +
            $"masked={masked}, watch-only offers no freeze={watchOnly}");
    }

    /// <summary>Checks that Ctrl (Cmd on macOS) with 1 to 6 picks the tabs and with H hides amounts, wherever the focus is.</summary>
    private static void CheckShortcutsPickTabs()
    {
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        window.GetVisualDescendants().OfType<TextBox>().FirstOrDefault()?.Focus(); // a text box holds the focus
        Settle();
        RawInputModifiers command = OperatingSystem.IsMacOS() ? RawInputModifiers.Meta : RawInputModifiers.Control;

        void Chord(PhysicalKey key)
        {
            window.KeyPressQwerty(key, command);
            window.KeyReleaseQwerty(key, command);
            Settle();
        }

        Chord(PhysicalKey.Digit6);
        TextBlock? available = FindIn<TextBlock>(window, "Coins.Spendable");
        bool coins = vm.SelectedTab == 5 && available is { IsEffectivelyVisible: true }
                     && available.Text == vm.UnlockedDisplay && available.Text.Contains("XMR", StringComparison.Ordinal);
        Chord(PhysicalKey.H);
        coins &= available?.Text == vm.UnlockedDisplay && !vm.UnlockedDisplay.Contains("XMR", StringComparison.Ordinal);
        Chord(PhysicalKey.H);
        Chord(PhysicalKey.Digit2);
        bool send = vm.SelectedTab == 1;
        bool shown = !vm.HideBalances;
        Chord(PhysicalKey.H);
        bool hidden = vm.HideBalances;
        Chord(PhysicalKey.H);
        vm.Profile.SetHideBalances(false);
        window.Close();

        Expect(coins && send && shown && hidden,
            "Shortcuts ok: Ctrl+6 opens Coins, Ctrl+2 Send, Ctrl+H hides amounts, even from a text box.",
            $"Shortcuts: Ctrl+6 coins={coins}, Ctrl+2 send={send}, Ctrl+H hid amounts={hidden} (were shown={shown})");
    }

    /// <summary>Checks that no key press sends a payment. Send now on the confirmation never takes the keyboard focus,
    /// so Tab cannot reach it and Enter or Space cannot press it; it takes a click.</summary>
    private static void CheckSendNowTakesAClick()
    {
        WalletViewModel vm = Wallet();
        vm.SelectedTab = 1;
        vm.ConfirmSendAddress = SampleAddress('5', 21);
        vm.ConfirmAmountText = "1.5 XMR";
        vm.ShowSendConfirm = true;
        vm.ConfirmHeld = false;
        Window window = ShowWallet(vm);
        Settle();
        Button? send = window.GetVisualDescendants().OfType<Button>()
            .FirstOrDefault(b => Avalonia.Automation.AutomationProperties.GetAutomationId(b) == "SendConfirm.Send");
        bool reached = false;
        for (int i = 0; i < 80 && send is not null && !reached; i++)
        {
            window.KeyPressQwerty(PhysicalKey.Tab, RawInputModifiers.None);
            window.KeyReleaseQwerty(PhysicalKey.Tab, RawInputModifiers.None);
            Settle();
            reached = send.IsFocused;
        }

        window.Close();
        Expect(send is { Focusable: false, IsTabStop: false } && !reached,
            "Send now ok: the button takes no keyboard focus, so a key press cannot send.",
            $"Send now: found={send is not null}, focusable={send?.Focusable}, tab stop={send?.IsTabStop}, reached by Tab={reached}");
    }

    /// <summary>Checks the hold that Send now uses, on buttons that appear because of an outside request (Share address,
    /// Allow for a browser extension). The button is held right after it appears and released after the hold time.</summary>
    private static void CheckClickHold()
    {
        long now = 1_000;
        int changes = 0;
        var hold = new Xrypt.App.Controls.ClickHold(() => changes++, () => now);
        bool before = hold.Held;
        hold.Start();
        bool heldAtFirst = hold.Held;
        now += (long)WalletViewModel.ConfirmHoldTime.TotalMilliseconds - 1;
        bool heldJustBefore = hold.Held;
        now += 2;
        Expect(!before && heldAtFirst && heldJustBefore && !hold.Held && changes >= 1,
            "Click hold ok: a button that just appeared ignores clicks for the Send now hold time, then takes them.",
            $"Click hold: before={before}, held at first={heldAtFirst}, just before the end={heldJustBefore}, after={hold.Held}, changes={changes}");

        // The release timer may fire before the coarse clock of the hold has passed the end. The button must still be
        // released when the hold ends, instead of staying disabled because its one tick came early.
        long clock = 5_000;
        var seen = new List<bool>();
        Xrypt.App.Controls.ClickHold? late = null;
        late = new Xrypt.App.Controls.ClickHold(() => seen.Add(late!.Held), () => clock);
        late.Start();
        clock += (long)WalletViewModel.ConfirmHoldTime.TotalMilliseconds - 10;
        late.Elapsed(); // the timer fires with the clock 10 ms short of the end
        clock += 11;
        late.Elapsed(); // and fires again past the end
        Expect(seen.Count == 2 && seen[0] && !seen[1],
            "Click hold ok: a release timer that fires before the clock reaches the end tries again and the button is released.",
            $"Click hold with a lagging clock: changes saw Held = [{string.Join(", ", seen)}] (the last must be false)");
    }

    /// <summary>
    /// Checks how a node switch is routed. A running wallet-rpc keeps the way it reaches nodes, so a node that needs the
    /// other way restarts the backend of the wallet instead of being switched in live. With the built-in Tor, a wallet
    /// opened on a node on this computer (no proxy) is not handed a remote node directly, and the reverse; with a proxy
    /// of the user's own, or none, the node switch changes nothing else.
    /// </summary>
    private static void CheckNodeSwitchRoutes()
    {
        AppSettings settings = AppServices.Instance.Settings;
        (bool tor, string proxy) = (settings.UseBuiltInTor, settings.ProxyAddress);
        const string local = "http://127.0.0.1:18081", remote = "http://node.example.org:18089";
        bool torOk, proxyOk, directOk, routeSwitchOk;
        try
        {
            settings.UseBuiltInTor = true;
            settings.ProxyAddress = string.Empty;
            string toLocal = AppServices.Instance.DescribeRoute(local), toRemote = AppServices.Instance.DescribeRoute(remote);
            torOk = toLocal == "Local node" && toRemote == "Tor"
                && WalletViewModel.NodeSwitchNeedsRestart(backendBehindProxy: false, toRemote)
                && WalletViewModel.NodeSwitchNeedsRestart(backendBehindProxy: true, toLocal)
                && !WalletViewModel.NodeSwitchNeedsRestart(backendBehindProxy: true, toRemote)
                && !WalletViewModel.NodeSwitchNeedsRestart(backendBehindProxy: false, toLocal);

            settings.UseBuiltInTor = false;
            settings.ProxyAddress = "127.0.0.1:9050";
            proxyOk = AppServices.Instance.DescribeRoute(local) == "Local node" && AppServices.Instance.DescribeRoute(remote) == "SOCKS proxy"
                && !WalletViewModel.NodeSwitchNeedsRestart(backendBehindProxy: true, "SOCKS proxy");

            settings.ProxyAddress = string.Empty;
            directOk = AppServices.Instance.DescribeRoute(local) == "Direct" && AppServices.Instance.DescribeRoute(remote) == "Direct"
                && !WalletViewModel.NodeSwitchNeedsRestart(backendBehindProxy: false, "Direct");

            routeSwitchOk =
                WalletViewModel.NodeSwitchNeedsRestart("Tor", "127.0.0.1:9051", "SOCKS proxy", "127.0.0.1:1080")
                && WalletViewModel.NodeSwitchNeedsRestart("SOCKS proxy", "127.0.0.1:1080", "Tor", null)
                && WalletViewModel.NodeSwitchNeedsRestart("SOCKS proxy", "127.0.0.1:1080", "SOCKS proxy", "127.0.0.1:1081")
                && !WalletViewModel.NodeSwitchNeedsRestart("SOCKS proxy", "127.0.0.1:1080", "SOCKS proxy", "127.0.0.1:1080")
                && !WalletViewModel.NodeSwitchNeedsRestart("Tor", "127.0.0.1:9051", "Tor", null);
        }
        finally
        {
            (settings.UseBuiltInTor, settings.ProxyAddress) = (tor, proxy);
        }

        Expect(torOk && proxyOk && directOk && routeSwitchOk,
            "Node switch ok: with Tor on, a node reached the other way (local or remote) restarts the backend; proxy route switches restart too; otherwise it switches live.",
            $"Node switch routes: tor={torOk}, own proxy={proxyOk}, direct={directOk}, proxySwitch={routeSwitchOk}");
    }

    /// <summary>Scrolls the control with this automation id into view, leaving some room above it.</summary>
    private static void ScrollToNamed(Window w, string automationId, double above = 330)
    {
        Control? target = w.GetVisualDescendants().OfType<Control>()
            .FirstOrDefault(c => Avalonia.Automation.AutomationProperties.GetAutomationId(c) == automationId);
        ScrollViewer? sv = target?.FindAncestorOfType<ScrollViewer>();
        if (target is null || sv?.Content is not Visual content || target.TranslatePoint(new Point(0, 0), content) is not { } p)
        {
            Failures.Add($"Nothing named {automationId} to scroll to");
            return;
        }

        sv.Offset = new Vector(0, Math.Max(0, p.Y - above));
    }
}
