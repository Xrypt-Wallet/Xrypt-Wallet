using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.VisualTree;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the help notes of the screens other than Settings (vault setup, Add a wallet, Secure wallet, the
/// startup card and the wallet with its Manage sheet): each holds its explanation behind an "i" with an id of its own,
/// its one line stays inside the card, and Esc on an open explanation leaves the sheet under it open.</summary>
internal static partial class Program
{
    /// <summary>The id of the "i" of every help note outside Settings. A note added to one of those screens is listed here.</summary>
    private static readonly string[] ScreenHelpNoteIds =
    [
        "Create.Header.Info", "Create.Node.Info", "Create.SaveBackup.Info", "Create.Passphrase.Info", "Create.ImportOffset.Info",
        "Create.ImportCheck.Info", "Create.Password.Info", "Create.DecoyImport.Info",
        "FirstRun.TorInstallNote.Info", "Startup.BackendSetup.Info", "Startup.ChooseInSettings.Info",
        "AddWallet.Header.Info", "Secure.AddWalletEntry.Info", "AddWallet.Passphrase.Info", "AddWallet.SeedOffset.Info",
        "AddWallet.Keys.Info", "AddWallet.RestoreMode.Info",
        "Secure.Intro.Info", "Secure.Passphrase.Info", "Secure.RestoreMode.Info", "Secure.Folder.Info",
        "Receive.Addresses.Info", "Send.CoinChoice.Info", "Send.Review.Info", "Send.Proof.Info", "Contacts.Header.Info",
        "Tools.PaymentProof.Info", "Tools.Sign.Info", "Tools.CheckMessage.Info", "Tools.Reserve.Info", "Tools.RescanSpent.Info",
        "Coins.Header.Info",
        "Manage.Node.Info", "Manage.Nodes.Info", "Manage.Accounts.Info", "Secure.ManageOpen.Info", "Manage.Backup.Info",
        "Manage.RestoreHeight.Info",
    ];

    /// <summary>Returns whether the note belongs to the Tor, the bridge or the monero-wallet-rpc setup panel, which the
    /// startup card, the vault setup and Settings share. The notes of those panels are not part of this check (the bridge
    /// panel has checks of its own, TorBridgeChecks).</summary>
    private static bool InASetupPanel(HelpNote note) => note.GetVisualAncestors().Any(a => a is TorSetupPanel or WalletRpcSetupPanel or BridgePanel);

    private static void CheckScreenHelpNotes()
    {
        CheckScreenHelpNotesAndTheirPlace();
        CheckEscClosesANoteBeforeItsSheet();
        CheckControlsComeBeforeTheirNote();
    }

    /// <summary>Shows each screen that holds help notes and hands every state of it (each wallet tab, each tool, each
    /// Manage section) to <paramref name="visit"/>, at the given window width.</summary>
    private static void VisitScreensWithHelpNotes(double width, Action<string, Window> visit)
    {
        void Show(string name, Func<Window> open)
        {
            Window window = open();
            try
            {
                visit(name, window);
            }
            finally
            {
                window.Close();
            }
        }

        Window InShell(ViewModelBase screen)
        {
            var window = new MainWindow { DataContext = new MainWindowViewModel(screen), Width = width, Height = 760 };
            window.Show();
            Settle();
            return window;
        }

        Show("vault setup", () => ShowContent(new CreateWalletView { DataContext = CreateVaultWithSeed() }, width));
        Show("vault setup, import", () =>
        {
            var vm = new CreateWalletViewModel { CreateNewReal = false, RestoreMode = 1, EnableDuress = true, CreateNewDuress = false };
            vm.Route.TorInstalled = false;
            return ShowContent(new CreateWalletView { DataContext = vm }, width);
        });
        Show("add a wallet", () => ShowContent(new AddWalletView { DataContext = AddWalletNewWithSeed() }, width));
        Show("add a wallet, from a seed", () =>
        {
            AddWalletViewModel vm = AddWalletNew();
            vm.Mode = 1;
            vm.RestoreMode = 1;
            return ShowContent(new AddWalletView { DataContext = vm }, width);
        });
        Show("add a wallet, from keys", () => ShowContent(new AddWalletView { DataContext = AddWalletKeys() }, width));
        Show("secure wallet", () => ShowContent(
            new SecureWalletView { DataContext = new SecureWalletViewModel(SecureDemoProfile()) { RestoreMode = 1, KeepFiles = true } }, width));
        Show("startup", () => InShell(StartupNeedsBackend()));

        // The wallet in one window: its six tabs (Send with the coin list open), the tools, then the Manage sections.
        var wallet = (WalletViewModel)WalletCoins();
        wallet.ToggleChooseCoinsCommand.Execute(null);
        Window shell = InShell(wallet);
        try
        {
            for (int tab = 0; tab < 6; tab++)
            {
                SelectTab(shell, tab);
                Pump(350);
                visit("wallet tab " + (tab + 1), shell);
            }

            SelectTab(shell, 4);
            for (int tool = 1; tool < 4; tool++)
            {
                wallet.ToolsSection = tool;
                Pump(350);
                visit("tools section " + (tool + 1), shell);
            }

            wallet.OpenManageCommand.Execute(null);
            Pump(350);
            for (int section = 0; section < 4; section++)
            {
                ShowManageSection(wallet, section);
                Pump(350);
                visit("Manage section " + (section + 1), shell);
            }

            ShowManageSection(wallet, 2);
            wallet.InfoShown = true;
            wallet.EditingRestoreHeight = true;
            Pump(350);
            visit("Manage, a new restore height", shell);
        }
        finally
        {
            shell.Close();
        }
    }

    /// <summary>Checks every help note outside Settings. Each has a visible line of at most 72 characters, a longer
    /// explanation behind the "i", a button named "More about ..." with the explanation as its help text and in its
    /// tooltip, an id ending in ".Info" that no other note of the screen has, and no em dash, and the notes found are the
    /// listed ones. Each note on screen stays inside the panel that holds it, with its "i" after the line and no part
    /// of the line cut off, at the smallest window (900 px) and the usual one (1080 px), where the line takes one row.</summary>
    private static void CheckScreenHelpNotesAndTheirPlace()
    {
        var failed = new List<string>();
        var found = new HashSet<string>(StringComparer.Ordinal);
        int measured = 0;
        foreach (double width in new[] { 1080d, 900d })
        {
            VisitScreensWithHelpNotes(width, (screen, window) =>
            {
                var here = new HashSet<string>(StringComparer.Ordinal);
                foreach (HelpNote note in window.GetVisualDescendants().OfType<HelpNote>().Where(n => !InASetupPanel(n)))
                {
                    Button button = note.InfoButton;
                    string id = Avalonia.Automation.AutomationProperties.GetAutomationId(button) ?? string.Empty;
                    string summary = note.Summary ?? string.Empty;
                    string detail = note.Detail ?? string.Empty;
                    string name = Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(button).GetName();
                    string help = Avalonia.Automation.AutomationProperties.GetHelpText(button) ?? string.Empty;
                    string tip = ToolTip.GetTip(button) is ToolTip { Content: TextBlock t } ? t.Text ?? string.Empty : string.Empty;
                    if (!id.EndsWith(".Info", StringComparison.Ordinal) || id.StartsWith("Settings.", StringComparison.Ordinal) || !here.Add(id))
                    {
                        failed.Add($"{screen}: a note has the id '{id}' (each needs one of its own, ending in .Info)");
                    }

                    found.Add(id);
                    if (summary.Trim().Length == 0 || summary.Length > 72 || summary.Contains('\n'))
                    {
                        failed.Add($"{id}: the visible line is '{summary}' ({summary.Length} characters)");
                    }

                    if (detail.Trim().Length <= summary.Trim().Length)
                    {
                        failed.Add($"{id}: the explanation says no more than the visible line");
                    }

                    if (string.IsNullOrWhiteSpace(note.Title) || name != "More about " + note.Title)
                    {
                        failed.Add($"{id}: the button is announced as '{name}'");
                    }

                    if (help != detail || tip != detail)
                    {
                        failed.Add($"{id}: help text or tooltip differs from the explanation");
                    }

                    if (summary.Contains('—') || detail.Contains('—'))
                    {
                        failed.Add(id + ": an em dash");
                    }

                    if (!note.IsEffectivelyVisible || note.Bounds.Width <= 0)
                    {
                        continue; // not drawn in this state of the screen
                    }

                    if (note.GetVisualParent() is not Control parent || note.GetVisualChildren().OfType<TextBlock>().FirstOrDefault() is not { } line)
                    {
                        failed.Add($"{width:0}, {screen}: {id} has no panel or no line");
                        continue;
                    }

                    measured++;
                    Rect panel = BoxIn(parent, window);
                    Rect at = BoxIn(note, window);
                    Rect text = BoxIn(line, window);
                    Rect info = BoxIn(button, window);
                    var rows = line.TextLayout.TextLines;
                    double drawn = rows.Select(l => l.Start + l.Width).DefaultIfEmpty(0).Max();
                    double lastEnd = rows.Count > 0 ? rows[^1].Start + rows[^1].Width : 0;
                    if (at.Left < panel.Left - 0.5 || at.Right > panel.Right + 0.5)
                    {
                        failed.Add($"{width:0}, {screen}: {id} spans {at.Left:0}-{at.Right:0}, its panel {panel.Left:0}-{panel.Right:0}");
                    }

                    if (text.X + drawn > at.Right + 0.5 || info.Right > at.Right + 0.5 || info.Left < text.X + lastEnd - 0.5)
                    {
                        failed.Add($"{width:0}, {screen}: {id} draws its line to {text.X + drawn:0} and its button at {info.Left:0}-{info.Right:0}, in a box ending at {at.Right:0}");
                    }

                    if (width >= 1080 && rows.Count != 1)
                    {
                        failed.Add($"{width:0}, {screen}: the line of {id} takes {rows.Count} rows");
                    }
                }
            });
        }

        string[] missing = ScreenHelpNoteIds.Where(id => !found.Contains(id)).ToArray();
        string[] unlisted = found.Where(id => !ScreenHelpNoteIds.Contains(id)).ToArray();
        if (missing.Length > 0)
        {
            failed.Add("not on any screen: " + string.Join(", ", missing));
        }

        if (unlisted.Length > 0)
        {
            failed.Add("not in the list of this check: " + string.Join(", ", unlisted));
        }

        Expect(failed.Count == 0 && measured > 0,
            $"Help notes outside Settings ok: the {ScreenHelpNoteIds.Length} listed notes are on their screens, each with one short line, a longer explanation as the help text of a button named after its subject and an id of its own, and they stay inside their panels at 900 and 1080 px ({measured} placements, one row at 1080 px).",
            "Help notes outside Settings: " + string.Join("; ", failed.Distinct().Take(20)) + (measured == 0 ? " (nothing measured)" : string.Empty));
    }

    /// <summary>Checks that Esc on an explanation that is open in the Manage sheet closes the explanation and leaves the
    /// sheet open, for the flyout a click opens and for the tooltip that keyboard focus shows, and that the next Esc
    /// closes the sheet as before.</summary>
    private static void CheckEscClosesANoteBeforeItsSheet()
    {
        var failed = new List<string>();
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        try
        {
            vm.OpenManageCommand.Execute(null);
            Settle();
            HelpNote? note = window.GetVisualDescendants().OfType<HelpNote>()
                .FirstOrDefault(n => Avalonia.Automation.AutomationProperties.GetAutomationId(n.InfoButton) == "Manage.Node.Info");
            if (note is null)
            {
                Expect(false, string.Empty, "Help note in Manage: the note of the node is missing");
                return;
            }

            ClickAt(window, note.InfoButton);
            if (!note.IsDetailOpen)
            {
                failed.Add("a click did not show the explanation");
            }

            Press(window, PhysicalKey.Escape);
            if (note.IsDetailOpen || !vm.ShowManage)
            {
                failed.Add($"Esc on the flyout: explanation open={note.IsDetailOpen}, Manage open={vm.ShowManage}");
            }

            if (!vm.ShowManage)
            {
                vm.OpenManageCommand.Execute(null);
                Settle();
            }

            FindIn<Button>(window, "Manage.Close")?.Focus(); // away from the i, so that focus arrives on it by keyboard
            Settle();
            note.InfoButton.Focus(NavigationMethod.Tab);
            Settle();
            bool tipShown = ToolTip.GetIsOpen(note.InfoButton);
            Press(window, PhysicalKey.Escape);
            if (!tipShown || ToolTip.GetIsOpen(note.InfoButton) || !vm.ShowManage)
            {
                failed.Add($"Esc on the tooltip: shown by focus={tipShown}, still open={ToolTip.GetIsOpen(note.InfoButton)}, Manage open={vm.ShowManage}");
            }

            Press(window, PhysicalKey.Escape);
            if (vm.ShowManage)
            {
                failed.Add("with no explanation open, Esc left Manage open");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Help note in Manage ok: Esc closes an open explanation (flyout or tooltip) and leaves the sheet open, and the next Esc closes the sheet.",
            "Help note in Manage: " + string.Join("; ", failed));
    }

    /// <summary>Checks that in a row with a button and a note, Tab goes from the button to the "i" of the note, so the
    /// control is reached first.</summary>
    private static void CheckControlsComeBeforeTheirNote()
    {
        var failed = new List<string>();

        void Row(Window window, string controlId, string infoId)
        {
            Control? control = FindIn<Control>(window, controlId);
            Button? info = FindIn<Button>(window, infoId);
            if (control is not { IsEffectivelyVisible: true, IsEffectivelyEnabled: true } || info is not { IsEffectivelyVisible: true })
            {
                failed.Add($"{controlId} or {infoId} is not on screen");
                return;
            }

            control.Focus(NavigationMethod.Tab);
            Settle();
            Press(window, PhysicalKey.Tab);
            IInputElement? focused = window.FocusManager?.GetFocusedElement();
            if (!ReferenceEquals(focused, info))
            {
                failed.Add($"Tab from {controlId} reached {Describe(focused)}");
            }

            Press(window, PhysicalKey.Escape); // the tooltip that keyboard focus opened
        }

        Window w = ShowContent(new AddWalletView { DataContext = AddWalletNew() });
        try
        {
            Row(w, "Secure.AddWalletEntry", "Secure.AddWalletEntry.Info");
        }
        finally
        {
            w.Close();
        }

        var vm = (WalletViewModel)WalletTools();
        vm.ToolsSection = 3;
        w = ShowWallet(vm);
        try
        {
            SelectTab(w, 0);
            Settle();
            FindIn<Control>(w, "Receive.NewSubaddress")?.BringIntoView();
            Settle();
            Row(w, "Receive.NewSubaddress", "Receive.Addresses.Info");
            SelectTab(w, 3);
            Settle();
            Row(w, "Contacts.New", "Contacts.Header.Info");
            SelectTab(w, 4);
            Settle();
            Row(w, "Tools.RescanSpent", "Tools.RescanSpent.Info");
        }
        finally
        {
            w.Close();
        }

        Expect(failed.Count == 0,
            "Help note rows ok: Tab reaches the button of a row before the i of its note (Add a wallet, Receive, Contacts, Tools).",
            "Help note rows: " + string.Join("; ", failed));
    }
}
