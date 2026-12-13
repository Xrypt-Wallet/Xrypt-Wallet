using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the note under a node field that holds a plain http address: closable, shown for an http address on another
/// computer only, back after the address has left plain http and returned, in Manage, Settings, Create wallet and Add
/// wallet.</summary>
internal static partial class Program
{
    private const string ProtectionOnion = "http://stagenetexampleonionaddressabcdefghijklmnopqrstuvwxyz234567.onion:38081";

    private static void CheckPlainHttpNoteScreens()
    {
        var failed = new List<string>();
        CheckPlainHttpNote(failed);
        Expect(failed.Count == 0,
            "Plain http note ok: a plain http address on another computer gets a closable note under the field of Manage, Settings, Create wallet and Add wallet, an .onion, https or local address gets none, and a closed note stays closed until the address has left plain http.",
            "Plain http note: " + string.Join("; ", failed));
    }

    /// <summary>A plain http address on another computer gets a closable note under the field of Manage, Settings, Create and
    /// Add wallet; an .onion, https or local address gets none; a closed note stays closed while the address stays plain http.</summary>
    private static void CheckPlainHttpNote(List<string> failed)
    {
        (WalletViewModel vm, _, _, _, _) = NodeWalletOn(NodeLocal);
        Window window = ShowWallet(vm);
        try
        {
            vm.OpenManageCommand.Execute(null);
            Settle();
            Border? Note() => FindIn<Border>(window, "Manage.PlainHttpNote");
            bool localQuiet = !vm.ShowPlainHttpNote && Note() is { IsEffectivelyVisible: false };
            vm.NodeAddress = NodeStart;
            Settle();
            bool shown = vm.ShowPlainHttpNote && Note() is { IsEffectivelyVisible: true } note && note.GetVisualDescendants().OfType<TextBlock>()
                .Any(t => t.Text == NodeProtectionView.PlainHttpNote);
            Button? close = Note() is { } n ? CloseButtons.CloseButtonOf(n) : null;
            close?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Settle();
            bool closed = Note() is { IsEffectivelyVisible: false };
            vm.NodeAddress = NodeStart.Replace("38081", "38082", StringComparison.Ordinal);
            Settle();
            bool staysClosed = Note() is { IsEffectivelyVisible: false };
            vm.NodeAddress = ProtectionOnion;
            Settle();
            bool onionQuiet = !vm.ShowPlainHttpNote && Note() is { IsEffectivelyVisible: false };
            vm.NodeAddress = TofuNode;
            Settle();
            bool httpsQuiet = !vm.ShowPlainHttpNote;
            vm.NodeAddress = NodeStart;
            Settle();
            bool returns = Note() is { IsEffectivelyVisible: true };
            if (!localQuiet || !shown || close is null || !closed || !staysClosed || !onionQuiet || !httpsQuiet || !returns)
            {
                failed.Add($"Manage note: local quiet={localQuiet}, plain shows={shown}, has a close button={close is not null}, closes={closed}, stays closed={staysClosed}, " +
                           $".onion quiet={onionQuiet}, https quiet={httpsQuiet}, returns after a quiet address={returns}");
            }
        }
        finally
        {
            window.Close();
        }

        // The other three fields.
        var settings = new SettingsViewModel();
        settings.DefaultDaemonAddress = NodeStart;
        bool settingsShows = settings.ShowPlainHttpNote;
        settings.DefaultDaemonAddress = CakeHttps;
        bool settingsQuiet = !settings.ShowPlainHttpNote;
        var create = new CreateWalletViewModel { DaemonAddress = NodeStart };
        bool createShows = create.ShowPlainHttpNote;
        create.DaemonAddress = NodeLocal;
        bool createQuiet = !create.ShowPlainHttpNote;
        var add = new AddWalletViewModel(ProfileViewModel.ForPreview(SampleProfile())) { DaemonAddress = NodeStart };
        bool addShows = add.ShowPlainHttpNote;
        add.DaemonAddress = ProtectionOnion;
        bool addQuiet = !add.ShowPlainHttpNote;
        if (!settingsShows || !settingsQuiet || !createShows || !createQuiet || !addShows || !addQuiet)
        {
            failed.Add($"notes of the other fields: Settings {settingsShows}/{settingsQuiet}, Create {createShows}/{createQuiet}, Add wallet {addShows}/{addQuiet}");
        }
    }
}
