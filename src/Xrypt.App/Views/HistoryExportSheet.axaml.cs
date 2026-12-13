using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views;

/// <summary>The sheet before the save dialog of Export CSV (see <see cref="HistoryExportSheetViewModel"/>). It shows while
/// its DataContext is a view model, plays the entrance of the other sheets, takes the keyboard focus onto the first choice
/// and gives it back where it was, and closes on Esc like Cancel.</summary>
public partial class HistoryExportSheet : UserControl
{
    private readonly SheetFocus _focus = new();
    private bool _open;

    public HistoryExportSheet()
    {
        InitializeComponent();
        AddHandler(KeyDownEvent, OnKeyDown, RoutingStrategies.Tunnel);
    }

    protected override void OnDataContextChanged(System.EventArgs e)
    {
        base.OnDataContextChanged(e);
        bool shown = DataContext is HistoryExportSheetViewModel;
        Scrim.IsVisible = shown;
        if (shown == _open)
        {
            return;
        }

        _open = shown;
        if (shown)
        {
            _ = Motion.FadeInAsync(Scrim, 180);
            _ = Motion.RiseInAsync(Sheet, distance: 16, milliseconds: 300);
            _focus.Opening(Scrim);
            Dispatcher.UIThread.Post(() => AllRows.Focus(NavigationMethod.Unspecified), DispatcherPriority.Loaded);
        }
        else
        {
            _focus.Closed(Scrim);
        }
    }

    private void OnKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && e.KeyModifiers == KeyModifiers.None && DataContext is HistoryExportSheetViewModel vm)
        {
            vm.CloseCommand.Execute(null);
            e.Handled = true;
        }
    }
}
