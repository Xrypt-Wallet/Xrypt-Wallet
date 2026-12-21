using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views;

/// <summary>The review of an offline payment (see <see cref="OfflineSheetViewModel"/>). It behaves like the send
/// confirmation: the focus lands on the heading, Esc cancels, and the button holds again when it moves.</summary>
public partial class OfflineSheet : UserControl
{
    private readonly SheetFocus _focus = new();
    private bool _open;
    private Point? _confirmPlace;

    public OfflineSheet()
    {
        InitializeComponent();
        AddHandler(KeyDownEvent, OnKeyDown, RoutingStrategies.Tunnel);
        ConfirmButton.LayoutUpdated += (_, _) => NoteConfirmPlace();
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        bool shown = DataContext is OfflineSheetViewModel;
        Scrim.IsVisible = shown;
        _confirmPlace = null;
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
            Dispatcher.UIThread.Post(() => HeadingText.Focus(NavigationMethod.Unspecified), DispatcherPriority.Loaded);
        }
        else
        {
            _focus.Closed(Scrim);
        }
    }

    /// <summary>A callout closed above the button moves it under the pointer, where a second click would land on it.</summary>
    private void NoteConfirmPlace()
    {
        if (DataContext is not OfflineSheetViewModel vm || !ConfirmButton.IsEffectivelyVisible)
        {
            _confirmPlace = null;
            return;
        }

        double x = 0, y = 0;
        for (Visual? v = ConfirmButton; v is not null; v = v.GetVisualParent())
        {
            x += v.Bounds.X;
            y += v.Bounds.Y;
        }

        if (_confirmPlace is { } before && (Math.Abs(before.X - x) > 0.5 || Math.Abs(before.Y - y) > 0.5))
        {
            vm.ConfirmMoved();
        }

        _confirmPlace = new Point(x, y);
    }

    private void OnKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && e.KeyModifiers == KeyModifiers.None && DataContext is OfflineSheetViewModel vm)
        {
            vm.CloseCommand.Execute(null);
            e.Handled = true;
        }
    }
}
