using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views;

public partial class DestroyConfirmView : UserControl
{
    private DestroyConfirmViewModel? _vm;
    private readonly SheetFocus _sheetFocus = new();

    public DestroyConfirmView()
    {
        InitializeComponent();

        // Esc answers Cancel, like the close button.
        AddHandler(KeyDownEvent, OnDialogKeyDown, RoutingStrategies.Tunnel);
    }

    private void OnDialogKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && e.KeyModifiers == KeyModifiers.None && _vm is { IsOpen: true } vm)
        {
            vm.CancelCommand.Execute(null);
            e.Handled = true;
        }
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_vm is not null)
        {
            _vm.PropertyChanged -= OnViewModelChanged;
        }

        _vm = DataContext as DestroyConfirmViewModel;
        if (_vm is not null)
        {
            _vm.PropertyChanged += OnViewModelChanged;
        }
    }

    protected override void OnDetachedFromVisualTree(Avalonia.VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        if (_vm is not null)
        {
            _vm.PropertyChanged -= OnViewModelChanged;
            _vm = null;
        }
    }

    private void OnViewModelChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(DestroyConfirmViewModel.IsOpen) && _vm?.IsOpen == true)
        {
            _ = Motion.FadeInAsync(Scrim, 180);
            _ = Motion.RiseInAsync(Sheet, distance: 16, milliseconds: 300);

            // Focus starts on the answer that destroys nothing, where a stray Enter should land. Where it was is noted, and
            // it goes back there when the question closes.
            _sheetFocus.Opening(this);
            Avalonia.Threading.Dispatcher.UIThread.Post(
                () => CancelButton.Focus(NavigationMethod.Unspecified), Avalonia.Threading.DispatcherPriority.Loaded);
        }
        else if (e.PropertyName == nameof(DestroyConfirmViewModel.IsOpen))
        {
            _sheetFocus.Closed(this);
        }
    }
}
