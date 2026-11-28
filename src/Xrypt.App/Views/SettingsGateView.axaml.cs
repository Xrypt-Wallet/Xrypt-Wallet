using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views;

public partial class SettingsGateView : UserControl
{
    private SettingsGateViewModel? _vm;

    public SettingsGateView() => InitializeComponent();

    /// <summary>Gives the password box the focus, because typing is the only task here.</summary>
    protected override void OnLoaded(Avalonia.Interactivity.RoutedEventArgs e)
    {
        base.OnLoaded(e);
        PasswordBox.Focus();
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_vm is not null)
        {
            _vm.PropertyChanged -= OnViewModelChanged;
        }

        _vm = DataContext as SettingsGateViewModel;
        if (_vm is not null)
        {
            _vm.PropertyChanged += OnViewModelChanged;
        }
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        if (_vm is not null)
        {
            _vm.PropertyChanged -= OnViewModelChanged;
            _vm = null;
        }
    }

    // The capsule shakes on a wrong password, the same way the unlock screen does.
    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(SettingsGateViewModel.Error) && !string.IsNullOrEmpty(_vm?.Error))
        {
            _ = Motion.ShakeAsync(GateCard);
        }
        else if (e.PropertyName == nameof(SettingsGateViewModel.IsWaiting) && _vm is { IsWaiting: false })
        {
            // The wait after wrong passwords has ended, so the field is enabled again (once its binding has run) and
            // takes the typing.
            Dispatcher.UIThread.Post(() => PasswordBox.Focus(), DispatcherPriority.Background);
        }
    }
}
