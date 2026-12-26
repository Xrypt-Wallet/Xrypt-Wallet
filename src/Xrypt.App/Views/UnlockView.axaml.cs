using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views;

public partial class UnlockView : UserControl
{
    private UnlockViewModel? _vm;

    public UnlockView() => InitializeComponent();

    /// <summary>Gives the password box the focus when the screen opens, because typing is the only task
    /// here.</summary>
    protected override void OnLoaded(Avalonia.Interactivity.RoutedEventArgs e)
    {
        base.OnLoaded(e);
        PasswordBox.Focus();
    }

    protected override void OnDataContextChanged(System.EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_vm is not null)
        {
            _vm.PropertyChanged -= OnViewModelChanged;
        }

        _vm = DataContext as UnlockViewModel;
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

    // A wrong password shakes the card. Only failures move, so a duress unlock and a real one look
    // and behave identically.
    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(UnlockViewModel.Error) && !string.IsNullOrEmpty(_vm?.Error))
        {
            _ = Motion.ShakeAsync(LoginCard);
        }
        else if ((e.PropertyName == nameof(UnlockViewModel.IsWaiting) && _vm is { IsWaiting: false })
                 || (e.PropertyName == nameof(UnlockViewModel.Busy) && _vm is { Busy: false, Error.Length: > 0 }))
        {
            // The wait after wrong passwords, or the check of a refused one, has ended, so the field is enabled again (once
            // its binding has run) and takes the typing. After a right one the screen is on its way out and takes nothing.
            Dispatcher.UIThread.Post(() => PasswordBox.Focus(), DispatcherPriority.Background);
        }
    }
}
