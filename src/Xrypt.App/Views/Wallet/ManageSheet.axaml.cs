using System;
using System.ComponentModel;
using Avalonia.Controls;
using Avalonia.Threading;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views.Wallet;

public partial class ManageSheet : UserControl
{
    private WalletViewModel? _vm;

    public ManageSheet() => InitializeComponent();

    /// <summary>Moves the keyboard focus onto the sheet (its Close button) as it opens, away from the screen under the
    /// scrim.</summary>
    internal void FocusClose() => CloseButton.Focus(Avalonia.Input.NavigationMethod.Unspecified);

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_vm is not null)
        {
            _vm.PropertyChanged -= OnViewModelChanged;
        }

        _vm = DataContext as WalletViewModel;
        if (_vm is not null)
        {
            _vm.PropertyChanged += OnViewModelChanged;
        }
    }

    protected override void OnAttachedToVisualTree(Avalonia.VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        if (_vm is null && DataContext is WalletViewModel vm)
        {
            _vm = vm;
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

    /// <summary>Scrolls the single notice of the sheet, which sits below its header, into view each time it
    /// is shown, because in a short window a wrong password in Backup or Removal would otherwise change
    /// nothing visible.</summary>
    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(WalletViewModel.ManageNotice) && _vm is { ManageNotice.Length: > 0 })
        {
            Dispatcher.UIThread.Post(() => ManageNoticeCallout.BringIntoView(), DispatcherPriority.Loaded);
        }
    }
}
