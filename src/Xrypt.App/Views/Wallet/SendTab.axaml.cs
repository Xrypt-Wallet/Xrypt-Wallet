using System;
using System.ComponentModel;
using Avalonia.Controls;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views.Wallet;

public partial class SendTab : UserControl
{
    private WalletViewModel? _vm;

    public SendTab() => InitializeComponent();

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        Follow(VisualRoot is null ? null : DataContext as WalletViewModel);
    }

    // Subscribed only while on screen, so a tab that is gone (Settings opened, the wallet locked) neither grows
    // the handler list of the view model nor keeps this view alive through it.
    protected override void OnAttachedToVisualTree(Avalonia.VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Follow(DataContext as WalletViewModel);
    }

    protected override void OnDetachedFromVisualTree(Avalonia.VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        Follow(null);
    }

    private void Follow(WalletViewModel? vm)
    {
        if (ReferenceEquals(_vm, vm))
        {
            return;
        }

        if (_vm is not null)
        {
            _vm.PropertyChanged -= OnViewModelChanged;
        }

        _vm = vm;
        if (_vm is not null)
        {
            _vm.PropertyChanged += OnViewModelChanged;
        }
    }

    /// <summary>Plays the entrance of the send outcome, because that is where the eye should
    /// go.</summary>
    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(WalletViewModel.SendResult) && _vm is { SendResult.Length: > 0 })
        {
            _ = Motion.PopInAsync(SendOutcomeCard);

            // In a short window the card lands below the fold, and a Review that seems to do nothing
            // gets pressed again, so it is scrolled into view once laid out.
            Avalonia.Threading.Dispatcher.UIThread.Post(
                () => SendOutcomeCard.BringIntoView(), Avalonia.Threading.DispatcherPriority.Loaded);
        }
    }
}
