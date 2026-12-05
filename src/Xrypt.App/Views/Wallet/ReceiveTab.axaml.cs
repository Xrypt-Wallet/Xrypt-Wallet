using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views.Wallet;

public partial class ReceiveTab : UserControl
{
    private WalletViewModel? _vm;

    public ReceiveTab() => InitializeComponent();

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        Follow(VisualRoot is null ? null : DataContext as WalletViewModel);
    }

    // Subscribed only while on screen, as in SendTab, so a tab that is gone (Settings opened, the wallet locked) neither
    // grows the handler list of the view model nor keeps this view alive through it.
    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Follow(DataContext as WalletViewModel);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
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
            _vm.AddressRevealed -= OnAddressRevealed;
        }

        _vm = vm;
        if (_vm is not null)
        {
            _vm.AddressRevealed += OnAddressRevealed;
        }
    }

    /// <summary>Scrolls a newly appended subaddress row into view once it is laid out, both within the list (a long
    /// list scrolls itself and draws only the visible rows) and on the page. Showing the QR code of an existing address
    /// does not scroll.</summary>
    private void OnAddressRevealed(AddressRow row) =>
        Dispatcher.UIThread.Post(() =>
        {
            int index = _vm?.Addresses.IndexOf(row) ?? -1;
            if (index >= 0)
            {
                AddressList.ScrollIntoView(index);
            }

            Dispatcher.UIThread.Post(BringRowIntoView, DispatcherPriority.Loaded);

            void BringRowIntoView()
            {
                if (AddressList.ContainerFromItem(row) is not { } container)
                {
                    return;
                }

                container.BringIntoView();
                if (container.TranslatePoint(default, AddressList) is { } at)
                {
                    AddressList.BringIntoView(new Rect(at, container.Bounds.Size)); // the page, beyond the scrolling of the list itself
                }
            }
        }, DispatcherPriority.Loaded);
}
