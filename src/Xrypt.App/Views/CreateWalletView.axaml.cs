using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views;

public partial class CreateWalletView : UserControl
{
    private CreateWalletViewModel? _vm;
    private readonly SheetFocus _verifyFocus = new();
    private readonly SheetFocus _addressFocus = new();

    public CreateWalletView()
    {
        InitializeComponent();

        // Esc closes the open sheet like its Cancel button and never confirms anything.
        AddHandler(KeyDownEvent, OnSheetKeyDown, RoutingStrategies.Tunnel);
    }

    private void OnSheetKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key != Key.Escape || e.KeyModifiers != KeyModifiers.None || _vm is null)
        {
            return;
        }

        System.Windows.Input.ICommand? close = _vm.ShowAddressConfirm ? _vm.CancelAddressConfirmCommand
            : _vm.ShowVerifyOverlay ? _vm.CloseVerifyCommand
            : null;
        if (close is not null && close.CanExecute(null))
        {
            close.Execute(null);
            e.Handled = true;
        }
    }

    protected override void OnDataContextChanged(System.EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_vm is not null)
        {
            _vm.PropertyChanged -= OnViewModelChanged;
        }

        _vm = DataContext as CreateWalletViewModel;
        if (_vm is not null)
        {
            // Gives the view model access to the platform save dialog without a hard dependency on
            // the view.
            _vm.SaveBackupHandler = SaveBackupAsync;
            _vm.Backups.PickWriter = name => PickedFile.PickEncryptedWriterAsync(this, name);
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
        switch (e.PropertyName)
        {
            case nameof(CreateWalletViewModel.RealSeedGenerated) when _vm?.RealSeedGenerated == true:
                _ = Motion.RiseInAsync(SeedPanel, distance: 10, milliseconds: 360); // the 25 words arrive
                break;
            case nameof(CreateWalletViewModel.ShowVerifyOverlay) when _vm?.ShowVerifyOverlay == true:
                _ = Motion.FadeInAsync(VerifyScrim, 180);
                _ = Motion.RiseInAsync(VerifySheet, distance: 16, milliseconds: 300);

                // Keyboard focus moves onto the sheet (its first field), where Tab then cycles, instead of staying on
                // the form behind the scrim, and goes back where it was when the sheet closes.
                _verifyFocus.Opening(VerifyScrim);
                Avalonia.Threading.Dispatcher.UIThread.Post(
                    () => VerifyFirstInput.Focus(NavigationMethod.Unspecified), Avalonia.Threading.DispatcherPriority.Loaded);
                break;
            case nameof(CreateWalletViewModel.ShowVerifyOverlay):
                _verifyFocus.Closed(VerifyScrim);
                break;
            case nameof(CreateWalletViewModel.ShowAddressConfirm) when _vm?.ShowAddressConfirm == true:
                _ = Motion.FadeInAsync(AddressScrim, 180);
                _ = Motion.RiseInAsync(AddressSheet, distance: 16, milliseconds: 300);

                // Focus starts on the answer that confirms nothing, where a stray Enter should
                // land.
                _addressFocus.Opening(AddressScrim);
                Avalonia.Threading.Dispatcher.UIThread.Post(
                    () => AddressNo.Focus(NavigationMethod.Unspecified), Avalonia.Threading.DispatcherPriority.Loaded);
                break;
            case nameof(CreateWalletViewModel.ShowAddressConfirm):
                _addressFocus.Closed(AddressScrim);
                break;
            case nameof(CreateWalletViewModel.Error) when _vm is { Error.Length: > 0 }:
                // The single error callout is at the end of the form and often scrolled past (a seed that could
                // not be created is reported there too), so it is scrolled into view once laid out.
                Avalonia.Threading.Dispatcher.UIThread.Post(
                    () => CreateErrorCallout.BringIntoView(), Avalonia.Threading.DispatcherPriority.Loaded);
                break;
        }
    }

    private Task<bool> SaveBackupAsync(Func<string?> contents, string suggestedName) =>
        PickedFile.SaveSeedBackupAsync(this, contents, suggestedName, _vm is { } vm ? vm.Backups.AskAsync : null);
}
