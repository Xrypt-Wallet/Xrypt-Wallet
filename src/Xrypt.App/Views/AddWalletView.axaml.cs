using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views;

public partial class AddWalletView : UserControl
{
    private AddWalletViewModel? _vm;
    private readonly SheetFocus _verifyFocus = new();
    private readonly SheetFocus _confirmFocus = new();

    public AddWalletView()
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

        System.Windows.Input.ICommand? close = _vm.ShowConfirm ? _vm.CancelConfirmCommand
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

        _vm = DataContext as AddWalletViewModel;
        if (_vm is not null)
        {
            _vm.SaveBackupHandler = (contents, name) => PickedFile.SaveSeedBackupAsync(this, contents, name, _vm is { } vm ? vm.Backups.AskAsync : null);
            _vm.Backups.PickWriter = name => PickedFile.PickEncryptedWriterAsync(this, name);
            _vm.PickBackupHandler = PickBackupAsync;
            _vm.PropertyChanged += OnViewModelChanged;
        }
    }

    private async System.Threading.Tasks.Task<(string Name, byte[] Bytes)?> PickBackupAsync()
    {
        Avalonia.Platform.Storage.IStorageFile? file = null;
        byte[]? bytes = await PickedFile.PickEncryptedBackupAsync(this, f => file = f);
        return bytes is null ? null : (file?.Name ?? string.Empty, bytes);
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
            case nameof(AddWalletViewModel.ShowVerifyOverlay) when _vm?.ShowVerifyOverlay == true:
                _ = Motion.FadeInAsync(VerifyScrim, 180);
                _ = Motion.RiseInAsync(VerifySheet, distance: 16, milliseconds: 300);

                // Keyboard focus moves onto the sheet (its first field), where Tab then cycles, instead of staying on
                // the form behind the scrim, and goes back where it was when the sheet closes.
                _verifyFocus.Opening(VerifyScrim);
                Avalonia.Threading.Dispatcher.UIThread.Post(
                    () => VerifyFirstInput.Focus(NavigationMethod.Unspecified), Avalonia.Threading.DispatcherPriority.Loaded);
                break;
            case nameof(AddWalletViewModel.ShowVerifyOverlay):
                _verifyFocus.Closed(VerifyScrim);
                break;
            case nameof(AddWalletViewModel.ShowConfirm) when _vm?.ShowConfirm == true:
                _ = Motion.FadeInAsync(ConfirmScrim, 180);
                _ = Motion.RiseInAsync(ConfirmSheet, distance: 16, milliseconds: 300);

                // Focus starts on the answer that confirms nothing, where a stray Enter should
                // land.
                _confirmFocus.Opening(ConfirmScrim);
                Avalonia.Threading.Dispatcher.UIThread.Post(
                    () => ConfirmNo.Focus(NavigationMethod.Unspecified), Avalonia.Threading.DispatcherPriority.Loaded);
                break;
            case nameof(AddWalletViewModel.ShowConfirm):
                _confirmFocus.Closed(ConfirmScrim);
                break;
            case nameof(AddWalletViewModel.Error) when _vm is { Error.Length: > 0 }:
                // The error callout is at the end of the form and often scrolled past, so it is scrolled into view
                // once laid out.
                Avalonia.Threading.Dispatcher.UIThread.Post(
                    () => AddWalletErrorCallout.BringIntoView(), Avalonia.Threading.DispatcherPriority.Loaded);
                break;
        }
    }
}
