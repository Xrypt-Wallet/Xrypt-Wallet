using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views;

public partial class SecureWalletView : UserControl
{
    private SecureWalletViewModel? _vm;
    private readonly SheetFocus _sheetFocus = new();

    public SecureWalletView()
    {
        InitializeComponent();

        // Esc closes the sheet like its No, back button and never opens anything.
        AddHandler(KeyDownEvent, OnSheetKeyDown, RoutingStrategies.Tunnel);
    }

    private void OnSheetKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && e.KeyModifiers == KeyModifiers.None && _vm is { ShowConfirm: true } vm && vm.CancelConfirmCommand.CanExecute(null))
        {
            vm.CancelConfirmCommand.Execute(null);
            e.Handled = true;
        }
    }

    /// <summary>Picks the folder for the wallet files through the system folder dialog, which opens wherever it
    /// chooses (nothing here remembers the last folder); only a folder on this computer is accepted.</summary>
    private async void OnChooseFolder(object? sender, RoutedEventArgs e)
    {
        if (_vm is not { } vm || TopLevel.GetTopLevel(this)?.StorageProvider is not { CanPickFolder: true } storage)
        {
            return;
        }

        try
        {
            IReadOnlyList<IStorageFolder> folders = await storage.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                Title = "Folder for the files of the secure wallet",
                AllowMultiple = false,
            });
            if (folders.Count == 0)
            {
                return;
            }

            if (folders[0].TryGetLocalPath() is { Length: > 0 } path)
            {
                vm.KeepFolder = path;
            }
            else
            {
                vm.FolderNotLocal();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            vm.FolderNotLocal();
        }
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_vm is not null)
        {
            _vm.PropertyChanged -= OnViewModelChanged;
        }

        _vm = DataContext as SecureWalletViewModel;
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
        switch (e.PropertyName)
        {
            case nameof(SecureWalletViewModel.ShowConfirm) when _vm?.ShowConfirm == true:
                _ = Motion.FadeInAsync(ConfirmScrim, 180);
                _ = Motion.RiseInAsync(ConfirmSheet, distance: 16, milliseconds: 300);

                // Focus starts on the answer that opens nothing, where a stray Enter should land. Where it was is noted, and
                // it goes back there when the sheet closes.
                _sheetFocus.Opening(ConfirmScrim);
                Avalonia.Threading.Dispatcher.UIThread.Post(
                    () => ConfirmNo.Focus(NavigationMethod.Unspecified), Avalonia.Threading.DispatcherPriority.Loaded);
                break;
            case nameof(SecureWalletViewModel.ShowConfirm):
                _sheetFocus.Closed(ConfirmScrim);
                break;
            case nameof(SecureWalletViewModel.Error) when _vm is { Error.Length: > 0 }:
                Avalonia.Threading.Dispatcher.UIThread.Post(
                    () => SecureErrorCallout.BringIntoView(), Avalonia.Threading.DispatcherPriority.Loaded);
                break;
        }
    }
}
