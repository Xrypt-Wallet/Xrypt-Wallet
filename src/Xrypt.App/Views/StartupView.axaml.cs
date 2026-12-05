using Avalonia.Controls;
using Avalonia.Platform.Storage;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views;

public partial class StartupView : UserControl
{
    public StartupView() => InitializeComponent();

    protected override void OnDataContextChanged(System.EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (DataContext is StartupViewModel vm)
        {
            vm.BrowseHandler = BrowseForBinaryAsync;
        }
    }

    private async Task<string?> BrowseForBinaryAsync()
    {
        TopLevel? top = TopLevel.GetTopLevel(this);
        if (top is null)
        {
            return null;
        }

        IReadOnlyList<IStorageFile> files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Pick monero-wallet-rpc",
            AllowMultiple = false,
        });

        return files.Count > 0 ? files[0].TryGetLocalPath() : null; // null for a file not on this computer
    }
}
