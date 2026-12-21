using System.Text;
using Avalonia.Controls;
using Avalonia.Platform.Storage;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Rpc;

namespace Xrypt.App.Views;

/// <summary>Asks where to save or open an offline signing file, for the wallet <paramref name="vm"/> that
/// <paramref name="view"/> shows. A dialog that outlives that wallet writes and returns nothing.</summary>
internal sealed class OfflineFilePicker(WalletView view, WalletViewModel vm) : IOfflineFiles
{
    private static readonly FilePickerFileType TextFile = new("Text file") { Patterns = ["*.txt"] };

    public async Task<bool> SaveAsync(string suggestedName, string text)
    {
        while (TopLevel.GetTopLevel(view)?.StorageProvider is { } storage)
        {
            IStorageFile? file = await storage.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "Save the file",
                SuggestedFileName = suggestedName,
                DefaultExtension = "txt",
                FileTypeChoices = [TextFile],
            });
            if (file is null || !view.ShowsWallet(vm))
            {
                return false;
            }

            SyncChoice choice = file.TryGetLocalPath() is { } path
                ? await PickedFile.AskIfSyncedAsync(path, folder => vm.HistorySync.AskAsync(folder, isSeedBackup: false, "this file"))
                : SyncChoice.SaveHere;
            if (!view.ShowsWallet(vm))
            {
                return false; // the question was open while the wallet left the screen
            }

            if (choice == SyncChoice.SaveHere)
            {
                await PickedFile.WriteTextAsync(file, text);
                return true;
            }
        }

        return false;
    }

    public async Task<string?> OpenAsync(string title)
    {
        if (TopLevel.GetTopLevel(view)?.StorageProvider is not { } storage)
        {
            return null;
        }

        IReadOnlyList<IStorageFile> files = await storage.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
            FileTypeFilter = [TextFile, FilePickerFileTypes.All],
        });
        if (files.Count == 0 || !view.ShowsWallet(vm))
        {
            return null;
        }

        string text;
        if (files[0].TryGetLocalPath() is { } path)
        {
            text = await Task.Run(() => OfflineFile.ReadText(path));
        }
        else
        {
            await using Stream stream = await files[0].OpenReadAsync();
            text = await ReadBoundedAsync(stream);
        }

        return view.ShowsWallet(vm) ? text : null;
    }

    /// <summary>Reads at most one byte more than a file may have. The engine refuses a text that long.</summary>
    internal static async Task<string> ReadBoundedAsync(Stream stream)
    {
        using var kept = new MemoryStream();
        var buffer = new byte[81920];
        int read;
        while (kept.Length <= OfflineFile.MaxFileBytes && (read = await stream.ReadAsync(buffer)) > 0)
        {
            kept.Write(buffer, 0, (int)Math.Min(read, OfflineFile.MaxFileBytes + 1 - kept.Length));
        }

        return Encoding.Latin1.GetString(kept.GetBuffer(), 0, (int)kept.Length); // the file is ASCII, so other bytes are refused as damage
    }
}
