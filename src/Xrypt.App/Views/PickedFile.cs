using System.IO;
using System.Threading.Tasks;
using Avalonia.Platform.Storage;
using Xrypt.Engine.Files;

namespace Xrypt.App.Views;

/// <summary>Writes text to a file the user chose in a save dialog, readable only by the owner (0600) where
/// possible.</summary>
internal static class PickedFile
{
    /// <summary>Saves a seed backup (.txt) where the user chooses, from the window of <paramref name="owner"/>.
    /// Returns false when the dialog was canceled or there is no window.</summary>
    public static async Task<bool> SaveSeedBackupAsync(Avalonia.Visual owner, string contents, string suggestedName)
    {
        if (Avalonia.Controls.TopLevel.GetTopLevel(owner) is not { } top)
        {
            return false;
        }

        IStorageFile? file = await top.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            SuggestedFileName = suggestedName,
            DefaultExtension = "txt",
            FileTypeChoices = new[]
            {
                new FilePickerFileType("Text file") { Patterns = new[] { "*.txt" } },
            },
        });

        if (file is null)
        {
            return false;
        }

        await WriteTextAsync(file, contents);
        return true;
    }

    public static async Task WriteTextAsync(IStorageFile file, string contents)
    {
        // With a local path the app creates the file with mode 0600 itself. The dialog stream
        // follows the umask, commonly 0644 and readable by every account on the machine, which is
        // wrong for a plaintext seed backup and unnecessary for a transaction history.
        if (file.TryGetLocalPath() is { } path)
        {
            await Task.Run(() => RestrictedFiles.WriteAllText(path, contents));
            return;
        }

        await using Stream stream = await file.OpenWriteAsync();
        await using var writer = new StreamWriter(stream);
        await writer.WriteAsync(contents);
    }
}
