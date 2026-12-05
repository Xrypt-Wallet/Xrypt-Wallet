using System.IO;
using System.Threading.Tasks;
using Avalonia.Platform.Storage;
using Xrypt.Engine.Files;

namespace Xrypt.App.Views;

/// <summary>Writes text to a file the user chose in a save dialog, readable only by the owner (0600) where
/// possible. A seed backup is written only where that is established.</summary>
internal static class PickedFile
{
    /// <summary>Saves a seed backup (.txt) where the user chooses, from the window of <paramref name="owner"/>.
    /// Returns false when the dialog was canceled or there is no window, and when <paramref name="contents"/>, read
    /// once the place is chosen, is null because the screen was left meanwhile. Throws <see cref="NotPrivateException"/>,
    /// with nothing written, when other accounts could read the file there.</summary>
    public static async Task<bool> SaveSeedBackupAsync(Avalonia.Visual owner, Func<string?> contents, string suggestedName)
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

        // The dialog may have stayed open while the vault locked or the screen was left, which scrubbed the words.
        if (contents() is not { } text)
        {
            return false;
        }

        // The recovery words are written only through a local path, where the app sets the file's permissions itself
        // and reads them back. A file the dialog hands over only as a stream gets whatever the system gives it.
        if (file.TryGetLocalPath() is not { } path)
        {
            throw new NotPrivateException();
        }

        await Task.Run(() => RestrictedFiles.WriteAllTextPrivate(path, text));
        return true;
    }

    public static async Task WriteTextAsync(IStorageFile file, string contents)
    {
        // With a local path the app creates the file with mode 0600 itself. The dialog stream
        // follows the umask, commonly 0644 and readable by every account on the machine, which is
        // unnecessary for a transaction history.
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
