using System.IO;
using System.Threading.Tasks;
using Avalonia.Platform.Storage;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Files;

namespace Xrypt.App.Views;

/// <summary>Writes text to a file the user chose in a save dialog, readable only by the owner (0600) where
/// possible. A seed backup is written only where that is established.</summary>
internal static class PickedFile
{
    /// <summary>Saves a seed backup (.txt) where the user chooses, from the window of <paramref name="owner"/>.
    /// Returns false when the dialog was canceled or there is no window, when the user answered the synced-folder question
    /// with <em>Save encrypted instead</em> (<em>Choose another folder</em> opens the dialog again), and when <paramref name="contents"/>, read once the place is chosen, is
    /// null because the screen was left meanwhile. Throws <see cref="NotPrivateException"/>, with nothing written, when
    /// other accounts could read the file there.</summary>
    /// <param name="ask">Asks the user about a folder a cloud service syncs; null asks nothing.</param>
    /// <param name="findSynced">Finds the sync folder of a path; null uses the computer's (tests pass their own).</param>
    public static Task<bool> SaveSeedBackupAsync(Avalonia.Visual owner, Func<string?> contents, string suggestedName,
        Func<SyncedFolder, Task<SyncChoice>>? ask = null, Func<string, SyncedFolder?>? findSynced = null)
    {
        if (Avalonia.Controls.TopLevel.GetTopLevel(owner) is not { } top)
        {
            return Task.FromResult(false);
        }

        async Task<string?> PickPathAsync()
        {
            IStorageFile? file = await top.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                SuggestedFileName = suggestedName,
                DefaultExtension = "txt",
                FileTypeChoices = new[]
                {
                    new FilePickerFileType("Text file") { Patterns = new[] { "*.txt" } },
                },
            });

            // The dialog may have stayed open while the vault locked or the screen was left, which scrubbed the words.
            if (file is null || contents() is null)
            {
                return null;
            }

            // The recovery words are written only through a local path, where the app sets the file's permissions itself
            // and reads them back. A file the dialog hands over only as a stream gets whatever the system gives it.
            return file.TryGetLocalPath() ?? throw new NotPrivateException();
        }

        return SaveSeedBackupAsync(PickPathAsync, contents, ask, findSynced, RestrictedFiles.WriteAllTextPrivate);
    }

    /// <summary>The save itself, apart from the dialog: asks <paramref name="pickPath"/> for a place (null: canceled), asks
    /// the question when the place is in a synced folder, and writes only on <see cref="SyncChoice.SaveHere"/> or when the
    /// folder is not synced. <see cref="SyncChoice.ChooseAnother"/> opens the dialog again; nothing is written until a
    /// place is accepted, and not at all when <paramref name="contents"/> has gone null meanwhile.</summary>
    internal static async Task<bool> SaveSeedBackupAsync(Func<Task<string?>> pickPath, Func<string?> contents,
        Func<SyncedFolder, Task<SyncChoice>>? ask, Func<string, SyncedFolder?>? findSynced, Action<string, string> write)
    {
        while (true)
        {
            // Not before the dialog either: a question that ended because the screen was left must not open it again.
            if (contents() is null || await pickPath() is not { } path || contents() is null)
            {
                return false;
            }

            // A folder a cloud service syncs is asked about before anything is written.
            SyncChoice choice = await AskIfSyncedAsync(path, ask, findSynced);
            if (choice == SyncChoice.ChooseAnother)
            {
                continue; // the dialog opens again
            }

            if (choice == SyncChoice.SaveEncrypted || contents() is not { } text)
            {
                return false; // the encrypted sheet takes over, or the screen was left while the question was open
            }

            await Task.Run(() => write(path, text));
            return true;
        }
    }

    /// <summary>Returns <see cref="SyncChoice.SaveHere"/> when <paramref name="path"/> is in no synced folder (or nothing
    /// can ask), and otherwise what the user answered. The look-up runs off the UI thread.</summary>
    internal static async Task<SyncChoice> AskIfSyncedAsync(string path, Func<SyncedFolder, Task<SyncChoice>>? ask,
        Func<string, SyncedFolder?>? findSynced = null)
    {
        if (ask is null)
        {
            return SyncChoice.SaveHere;
        }

        Func<string, SyncedFolder?> find = findSynced ?? SyncedFolders.Find;
        SyncedFolder? folder = await Task.Run(() => find(path));
        return folder is null ? SyncChoice.SaveHere : await ask(folder);
    }

    /// <summary>Shows the save dialog for an encrypted seed backup and returns a function that writes bytes where the user
    /// chose (through the local path, owner-only, or the dialog's stream), or null when the dialog was canceled. The file
    /// is encrypted, so a place the program cannot narrow does not stop it.</summary>
    public static async Task<Func<byte[], Task>?> PickEncryptedWriterAsync(Avalonia.Visual owner, string suggestedName)
    {
        if (Avalonia.Controls.TopLevel.GetTopLevel(owner) is not { } top)
        {
            return null;
        }

        IStorageFile? file = await top.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Save the encrypted backup",
            SuggestedFileName = suggestedName,
            DefaultExtension = "enc",
            FileTypeChoices = new[]
            {
                new FilePickerFileType("Encrypted backup") { Patterns = new[] { "*.enc" } },
            },
        });

        if (file is null)
        {
            return null;
        }

        return async bytes =>
        {
            if (file.TryGetLocalPath() is { } path)
            {
                await Task.Run(() => RestrictedFiles.WriteAllBytes(path, bytes));
                return;
            }

            await using Stream stream = await file.OpenWriteAsync();
            await stream.WriteAsync(bytes);
        };
    }

    /// <summary>Shows the open dialog for an encrypted seed backup and returns the file's bytes, or null when the dialog was
    /// canceled. A file longer than an encrypted backup can be is refused without being read (an empty answer, which no
    /// passphrase opens).</summary>
    public static async Task<byte[]?> PickEncryptedBackupAsync(Avalonia.Visual owner, Action<IStorageFile>? chosen = null)
    {
        if (Avalonia.Controls.TopLevel.GetTopLevel(owner) is not { } top)
        {
            return null;
        }

        IReadOnlyList<IStorageFile> files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Open an encrypted backup",
            AllowMultiple = false,
            FileTypeFilter = new[]
            {
                new FilePickerFileType("Encrypted backup") { Patterns = new[] { "*.enc" } },
                FilePickerFileTypes.All,
            },
        });

        if (files.Count == 0)
        {
            return null;
        }

        chosen?.Invoke(files[0]);
        await using Stream stream = await files[0].OpenReadAsync();
        var buffer = new byte[Xrypt.Engine.Vault.EncryptedSeedBackup.MaxFileBytes + 1];
        int total = 0;
        int read;
        while (total < buffer.Length && (read = await stream.ReadAsync(buffer.AsMemory(total))) > 0)
        {
            total += read;
        }

        return total > Xrypt.Engine.Vault.EncryptedSeedBackup.MaxFileBytes ? [] : buffer.AsSpan(0, total).ToArray();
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
