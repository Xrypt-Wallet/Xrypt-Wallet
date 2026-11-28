using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.VisualTree;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;

namespace Xrypt.ScreenChecks;

/// <summary>Checks where a saved backup file is reported.</summary>
internal static partial class Program
{
    /// <summary>Checks that a saved backup file is reported where it can be seen, as a green "Backup saved" pill beside
    /// "Backup verified" and a note on the seed card, and not in the red message of the backup check (shown only while
    /// that sheet is open). Both go when the passphrase changes, since the file no longer matches, and the closed
    /// note returns when the file is saved again.</summary>
    private static void CheckBackupSavedIsSeen(string outDir)
    {
        var failed = new List<string>();
        var create = (CreateWalletViewModel)CreateVaultWithSeed();
        create.RealVerified = false;
        Window window = ShowContent(new CreateWalletView { DataContext = create });
        try
        {
            create.SaveBackupHandler = (_, _) => Task.FromResult(true); // set after the view has supplied the save dialog
            bool Shown(string id) => FindIn<Control>(window, id) is { IsEffectivelyVisible: true };

            if (Shown("Create.BackupSaved") || Shown("Create.BackupNotice"))
            {
                failed.Add("shown before a file was saved");
            }

            Run(create.DownloadRealBackupCommand.ExecuteAsync(null));
            Settle();
            if (!Shown("Create.BackupSaved"))
            {
                failed.Add("no Backup saved pill after saving");
            }

            if (!Shown("Create.BackupNotice") || FindIn<TextBlock>(window, "Create.BackupNotice.Text")?.Text != "The backup file is saved. Keep it in a safe place, offline.")
            {
                failed.Add("no note on the seed card after saving");
            }

            if (create.VerifyMessage.Length > 0)
            {
                failed.Add($"the saved message went to the backup check's red message ('{create.VerifyMessage}')");
            }

            FindIn<Control>(window, "Create.BackupNotice")?.BringIntoView();
            Settle();
            SaveFrame(window, outDir, "sheets-create-backup-saved");

            Border? note = FindIn<Border>(window, "Create.BackupNotice");
            if (note is null)
            {
                failed.Add("no note to close");
            }
            else
            {
                Xrypt.App.CloseButtons.CloseButtonOf(note)?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
                Settle();
                if (note.IsVisible || !Shown("Create.BackupSaved"))
                {
                    failed.Add($"closing the note: note visible={note.IsVisible}, pill kept={Shown("Create.BackupSaved")}");
                }
            }

            Run(create.DownloadRealBackupCommand.ExecuteAsync(null));
            Settle();
            if (!Shown("Create.BackupNotice"))
            {
                failed.Add("the closed note did not come back when the file was saved again");
            }

            create.RealPassphrase = "now with a passphrase";
            Settle();
            if (Shown("Create.BackupSaved") || Shown("Create.BackupNotice"))
            {
                failed.Add("still shown after the passphrase changed");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Backup saved ok: a saved backup file shows a green pill and a closable note on the seed card; both go when the passphrase changes and return on the next save.",
            "Backup saved: " + string.Join("; ", failed));
    }
}
