using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.VisualTree;
using Xrypt.App;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks of 1.0.8 (M3 and U5): the question about a synced folder, the encrypted seed backup (the sheet that saves
/// it, and Add wallet restoring from it) and the sheet before Export CSV.</summary>
internal static partial class Program
{
    private static readonly VaultCipher.Argon2Parameters CheapBackupKdf = new(MemoryKib: 19_456, Iterations: 2, Parallelism: 1);

    private const string BackupPassphrase = "granite-otter-lantern-41";

    private static void CheckReview108Backup(string outDir)
    {
        EncryptedSeedBackup.ParametersForTesting.Value = CheapBackupKdf; // the sheets seal at the cheapest cost the vault allows

        // Shells made by earlier checks (a create screen, Settings opened with no profile) keep an idle watch on a timer
        // that counts wall time, and its idle close empties every secret field of the process (SecretText.ClearAll), the
        // passphrases typed here included. With the idle lock off no watch closes anything; it is set back after.
        int idleBefore = AppServices.Instance.Settings.AutoLockMinutes;
        AppServices.Instance.Settings.AutoLockMinutes = 0;
        try
        {
            CheckSyncedFolderQuestion(outDir);
            CheckSaveNeverWritesBeforeTheAnswer();
            CheckSavingEncryptedFromTheQuestion();
            CheckEncryptedBackupSheet(outDir);
            CheckAddWalletEncryptedBackup(outDir);
        }
        finally
        {
            AppServices.Instance.Settings.AutoLockMinutes = idleBefore;
            EncryptedSeedBackup.ParametersForTesting.Value = null;
            AppTheme.Apply(AppTheme.Dark);
        }
    }

    private static bool Visible(Visual root, string id) => FindIn<Control>(root, id) is { IsEffectivelyVisible: true };

    /// <summary>The text of a TextBlock in the window, or a marker when it is not there.</summary>
    private static string TextOf(Visual root, string id) => FindIn<TextBlock>(root, id)?.Text ?? "(not on screen)";

    /// <summary>Presses the button with this id as a screen reader's Invoke does, which runs its command.</summary>
    private static void Click(Visual root, string id)
    {
        if (FindIn<Button>(root, id) is { IsEffectivelyVisible: true, IsEffectivelyEnabled: true } button)
        {
            ((Avalonia.Automation.Provider.IInvokeProvider)Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(button)).Invoke();
        }
    }

    /// <summary>Measures the contrast of the text with this id and notes a miss below 4.5:1.</summary>
    private static void MeasureText(Window window, string theme, string what, string id, List<string> failed)
    {
        Settle();
        if (FindIn<TextBlock>(window, id) is not { IsEffectivelyVisible: true } text)
        {
            failed.Add($"{theme} {what}: not shown");
            return;
        }

        (double p5, _) = MeasuredContrast(window, text);
        if (p5 < 4.5)
        {
            failed.Add($"{theme} {what}: {p5:0.00}:1, needs 4.5:1");
        }
    }

    private static SyncedFolder OneDriveFolder => new("OneDrive", @"C:\Users\kim\OneDrive");

    // ------------------------------------------------------------------ the question

    /// <summary>The question about a synced folder appears over the create screen, names the service, puts the focus on
    /// <em>Choose another folder</em>, and is answered by its three buttons, by its close button and by Esc (the last two
    /// choose another folder). It is drawn and measured in every theme.</summary>
    private static void CheckSyncedFolderQuestion(string outDir)
    {
        var failed = new List<string>();
        try
        {
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                string suffix = SuffixOf(theme);
                var create = (CreateWalletViewModel)CreateVaultWithSeed();
                Window window = ShowContent(new CreateWalletView { DataContext = create });
                try
                {
                    create.Backups.Begin(() => "words", MoneroNetwork.Mainnet, () => { });
                    Task<SyncChoice> asked = create.Backups.AskAsync(OneDriveFolder);
                    Settle();
                    bool shown = Visible(window, "Sync.Question");
                    string text = TextOf(window, "Sync.Text");
                    bool named = text.Contains("OneDrive will copy your unencrypted seed", StringComparison.Ordinal)
                                 && text.Contains("save an encrypted backup", StringComparison.Ordinal) && !text.Contains('\u2014');
                    string focused = IdOf(TopLevel.GetTopLevel(window)?.FocusManager?.GetFocusedElement());
                    bool encrypted = Visible(window, "Sync.SaveEncrypted");
                    if (!shown || !named || focused != "Sync.ChooseAnother" || !encrypted)
                    {
                        failed.Add($"{theme}: shown={shown}, names the service='{text}', focus on '{focused}', Save encrypted instead shown={encrypted}");
                    }

                    Rect card = BoxIn(window.GetVisualDescendants().OfType<Border>().First(b => b.Name == "Sheet"), window);
                    foreach (string id in new[] { "Sync.ChooseAnother", "Sync.SaveEncrypted", "Sync.SaveHere" })
                    {
                        Rect button = BoxIn(Find<Button>(window, id), window);
                        if (button.Left < card.Left + 27.5 || button.Right > card.Right - 27.5 || button.Bottom > card.Bottom - 23.5)
                        {
                            failed.Add($"{theme}: {id} {button} leaves the card {card}");
                        }
                    }

                    MeasureText(window, theme, "question text", "Sync.Text", failed);
                    MeasureText(window, theme, "question title", "Sync.Title", failed);
                    SaveFrame(window, outDir, "backup-sync-question" + suffix);
                    CheckAccessibleNames("backup-sync-question" + suffix, window);

                    if (theme == AppTheme.Dark)
                    {
                        // Esc chooses another folder, and the question is gone.
                        Press(window, PhysicalKey.Escape);
                        Pump(300);
                        bool escaped = asked.IsCompleted && asked.Result == SyncChoice.ChooseAnother && !Visible(window, "Sync.Question");
                        if (!escaped)
                        {
                            failed.Add($"Esc: answered={asked.IsCompleted}, choice={(asked.IsCompleted ? asked.Result.ToString() : "-")}, still shown={Visible(window, "Sync.Question")}");
                        }

                        // The close button chooses another folder.
                        asked = create.Backups.AskAsync(OneDriveFolder);
                        Settle();
                        Click(window, "Sync.Close");
                        Pump(300);
                        if (!asked.IsCompleted || asked.Result != SyncChoice.ChooseAnother || Visible(window, "Sync.Question"))
                        {
                            failed.Add($"close button: answered={asked.IsCompleted}, still shown={Visible(window, "Sync.Question")}");
                        }

                        // The other two answers, and nothing opens for Save here anyway.
                        asked = create.Backups.AskAsync(OneDriveFolder);
                        Settle();
                        Click(window, "Sync.SaveHere");
                        Pump(300);
                        bool here = asked.IsCompleted && asked.Result == SyncChoice.SaveHere && create.Backups.Encrypted is null;
                        asked = create.Backups.AskAsync(OneDriveFolder);
                        Settle();
                        Click(window, "Sync.SaveEncrypted");
                        Pump(300);
                        bool instead = asked.IsCompleted && asked.Result == SyncChoice.SaveEncrypted && create.Backups.Encrypted is not null && Visible(window, "EncryptedBackup.Sheet");
                        if (!here || !instead)
                        {
                            failed.Add($"Save here anyway answered correctly={here}; Save encrypted instead opens the encrypted sheet={instead}");
                        }

                        // A screen that is left while the question is open answers it as Choose another folder.
                        create.Backups.Scrub();
                        asked = create.Backups.AskAsync(OneDriveFolder);
                        Settle();
                        create.Leave();
                        Pump(200);
                        if (!asked.IsCompleted || asked.Result != SyncChoice.ChooseAnother || Visible(window, "Sync.Question"))
                        {
                            failed.Add($"leaving the screen: answered={asked.IsCompleted}, still shown={Visible(window, "Sync.Question")}");
                        }
                    }
                }
                finally
                {
                    window.Close();
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0,
            "Synced folder question ok: it names the service, starts on Choose another folder, is answered by its buttons, the close button and Esc, and reads well in every theme.",
            "Synced folder question: " + string.Join("; ", failed));
    }

    /// <summary>Nothing is written until the question is answered: a synced place is asked about first, a plain one is not,
    /// <em>Choose another folder</em> opens the dialog again and never writes the first place, <em>Save here anyway</em>
    /// writes it, <em>Save encrypted instead</em> writes nothing, and a screen left while the question is open ends the save
    /// without opening the dialog again.</summary>
    private static void CheckSaveNeverWritesBeforeTheAnswer()
    {
        var failed = new List<string>();
        SyncedFolder? Find(string path) => path.StartsWith("/cloud/", StringComparison.Ordinal) ? new SyncedFolder("Dropbox", "/cloud") : null;

        (Task<bool> Task, SyncPrompt Prompt, List<string> Writes, List<string> Dialogs, Action Leave) Start(params string[] places)
        {
            var prompt = new SyncPrompt();
            var writes = new List<string>();
            var dialogs = new List<string>();
            var queue = new Queue<string>(places);
            bool left = false;
            Task<bool> saving = PickedFile.SaveSeedBackupAsync(
                () =>
                {
                    string place = queue.Dequeue();
                    dialogs.Add(place);
                    return Task.FromResult<string?>(place);
                },
                () => left ? null : "the words",
                folder => prompt.AskAsync(folder, isSeedBackup: true),
                Find,
                (path, _) => writes.Add(path));
            return (saving, prompt, writes, dialogs, () => { left = true; prompt.Dismiss(); });
        }

        // A plain place is written without a question.
        var plain = Start("/home/kim/plain/a.txt");
        Run(plain.Task);
        if (plain.Prompt.Question is not null || !plain.Writes.SequenceEqual(["/home/kim/plain/a.txt"]) || !plain.Task.Result)
        {
            failed.Add($"a plain place: question={plain.Prompt.Question is not null}, writes=[{string.Join(", ", plain.Writes)}]");
        }

        // A synced place is asked about, and nothing is written meanwhile.
        var asked = Start("/cloud/a.txt", "/home/kim/plain/b.txt");
        Pump(200);
        bool open = asked.Prompt.Question is { } q && q.Service == "Dropbox" && !asked.Task.IsCompleted && asked.Writes.Count == 0;
        asked.Prompt.Question?.ChooseAnotherCommand.Execute(null);
        Run(asked.Task);
        bool another = asked.Writes.SequenceEqual(["/home/kim/plain/b.txt"]) && asked.Dialogs.SequenceEqual(["/cloud/a.txt", "/home/kim/plain/b.txt"]);
        if (!open || !another)
        {
            failed.Add($"Choose another folder: asked before writing={open}, the synced place never written and the dialog opened again={another} (writes: [{string.Join(", ", asked.Writes)}])");
        }

        var here = Start("/cloud/a.txt");
        Pump(200);
        here.Prompt.Question?.SaveHereCommand.Execute(null);
        Run(here.Task);
        if (!here.Writes.SequenceEqual(["/cloud/a.txt"]) || !here.Task.Result)
        {
            failed.Add($"Save here anyway: writes=[{string.Join(", ", here.Writes)}]");
        }

        var encrypted = Start("/cloud/a.txt");
        Pump(200);
        encrypted.Prompt.Question?.SaveEncryptedCommand.Execute(null);
        Run(encrypted.Task);
        if (encrypted.Writes.Count != 0 || encrypted.Task.Result)
        {
            failed.Add($"Save encrypted instead: writes=[{string.Join(", ", encrypted.Writes)}], saved={encrypted.Task.Result}");
        }

        var leaving = Start("/cloud/a.txt", "/home/kim/plain/never.txt");
        Pump(200);
        leaving.Leave();
        Run(leaving.Task);
        if (leaving.Writes.Count != 0 || leaving.Task.Result || leaving.Dialogs.Count != 1)
        {
            failed.Add($"screen left: writes=[{string.Join(", ", leaving.Writes)}], dialogs opened={leaving.Dialogs.Count}");
        }

        var cancelPrompt = new SyncPrompt();
        Task<bool> cancelTask = PickedFile.SaveSeedBackupAsync(() => Task.FromResult<string?>(null), () => "words", folder => cancelPrompt.AskAsync(folder, true), Find, (_, _) => failed.Add("wrote after cancel"));
        Run(cancelTask);
        if (cancelTask.Result || cancelPrompt.Question is not null)
        {
            failed.Add("a canceled dialog saved or asked");
        }

        Expect(failed.Count == 0,
            "Save and the synced question ok: nothing is written before the answer, Choose another folder opens the dialog again, Save here anyway writes, Save encrypted instead and a screen left write nothing.",
            "Save and the synced question: " + string.Join("; ", failed));
    }

    /// <summary>The whole way from the plain save button: the dialog picks a synced place, the question appears over the
    /// create screen, <em>Save encrypted instead</em> opens the encrypted sheet for the same words, and saving there counts as
    /// the backup (the pill and the note), as the plain file does.</summary>
    private static void CheckSavingEncryptedFromTheQuestion()
    {
        var failed = new List<string>();
        var create = (CreateWalletViewModel)CreateVaultWithSeed();
        create.RealVerified = false;
        Window window = ShowContent(new CreateWalletView { DataContext = create });
        try
        {
            var written = new List<string>();
            byte[]? file = null;
            create.Backups.PickWriter = _ => Task.FromResult<Func<byte[], Task>?>(bytes =>
            {
                file = bytes;
                return Task.CompletedTask;
            });
            create.SaveBackupHandler = (contents, _) => PickedFile.SaveSeedBackupAsync(
                () => Task.FromResult<string?>("/cloud/OneDrive/wallet-backup.txt"), contents, create.Backups.AskAsync,
                path => new SyncedFolder("OneDrive", "/cloud/OneDrive"), (path, _) => written.Add(path));

            Task saving = create.DownloadRealBackupCommand.ExecuteAsync(null);
            Settle();
            bool asked = Visible(window, "Sync.Question") && TextOf(window, "Sync.Text").Contains("OneDrive", StringComparison.Ordinal);
            Click(window, "Sync.SaveEncrypted");
            Run(saving);
            Settle();
            bool sheet = Visible(window, "EncryptedBackup.Sheet") && !create.RealBackedUp && written.Count == 0;
            create.Backups.Encrypted!.Passphrase.Set(BackupPassphrase);
            create.Backups.Encrypted.Confirm.Set(BackupPassphrase);
            Run(create.Backups.Encrypted.SaveCommand.ExecuteAsync(null));
            Settle();
            bool counted = create.RealBackedUp && create.BackupNotice == CreateWalletViewModel.EncryptedBackupSavedText && file is not null
                           && create.Backups.Encrypted is null && Visible(window, "Create.BackupSaved");
            if (!asked || !sheet || !counted)
            {
                failed.Add($"question shown={asked}, encrypted sheet opened with nothing written={sheet}, counted as the backup={counted} (notice '{create.BackupNotice}')");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Encrypted instead ok: Save encrypted instead in the question opens the encrypted sheet for the same words, and saving there counts as the backup.",
            "Encrypted instead: " + string.Join("; ", failed));
    }

    // ------------------------------------------------------------------ the encrypted sheet

    private static string[] SeedWordsOf(string mnemonic) => mnemonic.Split(' ', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>The sheet that saves the encrypted backup: drawn in every theme, a weak, short or mismatched passphrase is
    /// refused, a canceled dialog saves nothing, a good one writes a file that opens with the passphrase to the same words
    /// and holds none in the clear, the fields are zeroed after, and Esc and a screen left write nothing.</summary>
    private static void CheckEncryptedBackupSheet(string outDir)
    {
        var failed = new List<string>();
        try
        {
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                string suffix = SuffixOf(theme);
                var create = (CreateWalletViewModel)CreateVaultWithSeed();
                create.RealVerified = false;
                Window window = ShowContent(new CreateWalletView { DataContext = create });
                try
                {
                    byte[]? file = null;
                    Func<byte[], Task>? taken = null;
                    create.Backups.PickWriter = _ => Task.FromResult<Func<byte[], Task>?>(taken = bytes =>
                    {
                        file = bytes;
                        return Task.CompletedTask;
                    });

                    create.SaveEncryptedBackupCommand.Execute(null);
                    Settle();
                    EncryptedBackupViewModel? sheet = create.Backups.Encrypted;
                    string focused = IdOf(TopLevel.GetTopLevel(window)?.FocusManager?.GetFocusedElement());
                    if (sheet is null || !Visible(window, "EncryptedBackup.Sheet") || focused != "EncryptedBackup.Passphrase")
                    {
                        failed.Add($"{theme}: sheet open={sheet is not null}, shown={Visible(window, "EncryptedBackup.Sheet")}, focus on '{focused}'");
                        continue;
                    }

                    SaveFrame(window, outDir, "backup-encrypted-sheet" + suffix);
                    CheckAccessibleNames("backup-encrypted-sheet" + suffix, window);
                    sheet.Passphrase.Set(BackupPassphrase);
                    sheet.Confirm.Set(BackupPassphrase);
                    Settle();
                    bool meter = Visible(window, "EncryptedBackup.Strength") && sheet.StrengthScore >= 3;
                    if (!meter)
                    {
                        failed.Add($"{theme}: no strength meter for a strong passphrase (score {sheet.StrengthScore})");
                    }

                    MeasureText(window, theme, "strength", "EncryptedBackup.Strength", failed);
                    MeasureText(window, theme, "sheet text", "EncryptedBackup.Text", failed);
                    SaveFrame(window, outDir, "backup-encrypted-filled" + suffix);

                    if (theme == AppTheme.Dark)
                    {
                        // Short, easy to guess, different: each refused with its own words, and nothing is asked of the dialog.
                        (string Typed, string Again, string Says)[] refusals =
                        [
                            ("short1", "short1", "at least 8"),
                            ("12345678", "12345678", "easy to guess"),
                            (BackupPassphrase, BackupPassphrase + "x", "different"),
                        ];
                        foreach ((string typed, string again, string says) in refusals)
                        {
                            sheet.Passphrase.Set(typed);
                            sheet.Confirm.Set(again);
                            Run(sheet.SaveCommand.ExecuteAsync(null));
                            Settle();
                            if (!sheet.Error.Contains(says, StringComparison.Ordinal) || taken is not null || !Visible(window, "EncryptedBackup.ErrorCallout"))
                            {
                                failed.Add($"'{typed}' / '{again}': error '{sheet.Error}', dialog asked={taken is not null}");
                            }
                        }

                        SaveFrame(window, outDir, "backup-encrypted-error" + suffix);

                        // A canceled dialog keeps the sheet and writes nothing.
                        sheet.Passphrase.Set(BackupPassphrase);
                        sheet.Confirm.Set(BackupPassphrase);
                        create.Backups.PickWriter = null;
                        sheet.PickWriter = _ => Task.FromResult<Func<byte[], Task>?>(null);
                        Run(sheet.SaveCommand.ExecuteAsync(null));
                        Settle();
                        if (file is not null || create.Backups.Encrypted is null || create.RealBackedUp)
                        {
                            failed.Add("a canceled dialog wrote or closed the sheet or counted as the backup");
                        }

                        // A good passphrase writes the file.
                        sheet.PickWriter = _ => Task.FromResult<Func<byte[], Task>?>(bytes =>
                        {
                            file = bytes;
                            return Task.CompletedTask;
                        });
                        Run(sheet.SaveCommand.ExecuteAsync(null));
                        Settle();
                        bool wrote = file is not null && create.Backups.Encrypted is null && create.RealBackedUp
                                     && create.BackupNotice == CreateWalletViewModel.EncryptedBackupSavedText
                                     && sheet.Passphrase.Length == 0 && sheet.Confirm.Length == 0;
                        bool opens = false;
                        bool noWords = false;
                        if (file is not null)
                        {
                            using PinnedSecret key = PinnedSecret.FromPassword(BackupPassphrase.ToCharArray());
                            using PinnedSecret? plain = EncryptedSeedBackup.TryOpen(key, file, out MoneroNetwork network);
                            opens = plain is not null && SeedBackupText.Parse(plain.Span) is { } content
                                    && content.Mnemonic == create.RealMnemonic && (int)network == create.NetworkIndex && content.Network == network;
                            string clear = Encoding.Latin1.GetString(file);
                            noWords = SeedWordsOf(create.RealMnemonic).Where(w => w.Length >= 6).All(w => !clear.Contains(w, StringComparison.OrdinalIgnoreCase));
                        }

                        if (!wrote || !opens || !noWords)
                        {
                            failed.Add($"saving: file written, sheet closed, counted and fields zeroed={wrote}, opens with the passphrase to the same words={opens}, no word in the clear={noWords}");
                        }

                        // Esc closes the sheet without writing, and zeroes what was typed.
                        file = null;
                        create.Backups.PickWriter = _ => Task.FromResult<Func<byte[], Task>?>(bytes =>
                        {
                            file = bytes;
                            return Task.CompletedTask;
                        });
                        create.SaveEncryptedBackupCommand.Execute(null);
                        Settle();
                        EncryptedBackupViewModel? second = create.Backups.Encrypted;
                        second?.Passphrase.Set(BackupPassphrase);
                        Press(window, PhysicalKey.Escape);
                        Pump(300);
                        if (second is null || create.Backups.Encrypted is not null || second.Passphrase.Length != 0 || file is not null || Visible(window, "EncryptedBackup.Sheet"))
                        {
                            failed.Add("Esc did not close the sheet cleanly");
                        }

                        // Leaving the screen while the dialog is open writes nothing.
                        create.RealBackedUp = false;
                        create.SaveEncryptedBackupCommand.Execute(null);
                        Settle();
                        EncryptedBackupViewModel? third = create.Backups.Encrypted;
                        if (third is not null)
                        {
                            third.Passphrase.Set(BackupPassphrase);
                            third.Confirm.Set(BackupPassphrase);
                            third.PickWriter = _ =>
                            {
                                create.Leave(); // the screen goes while the dialog is open
                                return Task.FromResult<Func<byte[], Task>?>(bytes =>
                                {
                                    file = bytes;
                                    return Task.CompletedTask;
                                });
                            };
                            Run(third.SaveCommand.ExecuteAsync(null));
                            Settle();
                        }

                        if (third is null || file is not null || create.RealBackedUp || third.Passphrase.Length != 0)
                        {
                            failed.Add($"leaving the screen: written={file is not null}, counted={create.RealBackedUp}");
                        }
                    }
                    else
                    {
                        Press(window, PhysicalKey.Escape);
                        Pump(200);
                    }
                }
                finally
                {
                    window.Close();
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0,
            "Encrypted backup sheet ok: drawn and measured in every theme, weak or different passphrases refused, a canceled dialog saves nothing, a good one writes a file that opens to the same words with none in the clear, and Esc or leaving writes nothing.",
            "Encrypted backup sheet: " + string.Join("; ", failed));
    }

    // ------------------------------------------------------------------ Add wallet

    /// <summary>Add wallet, From an encrypted backup: the file and its passphrase fill in the seed, the network and the scan
    /// height, a wrong passphrase or a changed byte gives one answer and fills nothing, and Add wallet itself waits for the
    /// backup to be opened. The new-wallet screen saves an encrypted backup too, which counts as the backup.</summary>
    private static void CheckAddWalletEncryptedBackup(string outDir)
    {
        var failed = new List<string>();
        byte[] sealedFile;
        using (PinnedSecret key = PinnedSecret.FromPassword(BackupPassphrase.ToCharArray()))
        {
            sealedFile = EncryptedSeedBackup.Seal(key,
                Encoding.UTF8.GetBytes(SeedBackupText.Format(SampleSeed, 1_580_123, MoneroNetwork.Stagenet, needsPassphrase: true, DateTime.UtcNow)),
                MoneroNetwork.Stagenet);
        }

        try
        {
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                string suffix = SuffixOf(theme);
                AddWalletViewModel add = AddWalletNew();
                add.NetworkIndex = 0; // the backup says Stagenet, and the form follows it
                add.Mode = 4;
                add.PickBackupHandler = () => Task.FromResult<(string Name, byte[] Bytes)?>(("wallet-backup-20261212-123456.enc", sealedFile));
                Window window = ShowContent(new AddWalletView { DataContext = add });
                try
                {
                    add.PickBackupHandler = () => Task.FromResult<(string Name, byte[] Bytes)?>(("wallet-backup-20261212-123456.enc", sealedFile));
                    bool panel = Visible(window, "AddWallet.BackupRestore") && Visible(window, "AddWallet.Mode.Backup") && !Visible(window, "AddWallet.Seed");
                    Run(add.ChooseBackupCommand.ExecuteAsync(null));
                    Settle();
                    bool named = TextOf(window, "AddWallet.BackupFileName") == "wallet-backup-20261212-123456.enc";
                    if (!panel || !named)
                    {
                        failed.Add($"{theme}: the restore panel shown={panel}, file named={named}");
                    }

                    SaveFrame(window, outDir, "add-wallet-backup-restore" + suffix);
                    CheckAccessibleNames("add-wallet-backup-restore" + suffix, window);

                    // Adding waits for the backup to be opened.
                    Run(add.AddCommand.ExecuteAsync(null));
                    bool waits = add.Error.StartsWith("Open the backup first", StringComparison.Ordinal);

                    // A wrong passphrase, and the same file with one changed byte: one answer, nothing filled in.
                    add.RestorePassphrase.Set("not the passphrase at all");
                    Run(add.OpenBackupCommand.ExecuteAsync(null));
                    bool wrong = add.Error == AddWalletViewModel.BackupNotOpenedText && add.Mode == 4 && add.ImportMnemonic.Length == 0;
                    byte[] changed = (byte[])sealedFile.Clone();
                    changed[^5] ^= 0x10;
                    add.PickBackupHandler = () => Task.FromResult<(string Name, byte[] Bytes)?>(("changed.enc", changed));
                    Run(add.ChooseBackupCommand.ExecuteAsync(null));
                    add.RestorePassphrase.Set(BackupPassphrase);
                    Run(add.OpenBackupCommand.ExecuteAsync(null));
                    bool tampered = add.Error == AddWalletViewModel.BackupNotOpenedText && add.Mode == 4 && add.ImportMnemonic.Length == 0;

                    // The memory the file asks for is refused: the screen says so and stays.
                    add.OpeningBackupForCheck = () => throw new InsufficientMemoryException();
                    add.RestorePassphrase.Set(BackupPassphrase);
                    Task refused = add.OpenBackupCommand.ExecuteAsync(null);
                    if (!Finished(refused, 30) || refused.IsFaulted || add.Error != AddWalletViewModel.BackupNeedsMemoryText || add.Busy || add.Mode != 4)
                    {
                        failed.Add($"{theme}: memory refused: {refused.Exception?.InnerException?.GetType().Name ?? "no exception"}, error '{add.Error}', busy={add.Busy}, mode {add.Mode}");
                    }

                    add.OpeningBackupForCheck = null;
                    if (!waits || !wrong || !tampered)
                    {
                        failed.Add($"{theme}: Add waits for the backup={waits} ('{add.Error}'), wrong passphrase refused={wrong}, changed byte refused alike={tampered}");
                    }

                    // The right file and passphrase.
                    add.PickBackupHandler = () => Task.FromResult<(string Name, byte[] Bytes)?>(("wallet-backup-20261212-123456.enc", sealedFile));
                    Run(add.ChooseBackupCommand.ExecuteAsync(null));
                    add.RestorePassphrase.Set(BackupPassphrase);
                    Run(add.OpenBackupCommand.ExecuteAsync(null));
                    Settle();
                    bool opened = add.Mode == 1 && add.ImportMnemonic == SampleSeed && add.NetworkIndex == (int)MoneroNetwork.Stagenet
                                  && add.RestoreMode == 1 && add.RestoreHeightText == "1580123" && add.ImportSeedOffset.Length == 0
                                  && add.RestorePassphrase.Length == 0 && add.BackupFileName.Length == 0 && add.Error.Length == 0;
                    bool notice = Visible(window, "AddWallet.RestoredNotice") && TextOf(window, "AddWallet.RestoredNotice.Text").Contains("seed passphrase", StringComparison.Ordinal)
                                  && TextOf(window, "AddWallet.RestoredNotice.Text").Contains("Stagenet", StringComparison.Ordinal);
                    if (!opened || !notice)
                    {
                        failed.Add($"{theme}: opened into the seed form={opened} (mode {add.Mode}, height '{add.RestoreHeightText}', error '{add.Error}'), notice shown={notice}");
                    }

                    SaveFrame(window, outDir, "add-wallet-backup-opened" + suffix);
                    add.ScrubForLock();
                    if (add.RestoredNotice.Length != 0 || add.ImportMnemonic.Length != 0)
                    {
                        failed.Add($"{theme}: a lock left the opened backup's words or notice behind");
                    }
                }
                finally
                {
                    window.Close();
                }
            }

            // Add wallet, a new wallet: the encrypted backup counts as the backup.
            AppTheme.Apply(AppTheme.Dark);
            AddWalletViewModel fresh = AddWalletNew();
            fresh.ShowGeneratedForCheck(SampleSeed, 1_580_123);
            Window freshWindow = ShowContent(new AddWalletView { DataContext = fresh });
            try
            {
                byte[]? file = null;
                fresh.Backups.PickWriter = _ => Task.FromResult<Func<byte[], Task>?>(bytes =>
                {
                    file = bytes;
                    return Task.CompletedTask;
                });
                bool offered = Visible(freshWindow, "AddWallet.SaveEncryptedBackup");
                fresh.SaveEncryptedBackupCommand.Execute(null);
                Settle();
                EncryptedBackupViewModel? sheet = fresh.Backups.Encrypted;
                sheet?.Passphrase.Set(BackupPassphrase);
                sheet?.Confirm.Set(BackupPassphrase);
                if (sheet is not null)
                {
                    Run(sheet.SaveCommand.ExecuteAsync(null));
                }

                Settle();
                bool counted = fresh.SeedBackedUp && fresh.BackupNotice == CreateWalletViewModel.EncryptedBackupSavedText && file is not null;
                if (!offered || sheet is null || !counted)
                {
                    failed.Add($"new wallet: button offered={offered}, sheet={sheet is not null}, counted as the backup={counted}");
                }
            }
            finally
            {
                freshWindow.Close();
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0,
            "Add wallet encrypted backup ok: the file and passphrase fill in the seed, network and height; a wrong passphrase or a changed byte gives one answer; a new wallet's encrypted backup counts as the backup.",
            "Add wallet encrypted backup: " + string.Join("; ", failed));
    }
}
