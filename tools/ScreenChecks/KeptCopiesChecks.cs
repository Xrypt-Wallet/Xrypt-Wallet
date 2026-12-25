using Avalonia.Controls;
using Avalonia.Input;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the dated vault copies that restores keep: Settings opened with the password offers to delete them, after a
/// question, and a restore says what such a copy can show, from the lock screen in the same words for every password.</summary>
internal static partial class Program
{
    private const string KeptMainPw = "kept-copies-main-1";
    private const string KeptDuressPw = "kept-copies-duress-2";

    private static void CheckKeptCopies(string outDir)
    {
        RunCheck(nameof(CheckKeptCopiesAreDeletedOnRequest), () => CheckKeptCopiesAreDeletedOnRequest(outDir));
        RunCheck(nameof(CheckLockScreenRestoreIsExplained), () => CheckLockScreenRestoreIsExplained(outDir));
    }

    private static void CreateKeptVault(string path, bool wipes)
    {
        static WalletCredentials Wallet(string words, bool wipes) => new()
        {
            Name = WalletCredentials.DefaultName,
            Network = MoneroNetwork.Stagenet,
            Mnemonic = words,
            RestoreHeight = 1,
            DaemonAddress = "http://127.0.0.1:1",
            EphemeralWalletPassword = "secret",
            WipeOtherSlotOnUnlock = wipes,
        };

        using PinnedSecret main = PinnedSecret.FromPassword(KeptMainPw.ToCharArray());
        using PinnedSecret duress = PinnedSecret.FromPassword(KeptDuressPw.ToCharArray());
        VaultStore.Create(path, main, Wallet("sample one", wipes: false), duress, Wallet("sample two", wipes), new VaultCipher.Argon2Parameters(19_456, 2, 1));
        VaultStore.Load(path).Unlock(main); // writes the recovery copy
    }

    private static void DamageVault(string path)
    {
        byte[] damaged = File.ReadAllBytes(path);
        damaged[20] ^= 1;
        File.WriteAllBytes(path, damaged);
    }

    private static void CheckKeptCopiesAreDeletedOnRequest(string outDir)
    {
        var failed = new List<string>();
        void Must(bool ok, string what)
        {
            if (!ok)
            {
                failed.Add(what);
            }
        }

        AppServices app = AppServices.Instance;
        string saved = app.VaultPath;
        string root = Directory.CreateTempSubdirectory("xrypt-kept-check-").FullName;
        Window? window = null;
        try
        {
            string path = app.VaultPath = Path.Combine(root, "wallets.dat");
            CreateKeptVault(path, wipes: false);
            string backup = Path.Combine(root, "backup.dat");
            File.Copy(path, backup);

            // The restore from a backup names the copy it kept and says what it can show. It does not offer to delete it yet.
            var restoring = new SettingsViewModel(null, null, passwordChecked: true) { RestorePickHandler = () => Task.FromResult<string?>(backup) };
            Must(!restoring.HasKeptCopies, "offered before there is a copy");
            Run(restoring.RestoreVaultCommand.ExecuteAsync(null));
            string kept = VaultStore.KeptCopies(path).Single();
            Must(restoring.BackupOk && restoring.BackupResult.Contains(Path.GetFileName(kept), StringComparison.Ordinal)
                 && restoring.BackupResult.Contains("can see which parts of the vault changed", StringComparison.Ordinal)
                 && !restoring.HasKeptCopies && File.Exists(kept), $"after the restore: '{restoring.BackupResult}', offered={restoring.HasKeptCopies}");
            Must(!new SettingsViewModel().HasKeptCopies, "offered without a password");

            string second = path + ".replaced-20260102-030405";
            File.Copy(kept, second);
            using (PinnedSecret main = PinnedSecret.FromPassword(KeptMainPw.ToCharArray()))
            {
                VaultStore.Load(path).Unlock(main); // the recovery copy of the restored vault
            }

            byte[] vault = File.ReadAllBytes(path), recovery = File.ReadAllBytes(VaultStore.RecoveryPath(path));
            foreach (string theme in new[] { AppTheme.Light, AppTheme.Dark })
            {
                AppTheme.Apply(theme);
                var vm = new SettingsViewModel(null, null, passwordChecked: true) { Section = SettingsSection.Vault };
                window = ShowSettings(vm);
                Button button = Find<Button>(window, "Settings.DeleteKeptCopies");
                button.BringIntoView();
                Settle();
                Must(button.IsEffectivelyVisible, theme + ": not offered");
                SaveFrame(window, outDir, "settings-kept-copies" + SuffixOf(theme));
                Invoke(button);
                Settle();
                DestroyConfirmView sheet = Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(window).OfType<DestroyConfirmView>().Single();
                string text = string.Join(" ", TextsUnder(sheet));
                Must(vm.DestroyConfirm.IsOpen && IdOf(window.FocusManager?.GetFocusedElement()) == "Settings.Lockout.DestroyConfirm.Cancel", theme + ": no question, or the focus is not on Cancel");
                Must(text.Contains("the 2 dated vault copies", StringComparison.Ordinal) && text.Contains("A copy can hold wallets that this vault does not", StringComparison.Ordinal)
                     && !text.Contains("wrong passwords", StringComparison.Ordinal) && !text.Contains('\u2014', StringComparison.Ordinal), $"{theme}: the question says '{text}'");
                CheckAccessibleNames("settings-kept-copies-ask" + SuffixOf(theme), window);
                SaveFrame(window, outDir, "settings-kept-copies-ask" + SuffixOf(theme));
                Press(window, PhysicalKey.Escape);
                Settle();
                Must(!vm.DestroyConfirm.IsOpen && File.Exists(kept) && File.Exists(second) && vm.HasKeptCopies, theme + ": Esc did not leave the copies");
                if (theme != AppTheme.Dark)
                {
                    window.Close();
                    continue;
                }

                // Nothing goes while the vault is damaged.
                DamageVault(path);
                Task refused = vm.DeleteKeptCopiesCommand.ExecuteAsync(null);
                Settle();
                Invoke(Find<Button>(window, "Settings.Lockout.DestroyConfirm.TurnOn"));
                Run(refused);
                Must(!vm.BackupOk && vm.BackupResult.Contains("could not be deleted", StringComparison.Ordinal) && File.Exists(kept) && File.Exists(second), $"with a damaged vault: '{vm.BackupResult}'");
                File.WriteAllBytes(path, vault);

                Task deleting = vm.DeleteKeptCopiesCommand.ExecuteAsync(null);
                Settle();
                Invoke(Find<Button>(window, "Settings.Lockout.DestroyConfirm.TurnOn"));
                Run(deleting);
                Settle();
                Must(vm.BackupOk && !vm.HasKeptCopies && !button.IsEffectivelyVisible && VaultStore.KeptCopies(path).Count == 0, $"after yes: '{vm.BackupResult}', offered={vm.HasKeptCopies}");
                Must(File.ReadAllBytes(path).SequenceEqual(vault) && File.ReadAllBytes(VaultStore.RecoveryPath(path)).SequenceEqual(recovery) && File.Exists(backup), "the vault, its recovery copy or the backup changed");
            }
        }
        finally
        {
            app.VaultPath = saved;
            AppTheme.Apply(AppTheme.Dark);
            window?.Close();
            Directory.Delete(root, recursive: true);
        }

        Expect(failed.Count == 0,
            "Kept copies ok: a restore says what the copy it kept can show; Settings opened with the password deletes the dated copies after a question, Esc keeps them, and the vault and its recovery copy stay.",
            "Kept copies: " + string.Join("; ", failed));
    }

    private static void CheckLockScreenRestoreIsExplained(string outDir)
    {
        var failed = new List<string>();
        AppServices app = AppServices.Instance;
        string saved = app.VaultPath;
        var notices = new Dictionary<string, string>();
        foreach ((string name, string password, bool wipes, bool missing, bool restores) in new[]
                 {
                     ("main", KeptMainPw, false, false, true), ("duress", KeptDuressPw, false, false, true), ("duress that wipes", KeptDuressPw, true, false, true),
                     ("main, missing file", KeptMainPw, false, true, true), ("ordinary unlock", KeptMainPw, false, false, false),
                 })
        {
            string root = Directory.CreateTempSubdirectory("xrypt-kept-check-").FullName;
            var shell = new MainWindowViewModel(new UnlockViewModel());
            Window? window = null;
            try
            {
                string path = app.VaultPath = Path.Combine(root, "wallets.dat");
                CreateKeptVault(path, wipes);
                if (missing)
                {
                    File.Delete(path);
                }
                else if (restores)
                {
                    DamageVault(path);
                }

                shell.ShowUnlockForCheck(new AttemptLimiter(Path.Combine(root, "attempts.json")));
                window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
                window.Show();
                Settle();
                var unlock = (UnlockViewModel)shell.Current;
                unlock.Password.Set(password);
                Run(unlock.UnlockCommand.ExecuteAsync(null), 60);
                if (restores && !missing)
                {
                    unlock.Password.Set(password);
                    Run(unlock.RecoverCommand.ExecuteAsync(null), 60);
                }

                Settle();
                notices[name] = shell.Notice;
                if (shell.Current is not WalletViewModel wallet)
                {
                    failed.Add($"{name}: did not open ('{unlock.Error}')");
                    continue;
                }

                if (name == "main")
                {
                    SaveFrame(window, outDir, "unlock-restored-notice");
                    shell.DismissNoticeCommand.Execute(null);
                    if (shell.HasNotice)
                    {
                        failed.Add("the notice cannot be closed");
                    }
                }

                Run(wallet.LockCommand.ExecuteAsync(null), 60);
            }
            finally
            {
                app.VaultPath = saved;
                window?.Close();
                VaultStore.ForgetPendingDuressWorkForTesting(Path.Combine(root, "wallets.dat"));
                Directory.Delete(root, recursive: true);
            }
        }

        string said = notices["main"];
        if (!said.Contains("which parts of the vault changed", StringComparison.Ordinal) || said.Contains('\u2014', StringComparison.Ordinal))
        {
            failed.Add($"the notice says '{said}'");
        }

        failed.AddRange(notices.Where(n => n.Value != (n.Key == "ordinary unlock" ? string.Empty : said)).Select(n => $"{n.Key}: '{n.Value}'"));
        Expect(failed.Count == 0,
            "Lock screen restore ok: the wallet screen says that the file it replaced may still lie there and what it can show, in the same words for every password and for a missing file, and the notice can be closed.",
            "Lock screen restore: " + string.Join("; ", failed));
    }
}
