using System.Net;
using System.Net.Sockets;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Xrypt.App;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks of the review of 1.1.1 about the screens: the words about a backup by the kind of wallet, the lock key on
/// every screen, the keyboard focus on an open sheet, a key derivation the system refuses, and what Settings say about Tor, a
/// node and the lock watch.</summary>
internal static partial class Program
{
    private static void CheckReview112Screens(string outDir)
    {
        RunCheck(nameof(CheckBackupWordsFollowTheKind), () => CheckBackupWordsFollowTheKind(outDir));
        RunCheck(nameof(CheckLockKeyOnEveryScreen), CheckLockKeyOnEveryScreen);
        RunCheck(nameof(CheckEverySheetKeepsTheFocus), CheckEverySheetKeepsTheFocus);
        RunCheck(nameof(CheckFocusAfterTheControlIsGone), CheckFocusAfterTheControlIsGone);
        RunCheck(nameof(CheckSettingsTakeTheFocus), CheckSettingsTakeTheFocus);
        RunCheck(nameof(CheckRefusedKeyDerivationIsSaid), CheckRefusedKeyDerivationIsSaid);
        RunCheck(nameof(CheckTorChosenOverAnOpenWallet), () => CheckTorChosenOverAnOpenWallet(outDir));
        RunCheck(nameof(CheckNodeWithoutACertificate), CheckNodeWithoutACertificate);
        RunCheck(nameof(CheckOpenSettingsFollowTheLockWatch), CheckOpenSettingsFollowTheLockWatch);
        RunCheck(nameof(CheckRefusedBackendIsSaidAlone), CheckRefusedBackendIsSaidAlone);
    }

    // ------------------------------------------------------------------ the words about a backup

    /// <summary>What Manage says about the backup, before a removal, beside the first height and before a raise names what brings
    /// that wallet back: the seed, the seed with its passphrase, the keys, or the address and view key of a watch-only one.</summary>
    private static void CheckBackupWordsFollowTheKind(string outDir)
    {
        var failed = new List<string>();
        const string NoSeed = "(no seed)";
        (string Name, WalletKind Kind, string Offset, string[] Note, string Remove, string Height)[] kinds =
        [
            ("Plain", WalletKind.Seed, "", ["The seed restores this wallet anywhere"], "with the seed written down.", "with your seed."),
            ("Passphrase", WalletKind.Seed, "granite", ["only together with its passphrase", "The seed alone opens a different wallet"], "with both the seed and its passphrase written down. The seed alone opens a different wallet.", "with your seed."),
            ("Old passphrase", WalletKind.Seed, "\U0001F511", ["only in Xrypt"], "again in Xrypt, with both the seed and its passphrase written down.", "with your seed."),
            ("Keys", WalletKind.Keys, "", [NoSeed, "main address and both private keys", "private spend key"], "with its main address and both private keys written down", "with your keys."),
            ("Watch", WalletKind.ViewOnly, "", [NoSeed, "main address and the private view key", "Spending needs"], "so its funds are not touched. To watch them here again you need its main address and private view key.", "with your keys."),
        ];
        foreach ((string name, WalletKind kind, string offset, string[] note, string remove, string height) in kinds)
        {
            WalletCredentials secrets = InfoWallet(name, kind, 1_580_000);
            secrets.SeedOffset = offset;
            secrets.Payments[SampleTxId(221)] = new SentPayment { TxKey = SampleTxId(222) };
            (WalletViewModel vm, Window window) = OpenInfoSheet(SecureDemoProfile(), secrets);
            try
            {
                var help = FindIn<Button>(window, "Manage.Backup.Info")!.FindAncestorOfType<HelpNote>()!;
                string said = help.Summary + " " + help.Detail;
                foreach (string must in note)
                {
                    if (must == NoSeed ? said.Contains("The seed", StringComparison.Ordinal) : !said.Contains(must, StringComparison.Ordinal))
                    {
                        failed.Add($"{name}: the backup note says '{said}', expected '{must}'");
                    }
                }

                SaveFrame(window, outDir, "manage-backup-" + name.Replace(' ', '-').ToLowerInvariant());
                // A raise that hides a coin says what still restores the funds.
                vm.Profile.PasswordCheckForCheck = _ => true;
                AskForInfo(vm, "password");
                vm.DaemonHeight = 1_700_000;
                vm.ReadScanForCheck = () => Task.FromResult<Xrypt.Engine.Money.WalletScan?>(ScanOf([1_585_000, 1_595_000], [1_585_000, 1_595_000]));
                vm.NewRestoreHeightText = "1590000";
                Run(vm.SetRestoreHeightCommand.ExecuteAsync(null));
                string still = kind switch
                {
                    WalletKind.Seed when offset.Length > 0 => "the seed with its passphrase still restores them",
                    WalletKind.Seed => "the seed still restores them",
                    WalletKind.Keys => "the keys still restore them",
                    _ => "The funds are not touched.",
                };
                if (!vm.RestoreHeightNotice.Contains(still, StringComparison.Ordinal))
                {
                    failed.Add($"{name}: before a raise it says '{vm.RestoreHeightNotice}', expected '{still}'");
                }

                vm.ManageSection = 3;
                Settle();
                string asks = InfoText(window, "Manage.RemoveWarning");
                bool recordsNamed = asks.Contains(kind == WalletKind.Seed ? "and the seed cannot recreate it." : "and the keys cannot recreate it.", StringComparison.Ordinal);
                if (!asks.StartsWith("The wallet is taken out of this vault. ", StringComparison.Ordinal) || !asks.Contains(remove, StringComparison.Ordinal) || !recordsNamed)
                {
                    failed.Add($"{name}: before the removal it says '{asks}', expected '{remove}'");
                }

                if (vm.BackupNoteSummary != help.Summary || !vm.FirstHeightText.EndsWith(height, StringComparison.Ordinal) || (said + asks).Contains('\u2014'))
                {
                    failed.Add($"{name}: '{help.Summary}' / '{vm.FirstHeightText}'");
                }
            }
            finally
            {
                window.Close();
            }
        }

        Expect(failed.Count == 0, "Backup words ok: Manage names what restores the wallet by its kind, in the backup note, before a removal and at the restore height.",
            "Backup words: " + string.Join("; ", failed));
    }

    // ------------------------------------------------------------------ the lock key

    private static readonly RawInputModifiers CommandKey = OperatingSystem.IsMacOS() ? RawInputModifiers.Meta : RawInputModifiers.Control;

    private static void PressLock(TopLevel top)
    {
        top.KeyPressQwerty(PhysicalKey.L, CommandKey);
        top.KeyReleaseQwerty(PhysicalKey.L, CommandKey);
        Pump(120);
    }

    /// <summary>Ctrl+L locks from each screen of an open vault, with a sheet open or a window of the program in front, once, and
    /// to the lock screen as the Lock button does. With no vault open it does nothing.</summary>
    private static void CheckLockKeyOnEveryScreen()
    {
        var failed = new List<string>();
        (string Name, Action<MainWindowViewModel, ProfileViewModel> Go)[] places =
        [
            ("the wallet", (_, _) => { }),
            ("Manage", (_, p) => p.Active!.OpenManageCommand.Execute(null)),
            ("the send review", (_, p) => p.Active!.ShowSendConfirm = true),
            ("Settings", (s, _) => s.OpenSettingsCommand.Execute(null)),
            ("Settings with unsaved changes", (s, _) =>
            {
                s.OpenSettingsCommand.Execute(null);
                ((SettingsViewModel)s.Current).AutoLockMinutes += 3;
            }),
            ("the password asked by Save", (s, _) =>
            {
                s.OpenSettingsCommand.Execute(null);
                ((SettingsViewModel)s.Current).WalletRpcBinaryPath = "/somewhere/monero-wallet-rpc";
            }),
            ("the question of Settings", (s, _) =>
            {
                s.OpenSettingsCommand.Execute(null);
                ((SettingsViewModel)s.Current).DestroyConfirm.AskAsync(20);
            }),
            ("Add wallet", (_, p) => p.AddWalletCommand.Execute(null)),
            ("the backup check of Add wallet", (s, p) =>
            {
                p.AddWalletCommand.Execute(null);
                ((AddWalletViewModel)s.Current).ShowVerifyOverlay = true;
            }),
            ("Settings over Add wallet", (s, p) =>
            {
                p.AddWalletCommand.Execute(null);
                s.OpenSettingsCommand.Execute(null);
            }),
            ("the secure wallet screen", (_, p) => p.RequestSecureWallet()),
            ("the address sheet of a secure wallet", (s, p) =>
            {
                p.RequestSecureWallet();
                ((SecureWalletViewModel)s.Current).ShowConfirm = true;
            }),
        ];
        foreach ((string name, Action<MainWindowViewModel, ProfileViewModel> go) in places)
        {
            ProfileViewModel profile = SecureDemoProfile();
            var shell = new MainWindowViewModel(new UnlockViewModel());
            shell.AttachProfile(profile);
            int locks = 0;
            Task? ended = null;
            profile.Locking += closing => (locks, ended) = (locks + 1, closing);
            var window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
            window.Show();
            Pump(120);
            try
            {
                go(shell, profile);
                Pump(120);
                if (!profile.IsLocked && locks > 0)
                {
                    failed.Add(name + ": locked before the key");
                }

                PressLock(window);
                ViewModelBase after = shell.Current;
                bool locked = locks == 1 && profile.IsLocked && after is UnlockViewModel && !shell.SettingsOpen;
                PressLock(window); // on the lock screen
                if (!locked || locks != 1 || !ReferenceEquals(shell.Current, after) || ended is null || !Finished(ended, 30) || ended.IsFaulted)
                {
                    failed.Add($"{name}: locked {locks} times, on {after.GetType().Name}, then {shell.Current.GetType().Name}, ended={ended?.Status.ToString() ?? "never begun"}");
                }
            }
            finally
            {
                window.Close();
            }
        }

        // A window that belongs to the program's (its own window for choosing files, for example) is no refuge from the key.
        ProfileViewModel behind = SecureDemoProfile();
        var owner = new MainWindowViewModel(new UnlockViewModel());
        owner.AttachProfile(behind);
        var main = new MainWindow { DataContext = owner, Width = 1080, Height = 760 };
        main.Show();
        var child = new Window { Content = new TextBox(), Width = 400, Height = 300 };
        child.Show(main);
        Pump(120);
        PressLock(child);
        if (!behind.IsLocked || owner.Current is not UnlockViewModel)
        {
            failed.Add("a window in front of the program's: on " + owner.Current.GetType().Name);
        }

        child.Close();
        main.Close();

        // Nothing is open: the create screen keeps what was typed.
        var create = (CreateWalletViewModel)CreateVaultWithSeed();
        string words = create.RealMnemonic;
        Window first = ShowScreen(create);
        PressLock(first);
        if (create.RealMnemonic != words || !create.RealSeedGenerated)
        {
            failed.Add("with no vault open the key took the new seed away");
        }

        first.Close();
        Expect(failed.Count == 0, "Lock key ok: it locks once from every screen, sheet and window of an open vault, and does nothing while none is open.",
            "Lock key: " + string.Join("; ", failed));
    }

    // ------------------------------------------------------------------ the focus on an open sheet

    private static Control? FocusOf(TopLevel window) => window.FocusManager?.GetFocusedElement() as Control;

    private static bool IsOn(Visual sheet, Control? focused) => focused is not null && (ReferenceEquals(sheet, focused) || sheet.IsVisualAncestorOf(focused));

    /// <summary>The buttons of the sheets on which the focus may be put: the ones that close or answer no.</summary>
    private static readonly string[] SoundButtons =
    [
        "Manage.Close", "AddWallet.ConfirmNo", "Confirm.No", "Secure.ConfirmNo", "Settings.Lockout.DestroyConfirm.Cancel", "Sync.ChooseAnother", "HistoryExport.Rows.All",
    ];

    private static bool IsSound(Control? focused) => focused is not null && (focused is not Button || SoundButtons.Contains(IdOf(focused)));

    /// <summary>Presses Tab and Shift+Tab and returns where they went that is not on <paramref name="sheet"/>.</summary>
    private static string TabsLeaving(Window window, Visual sheet)
    {
        var left = new List<string>();
        foreach (RawInputModifiers way in new[] { RawInputModifiers.None, RawInputModifiers.Shift })
        {
            for (int i = 0; i < 4; i++)
            {
                window.KeyPressQwerty(PhysicalKey.Tab, way);
                window.KeyReleaseQwerty(PhysicalKey.Tab, way);
                Dispatcher.UIThread.RunJobs();
                if (!IsOn(sheet, FocusOf(window)))
                {
                    left.Add(Describe(FocusOf(window)));
                }
            }
        }

        return string.Join(", ", left);
    }

    /// <summary>Each sheet of the program: whichever of its controls has the focus as it is disabled or hidden, the focus stays on
    /// the sheet, on something that sends, removes and destroys nothing, for a keyboard as for a mouse user. Tab stays on the
    /// sheet also from nothing, and Esc closes it.</summary>
    private static void CheckEverySheetKeepsTheFocus()
    {
        var failed = new List<string>();
        static (Window, Func<bool>) On(ViewModelBase screen, Func<bool> open) => (ShowScreen(screen), open);
        (string Name, Func<(Window Window, Func<bool> IsOpen)> Open)[] sheets =
        [
            ("send review", () =>
            {
                var vm = (WalletViewModel)WalletSendConfirm();
                return On(vm, () => vm.ShowSendConfirm);
            }),
            ("manage", () =>
            {
                WalletViewModel vm = Wallet();
                vm.OpenManageCommand.Execute(null);
                vm.ManageSection = 3;
                return On(vm, () => vm.ShowManage);
            }),
            ("history export", () =>
            {
                WalletViewModel vm = Wallet();
                vm.ExportHistoryCommand.Execute(null);
                return On(vm, () => vm.ExportSheet is not null);
            }),
            ("offline review", () =>
            {
                WalletViewModel vm = OfflineTools(1, offline: true);
                vm.ShowReview(OfflineReviewOf());
                return On(vm, () => vm.OfflineSheet is not null);
            }),
            ("synced folder", () =>
            {
                var vm = (CreateWalletViewModel)CreateVaultWithSeed();
                vm.Backups.Begin(() => "words", MoneroNetwork.Mainnet, () => { });
                _ = vm.Backups.AskAsync(OneDriveFolder);
                return On(vm, () => vm.Backups.Sync.Question is not null);
            }),
            ("encrypted backup", () =>
            {
                var vm = (CreateWalletViewModel)CreateVaultWithSeed();
                vm.SaveEncryptedBackupCommand.Execute(null);
                return On(vm, () => vm.Backups.Encrypted is not null);
            }),
            ("backup check of Create", () =>
            {
                var vm = (CreateWalletViewModel)CreateVaultWithSeed();
                vm.ShowVerifyOverlay = true;
                return On(vm, () => vm.ShowVerifyOverlay);
            }),
            ("address of Create", () =>
            {
                var vm = (CreateWalletViewModel)CreateVaultWithSeed();
                (vm.ConfirmRealAddress, vm.ShowAddressConfirm) = (SampleAddress('5', 40), true);
                return On(vm, () => vm.ShowAddressConfirm);
            }),
            ("backup check of Add wallet", () =>
            {
                var vm = (AddWalletViewModel)AddWalletNewWithSeed();
                vm.ShowVerifyOverlay = true;
                return On(vm, () => vm.ShowVerifyOverlay);
            }),
            ("address of Add wallet", () =>
            {
                var vm = (AddWalletViewModel)AddWalletConfirm();
                return On(vm, () => vm.ShowConfirm);
            }),
            ("address of a secure wallet", () =>
            {
                var vm = new SecureWalletViewModel(SecureDemoProfile()) { ShowConfirm = true };
                return On(vm, () => vm.ShowConfirm);
            }),
            ("question of Settings", () =>
            {
                var vm = new SettingsViewModel { Section = SettingsSection.Security };
                _ = vm.DestroyConfirm.AskAsync(20);
                return On(vm, () => vm.DestroyConfirm.IsOpen);
            }),
        ];
        foreach ((string name, Func<(Window, Func<bool>)> open) in sheets)
        {
            foreach (bool byKeyboard in new[] { true, false })
            {
                string how = name + (byKeyboard ? " (keyboard)" : " (mouse)");
                (Window window, Func<bool> isOpen) = open();
                try
                {
                    // The sheet was open before its view was made, as after Settings close over one, and has the focus all the same.
                    Border? sheet = FocusOf(window)?.GetVisualAncestors().OfType<Border>().FirstOrDefault(b => KeyboardNavigation.GetTabNavigation(b) == KeyboardNavigationMode.Cycle);
                    if (sheet is null || !IsSound(FocusOf(window)))
                    {
                        failed.Add($"{how}: it opened with the focus on {Describe(FocusOf(window))}");
                        continue;
                    }

                    Control start = FocusOf(window)!;
                    foreach (Control control in sheet.GetVisualDescendants().OfType<Control>().Where(c => c is { Focusable: true, IsEffectivelyEnabled: true, IsEffectivelyVisible: true }).ToList())
                    {
                        if (ReferenceEquals(control, start) || !control.Focus(byKeyboard ? NavigationMethod.Tab : NavigationMethod.Pointer))
                        {
                            continue;
                        }

                        bool hides = control is Button;
                        control.SetCurrentValue(hides ? Visual.IsVisibleProperty : InputElement.IsEnabledProperty, false);
                        Dispatcher.UIThread.RunJobs();
                        if (!IsOn(sheet, FocusOf(window)) || !IsSound(FocusOf(window)))
                        {
                            failed.Add($"{how}: with {Describe(control)} gone the focus is on {Describe(FocusOf(window))}");
                        }

                        control.SetCurrentValue(hides ? Visual.IsVisibleProperty : InputElement.IsEnabledProperty, true);
                        Dispatcher.UIThread.RunJobs();
                    }

                    if (!byKeyboard)
                    {
                        continue; // the keys are the same for both
                    }

                    // From nothing, and from the title bar, Tab comes back.
                    foreach (string elsewhere in new[] { "nothing", "Shell.Minimize" })
                    {
                        window.FocusManager!.Focus(elsewhere == "nothing" ? null : FindIn<Button>(window, elsewhere));
                        Dispatcher.UIThread.RunJobs();
                        if (TabsLeaving(window, sheet) is { Length: > 0 } left)
                        {
                            failed.Add($"{how}: Tab from {elsewhere} went to {left}");
                        }
                    }

                    window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
                    Dispatcher.UIThread.RunJobs();
                    if (isOpen())
                    {
                        failed.Add($"{how}: Esc no longer closes it");
                    }
                }
                finally
                {
                    window.Close();
                }
            }
        }

        Expect(failed.Count == 0, "Sheet focus ok: on each of the twelve sheets the focus stays on the sheet when its control goes, never lands on a button that acts, and Tab and Esc go on working.",
            "Sheet focus: " + string.Join("; ", failed));
    }

    /// <summary>Tells the window that it went to the background ("Deactivated") or is in use again ("Activated"), which the
    /// headless platform never says by itself.</summary>
    private static void SystemSays(Window window, string what) =>
        ((Action)typeof(Avalonia.Platform.IWindowBaseImpl).GetProperty(what, System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic)!
            .GetValue(window.PlatformImpl)!)();

    /// <summary>The ways a control goes away in use: the seed is shown, a password is refused, a warning of the review is closed,
    /// and an encrypted backup cannot be saved. The keyboard goes on from the place it was, and for a mouse user nothing
    /// scrolls.</summary>
    private static void CheckFocusAfterTheControlIsGone()
    {
        var failed = new List<string>();
        void Holds(Window window, string what, params string[] expected)
        {
            string on = IdOf(FocusOf(window));
            if (!expected.Contains(on))
            {
                failed.Add($"{what}: the focus is on {Describe(FocusOf(window))}, not on {string.Join(" or ", expected)}");
            }
        }

        ProfileViewModel profile = SecureDemoProfile();
        profile.PasswordCheckForCheck = typed => new string(typed) == "right";
        (WalletViewModel wallet, Window window) = OpenInfoSheet(profile, profile.Profile.Wallets[0]);
        try
        {
            foreach (bool byKeyboard in new[] { true, false })
            {
                Button info = Find<Button>(window, "Manage.Backup.Info");
                if (byKeyboard)
                {
                    info.Focus(NavigationMethod.Tab);
                    Press(window, PhysicalKey.Enter);
                }
                else
                {
                    ClickAt(window, info);
                }

                HelpNote note = info.FindAncestorOfType<HelpNote>()!;
                bool opened = note.IsDetailOpen;
                Holds(window, "an explanation is open", "Manage.Backup.Info");
                Press(window, PhysicalKey.Escape);
                if (!opened || note.IsDetailOpen || !wallet.ShowManage)
                {
                    failed.Add($"an explanation: opened={opened}, open after Esc={note.IsDetailOpen}, Manage open={wallet.ShowManage}");
                }

                Holds(window, "an explanation is closed", "Manage.Backup.Info");
            }

            wallet.RevealPassword.Set("wrong");
            Find<Button>(window, "Manage.Reveal").Focus(NavigationMethod.Tab);
            Press(window, PhysicalKey.Enter);
            if (!wallet.ManageNotice.StartsWith("Wrong password.", StringComparison.Ordinal))
            {
                failed.Add($"a wrong password: '{wallet.ManageNotice}'");
            }

            Holds(window, "a wrong password", "Manage.RevealPassword", "Manage.Reveal");
            Find<Button>(window, "Manage.Reveal").Focus(NavigationMethod.Tab);
            wallet.RevealPassword.Set("right");
            Press(window, PhysicalKey.Enter);
            Holds(window, "the seed is shown", "Manage.Tab.Backup");
            if (!wallet.SecretsShown)
            {
                failed.Add("the seed was not shown");
            }

            Press(window, PhysicalKey.Escape);
            if (wallet.ShowManage)
            {
                failed.Add("the seed is shown: Esc does not close Manage");
            }
        }
        finally
        {
            window.Close();
        }

        foreach (bool byKeyboard in new[] { true, false })
        {
            var sending = (WalletViewModel)WalletSendConfirm();
            sending.SendFeeWarning = string.Join(' ', Enumerable.Repeat("The network fee is unusually high for this payment.", 12)); // a sheet much longer than the window
            var review = new MainWindow { DataContext = new MainWindowViewModel(sending), Width = 900, Height = 560 };
            review.Show();
            Settle();
            try
            {
                var close = Find<Button>(review, "SendConfirm.Irreversible.Dismiss");
                ScrollViewer scroll = close.FindAncestorOfType<ScrollViewer>()!;
                scroll.Offset = new Vector(0, scroll.Extent.Height);
                Settle();
                if (byKeyboard)
                {
                    close.Focus(NavigationMethod.Tab);
                    Press(review, PhysicalKey.Enter);
                }
                else
                {
                    ClickAt(review, close);
                }

                bool stays = byKeyboard || Math.Abs(scroll.Offset.Y - Math.Max(0, scroll.Extent.Height - scroll.Viewport.Height)) < 1;
                double heading = Find<Control>(review, "SendConfirm.Heading").TranslatePoint(default, scroll)!.Value.Y; // above the view for a mouse user, who did not scroll
                if (OnScreen(review, "SendConfirm.Irreversible") || !stays || (!byKeyboard && heading > -40))
                {
                    failed.Add($"a warning closed by {(byKeyboard ? "keyboard" : "mouse")}: still shown={OnScreen(review, "SendConfirm.Irreversible")}, scrolled to {scroll.Offset.Y} of {scroll.Extent.Height - scroll.Viewport.Height}, heading at {heading}");
                }

                Holds(review, "a warning of the review is closed by " + (byKeyboard ? "keyboard" : "mouse"), byKeyboard ? "SendConfirm.Recipient" : "SendConfirm.Heading");
                Press(review, PhysicalKey.Escape);
                if (sending.ShowSendConfirm)
                {
                    failed.Add("Esc does not cancel the review");
                }
            }
            finally
            {
                review.Close();
            }
        }

        // The sheet is disabled while it works, so nothing on it can hold the focus until it is done.
        EncryptedSeedBackup.ParametersForTesting.Value = CheapBackupKdf;
        var create = (CreateWalletViewModel)CreateVaultWithSeed();
        create.RealVerified = false;
        Window form = ShowScreen(create);
        try
        {
            var writing = new TaskCompletionSource();
            create.Backups.PickWriter = _ => Task.FromResult<Func<byte[], Task>?>(_ => writing.Task);
            create.SaveEncryptedBackupCommand.Execute(null);
            Settle();
            EncryptedBackupViewModel sheet = create.Backups.Encrypted!;
            sheet.Passphrase.Set(BackupPassphrase);
            sheet.Confirm.Set(BackupPassphrase);
            Border card = Find<Border>(form, "EncryptedBackup.Sheet");

            // The question over this sheet closes, and the field it would give the focus back to cannot take it any more.
            SecretTextBox repeat = Find<SecretTextBox>(form, "EncryptedBackup.PassphraseConfirm");
            repeat.Focus(NavigationMethod.Tab);
            _ = create.Backups.AskAsync(OneDriveFolder);
            Settle();
            Holds(form, "the question over the sheet", "Sync.ChooseAnother");
            repeat.SetCurrentValue(InputElement.IsEnabledProperty, false);
            Press(form, PhysicalKey.Escape);
            Holds(form, "the question over the sheet is closed", "EncryptedBackup.Passphrase");
            repeat.SetCurrentValue(InputElement.IsEnabledProperty, true);

            // Another program is in front (a password manager, a file window): nothing moves until this one is used again.
            Button cancel = Find<Button>(form, "EncryptedBackup.Cancel");
            cancel.Focus(NavigationMethod.Pointer);
            SystemSays(form, "Deactivated");
            cancel.SetCurrentValue(InputElement.IsEnabledProperty, false);
            Settle();
            if (FocusOf(form) is { } moved)
            {
                failed.Add("the focus moved in a window in the background, to " + Describe(moved));
            }

            SystemSays(form, "Activated");
            Settle();
            Holds(form, "the window is used again", "EncryptedBackup.Passphrase");
            cancel.SetCurrentValue(InputElement.IsEnabledProperty, true);
            Button save = Find<Button>(form, "EncryptedBackup.Save");
            save.Focus(NavigationMethod.Tab);
            Press(form, PhysicalKey.Enter);
            Finished(Task.Run(async () => { while (!sheet.Busy) { await Task.Delay(5); } }), 20);
            for (int i = 0; i < 4; i++)
            {
                Press(form, PhysicalKey.Tab);
                if (FocusOf(form) is { } behind)
                {
                    failed.Add("Tab while the backup is written: on " + Describe(behind));
                }
            }

            writing.SetException(new IOException("the drive is full"));
            Finished(Task.Run(async () => { while (sheet.Busy) { await Task.Delay(5); } }), 20);
            Settle();
            Holds(form, "the backup could not be saved", "EncryptedBackup.Passphrase", "EncryptedBackup.PassphraseConfirm");
            if (sheet.Error != EncryptedBackupViewModel.NotSavedText || TabsLeaving(form, card) is { Length: > 0 })
            {
                failed.Add($"the backup could not be saved: '{sheet.Error}', or Tab left the sheet");
            }

            Press(form, PhysicalKey.Escape);
            if (create.Backups.Encrypted is not null)
            {
                failed.Add("the backup could not be saved: Esc does not close the sheet");
            }
        }
        finally
        {
            EncryptedSeedBackup.ParametersForTesting.Value = null;
            form.Close();
        }

        Expect(failed.Count == 0, "Focus after a change ok: the keyboard goes on where it was when the seed shows, a warning closes or a backup cannot be saved, and a mouse user sees nothing scroll.",
            "Focus after a change: " + string.Join("; ", failed));
    }

    /// <summary>Settings take the focus as they open, so Esc closes them at once, and keep it while a button is disabled for its
    /// work. A Manage sheet they opened over has the focus again when they close.</summary>
    private static void CheckSettingsTakeTheFocus() => WithOwnSettings((_, _, _) =>
    {
        var failed = new List<string>();
        ProfileViewModel profile = SecureDemoProfile();
        var shell = new MainWindowViewModel(new UnlockViewModel());
        shell.AttachProfile(profile);
        var window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
        window.Show();
        Settle();
        try
        {
            ClickAt(window, Find<Button>(window, "Shell.Settings"));
            string onOpen = IdOf(FocusOf(window));
            Press(window, PhysicalKey.Escape);
            if (onOpen != "Settings.Section.Backend" || shell.Current is not WalletViewModel)
            {
                failed.Add($"opened with the mouse: focus on '{onOpen}', Esc led to {shell.Current.GetType().Name}");
            }
            else
            {
                profile.Active!.OpenManageCommand.Execute(null);
                Settle();
                ClickAt(window, Find<Button>(window, "Shell.Settings"));
                Press(window, PhysicalKey.Escape);
                if (IdOf(FocusOf(window)) != "Manage.Close")
                {
                    failed.Add("back over Manage: focus on " + Describe(FocusOf(window)));
                }
            }

            // Change password is disabled while it works, here for as long as the last lock is still writing the vault.
            window.Close();
            var hold = new TaskCompletionSource();
            var settings = new SettingsViewModel(null, hold.Task, passwordChecked: true) { Section = SettingsSection.Vault, VaultExists = true };
            settings.CurrentPassword.Set("old password 1");
            settings.NewPassword.Set(BackupPassphrase);
            settings.NewPasswordConfirm.Set(BackupPassphrase);
            window = (MainWindow)ShowSettings(settings);
            Find<Button>(window, "Settings.ChangePassword").Focus(NavigationMethod.Tab);
            Press(window, PhysicalKey.Enter);
            string during = IdOf(FocusOf(window));
            bool busy = settings.Busy;
            hold.SetResult();
            Finished(Task.Run(async () => { while (settings.Busy) { await Task.Delay(5); } }), 30);
            Settle();
            bool closed = false;
            settings.Closed += () => closed = true;
            string after = IdOf(FocusOf(window));
            Press(window, PhysicalKey.Escape);
            if (!busy || during != "Settings.NewPasswordConfirm" || after != during || !closed)
            {
                failed.Add($"a password change: working={busy}, focus on '{during}', then on '{after}', Esc closes={closed}");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0, "Settings focus ok: they take the focus as they open, keep it while a button works, and Esc closes them at any time.",
            "Settings focus: " + string.Join("; ", failed));
    });

    // ------------------------------------------------------------------ messages

    /// <summary>When the system refuses the memory of a password check or of the key of a backup, each command that derives one
    /// says so and leaves everything as it was, and nothing leaves the command, which would end the program.</summary>
    private static void CheckRefusedKeyDerivationIsSaid()
    {
        var failed = new List<string>();
        const string Says = "The password could not be checked: there is not enough free memory. Close other programs and try again.";
        void Refused(string what, Task command, Func<string> said, string expected, Func<bool> asBefore)
        {
            if (!Finished(command, 30) || command.IsFaulted || said() != expected || !asBefore())
            {
                failed.Add($"{what}: '{said()}', {(command.IsFaulted ? "threw " + command.Exception!.InnerException!.GetType().Name : "ended")}, as before={asBefore()}");
            }
        }

        WalletViewModel vm = Wallet();
        int wallets = vm.Profile.Wallets.Count;
        vm.Profile.PasswordCheckForCheck = _ => throw new InsufficientMemoryException();
        vm.OpenManageCommand.Execute(null);
        vm.RevealPassword.Set("password");
        Refused("Show seed", vm.RevealSecretsCommand.ExecuteAsync(null), () => vm.ManageNotice, Says, () => vm is { ShowManage: true, KeysHidden: true, ManageNoticeIsError: true });
        vm.ManageNotice = string.Empty;
        vm.RevealPassword.Set("password");
        Refused("Show wallet info", vm.ShowInfoCommand.ExecuteAsync(null), () => vm.ManageNotice, Says, () => vm is { ShowManage: true, KeysHidden: true });
        vm.ManageNotice = string.Empty;
        vm.RemoveConfirmName = vm.WalletName;
        vm.RemovePassword.Set("password");
        Refused("Remove", vm.RemoveWalletCommand.ExecuteAsync(null), () => vm.ManageNotice, Says, () => vm.ShowManage && vm.Profile.Wallets.Count == wallets && ReferenceEquals(vm.Profile.Active, vm));

        WalletViewModel signer = OfflineTools(1, offline: true);
        signer.Profile.PasswordCheckForCheck = _ => throw new InsufficientMemoryException();
        signer.ShowReview(OfflineReviewOf());
        OfflineSheetViewModel review = signer.OfflineSheet!;
        Pump(900);
        review.Password.Set("password");
        Refused("Sign", review.ConfirmCommand.ExecuteAsync(null), () => review.Problem, Says, () => ReferenceEquals(signer.OfflineSheet, review) && !signer.HasOfflineFile);

        var create = (CreateWalletViewModel)CreateVaultWithSeed();
        create.RealBackedUp = false;
        bool written = false;
        create.Backups.PickWriter = _ => Task.FromResult<Func<byte[], Task>?>(_ =>
        {
            written = true;
            return Task.CompletedTask;
        });
        create.SaveEncryptedBackupCommand.Execute(null);
        EncryptedBackupViewModel sheet = create.Backups.Encrypted!;
        sheet.SealingForCheck = () => throw new InsufficientMemoryException();
        sheet.Passphrase.Set(BackupPassphrase);
        sheet.Confirm.Set(BackupPassphrase);
        Refused("Save encrypted backup", sheet.SaveCommand.ExecuteAsync(null), () => sheet.Error, EncryptedBackupViewModel.NeedsMemoryText,
            () => !written && !sheet.Busy && ReferenceEquals(create.Backups.Encrypted, sheet) && !create.RealBackedUp && sheet.Passphrase.Length == BackupPassphrase.Length);

        // Anything else that goes wrong there keeps the sheet as well.
        sheet.SealingForCheck = () => throw new InvalidOperationException("something else");
        Refused("Save encrypted backup, another failure", sheet.SaveCommand.ExecuteAsync(null), () => sheet.Error, EncryptedBackupViewModel.NotSavedText, () => !written && ReferenceEquals(create.Backups.Encrypted, sheet));
        Expect(failed.Count == 0, "Refused memory ok: Show seed, Show wallet info, Remove, Sign and Save encrypted backup say so and change nothing.",
            "Refused memory: " + string.Join("; ", failed));
    }

    /// <summary>Tor saved over an open wallet says that the wallet stays on its connection, also while Tor is not installed or waits
    /// for its bridges. The bridge panel says nothing of a restart while No connection keeps Tor off.</summary>
    private static void CheckTorChosenOverAnOpenWallet(string outDir) => WithOwnSettings((s, starts, _) =>
    {
        const string Stay = "Wallets that are open keep the connection they started with until you lock.";
        var failed = new List<string>();
        foreach (bool walletOpen in new[] { true, false })
        {
            foreach (string tor in new[] { "missing", "bridges unknown" })
            {
                (s.StayOffline, s.UseBuiltInTor, s.BridgesUnknown, s.TorBridgeMode) = (false, false, tor == "bridges unknown", string.Empty);
                RemoveSampleTor();
                if (tor == "bridges unknown")
                {
                    PlaceSampleTor(true);
                }

                var vm = new SettingsViewModel(walletOpen ? SecureDemoProfile() : null) { NetworkMode = 1, Section = SettingsSection.Network };
                Window window = ShowSettings(vm);
                Run(vm.SaveCommand.ExecuteAsync(null));
                TorSettles();
                bool named = vm.SavedMessage.Contains(tor == "missing" ? "Tor is not installed yet" : "Tor waits until you choose your bridges", StringComparison.Ordinal);
                if (!named || vm.SavedMessage.Contains(Stay, StringComparison.Ordinal) != walletOpen || vm.SavedMessageOk || !s.UseBuiltInTor)
                {
                    failed.Add($"Tor {tor}, wallet open={walletOpen}: '{vm.SavedMessage}'");
                }

                if (walletOpen)
                {
                    SaveFrame(window, outDir, "settings-tor-over-wallet-" + tor.Replace(' ', '-'));
                    Run(vm.SaveCommand.ExecuteAsync(null));
                    if (vm.SavedMessage.Contains(Stay, StringComparison.Ordinal))
                    {
                        failed.Add($"Tor {tor}: a save that changes no route says it as well: '{vm.SavedMessage}'");
                    }
                }

                window.Close();
            }
        }

        // The message about the bridges goes with the choice. What it said about the open wallet stays, since that is still so.
        (s.UseBuiltInTor, s.BridgesUnknown, s.TorBridgeMode) = (false, true, string.Empty);
        var waits = new SettingsViewModel(SecureDemoProfile()) { NetworkMode = 1, Section = SettingsSection.Network };
        Run(waits.SaveCommand.ExecuteAsync(null));
        string before = waits.SavedMessage;
        waits.Bridges.ModeIndex = 0;
        waits.Bridges.ApplyCommand.Execute(null);
        TorSettles();
        if (!before.Contains(Stay, StringComparison.Ordinal) || !waits.SavedMessageOk
            || waits.SavedMessage != "Settings are saved. " + Stay + " Lock and unlock to move them to the new one.")
        {
            failed.Add($"after the choice: '{before}' became '{waits.SavedMessage}'");
        }

        foreach (string saved in new[] { "No connection", "Direct", "Built-in Tor" })
        {
            foreach (bool installed in new[] { true, false })
            {
                PlaceSampleTor(true);
                if (!installed)
                {
                    RemoveSampleTor();
                }

                foreach (bool bridges in new[] { true, false })
                {
                    (s.StayOffline, s.UseBuiltInTor) = (saved == "No connection", saved != "Direct"); // No connection leaves the route before it
                    (s.BridgesUnknown, s.TorBridgeMode, s.TorBridges) = (!bridges, string.Empty, []);
                    starts.Clear();
                    var panel = new SettingsViewModel { NetworkMode = 1, Section = SettingsSection.Network };
                    panel.Bridges.ModeIndex = bridges ? 4 : 0;
                    panel.Bridges.PastedText = bridges ? "192.0.2.50:9001" : string.Empty;
                    panel.Bridges.ApplyCommand.Execute(null);
                    TorSettles();
                    string says = (saved != "Built-in Tor", installed) switch
                    {
                        (true, true) => $"Saved. Tor starts {(bridges ? "through 1 bridge" : "without bridges")} once Built-in Tor is saved.",
                        (true, false) => $"Saved. Tor starts {(bridges ? "through these bridges" : "without bridges")} once it is installed and Built-in Tor is saved.",
                        (false, true) => $"Saved. Tor restarts {(bridges ? "through 1 bridge" : "without bridges")}.",
                        _ => $"Saved. Tor starts {(bridges ? "through these bridges" : "without bridges")} once it is installed.",
                    };
                    if (panel.Bridges.Result != says || (saved != "Built-in Tor" && starts.Count > 0))
                    {
                        failed.Add($"{saved} saved, tor installed={installed}, bridges={bridges}: '{panel.Bridges.Result}', starts {starts.Count}");
                    }
                }
            }
        }

        Expect(failed.Count == 0, "Tor over an open wallet ok: Save says that the wallet stays on its connection, and the bridge panel promises no restart under No connection.",
            "Tor over an open wallet: " + string.Join("; ", failed));
    });

    /// <summary>An https:// address whose port speaks plain HTTP shows no certificate. Test and the startup screen report the failure
    /// and do not call such a node usable, and the startup screen goes on asking.</summary>
    private static void CheckNodeWithoutACertificate() => WithOwnSettings((s, _, _) =>
    {
        using var node = new PlainHttpNode();
        const string Address = "https://node.example:18089"; // not on this computer, where any certificate will do
        s.ProxyAddress = node.Address;
        var settings = new SettingsViewModel { DefaultDaemonAddress = Address };
        Run(settings.TestDaemonCommand.ExecuteAsync(null), 60);
        int bySettings = node.Connections;
        var startup = new StartupViewModel(preview: true);
        Run(startup.ReachNodeAsync(Address, node.Address), 60);
        Expect(!settings.DaemonTestOk && settings.DaemonTestResult.Length > 0 && !settings.DaemonTestResult.Contains("certificate that no authority", StringComparison.Ordinal)
               && !settings.DaemonTestResult.Contains("can still use it", StringComparison.Ordinal) && bySettings == 2
               && startup.Detail.EndsWith("(try 5 of 5)", StringComparison.Ordinal),
            "No certificate ok: a node that shows none is not called usable by Test, and the startup screen keeps asking it.",
            $"No certificate: Test '{settings.DaemonTestResult}' after {bySettings} connections, startup '{startup.Detail}'");
    });

    /// <summary>Stands in for the user's SOCKS proxy and for a node behind it that answers a TLS handshake in plain HTTP.</summary>
    private sealed class PlainHttpNode : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private int _connections;

        public PlainHttpNode()
        {
            _listener.Start();
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    TcpClient client = await _listener.AcceptTcpClientAsync();
                    _ = Task.Run(() => ServeAsync(client));
                }
            });
        }

        public string Address => $"127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

        public int Connections => Volatile.Read(ref _connections);

        private async Task ServeAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    Interlocked.Increment(ref _connections);
                    NetworkStream stream = client.GetStream();
                    _ = await stream.ReadAsync(new byte[512]); // the request to the proxy
                    await stream.WriteAsync(new byte[] { 0, 0x5A, 0, 0, 0, 0, 0, 0 });
                    _ = await stream.ReadAsync(new byte[4096]); // the handshake
                    await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
                }
                catch (IOException)
                {
                    // the program ended the connection
                }
            }
        }

        public void Dispose() => _listener.Stop();
    }

    /// <summary>Settings that are open follow the lock watch: when it stops working while they show, the row says so, and says no
    /// more when it works again. Settings that were closed are not told any more.</summary>
    private static void CheckOpenSettingsFollowTheLockWatch()
    {
        var failed = new List<string>();
        ScreenLockMonitor.Report(session: true, sleep: true, problem: null);
        var vm = new SettingsViewModel { Section = SettingsSection.Security, LockWhenSystemLocks = true };
        Window window = ShowSettings(vm);
        bool closed = false;
        try
        {
            (bool? On, bool Enabled, string Text) Row() => (FindIn<ToggleSwitch>(window, "Settings.LockWhenSystemLocks")?.IsChecked, FindIn<ToggleSwitch>(window, "Settings.LockWhenSystemLocks")!.IsEnabled,
                OnScreen(window, "Settings.SystemLockProblem") ? TextOf(window, "Settings.SystemLockProblem") : string.Empty);
            (bool? On, bool Enabled, string Text) works = Row();
            ScreenLockMonitor.ReportLinux(new LinuxLockStatus(false, false, false, SystemLost: true, SessionLost: true), notice: false);
            Settle();
            (bool? On, bool Enabled, string Text) lost = Row();
            ScreenLockMonitor.ReportLinux(new LinuxLockStatus(true, true, true), notice: false);
            Settle();
            (bool? On, bool Enabled, string Text) back = Row();
            if (works != (true, true, "") || back != works || lost.On != false || lost.Enabled || !lost.Text.Contains("lost its connection to D-Bus", StringComparison.Ordinal) || !vm.LockWhenSystemLocks)
            {
                failed.Add($"at first {works}, lost {lost}, back {back}, setting kept={vm.LockWhenSystemLocks}");
            }

            window.Close();
            closed = true;
            int raised = 0;
            vm.PropertyChanged += (_, e) => raised += e.PropertyName == nameof(SettingsViewModel.SystemLockProblem) ? 1 : 0;
            ScreenLockMonitor.Report(session: true, sleep: false, problem: "x");
            Settle();
            if (raised > 0)
            {
                failed.Add("Settings that were closed still follow it");
            }
        }
        finally
        {
            ScreenLockMonitor.Report(session: true, sleep: true, problem: null);
            if (!closed)
            {
                window.Close();
            }
        }

        Expect(failed.Count == 0, "Lock watch in Settings ok: an open Settings screen shows when the watch stops working and when it works again.",
            "Lock watch in Settings: " + string.Join("; ", failed));
    }

    /// <summary>With Enhanced Security on in a program the system did not close, no backend starts. The three screens that check a seed,
    /// keys or a passphrase with one say that alone, and not that what was typed is wrong.</summary>
    private static void CheckRefusedBackendIsSaidAlone()
    {
        if (!OperatingSystem.IsLinux())
        {
            return; // only there a backend is refused
        }

        AppSettings settings = AppServices.Instance.Settings;
        (bool, bool, string) route = (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress);
        (bool, bool, bool) before = (ProcessHardening.Enabled, ProcessHardening.SelfProtected, ProcessHardening.InsideAccountNamespace);
        var said = new List<string>();
        string why;
        try
        {
            (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress) = (false, false, string.Empty);
            (ProcessHardening.Enabled, ProcessHardening.SelfProtected, ProcessHardening.InsideAccountNamespace) = (true, false, true);
            why = MoneroProcessManager.BackendNotClosedException.ForOpenProgram().Message;
            const string Nowhere = "http://127.0.0.1:1";

            var first = new CreateWalletViewModel();
            WalletCredentials seed = SampleProfile().Wallets[0];
            (seed.Mnemonic, seed.DaemonAddress) = (SampleSeed, Nowhere);
            Run(first.ValidateImportedSeedAddressAsync(seed, "seed", CancellationToken.None), 60);
            said.Add(first.Error);

            AddWalletViewModel add = AddWalletNew();
            (add.Mode, add.ImportMnemonic, add.Name, add.DaemonAddress) = (1, SampleSeed, "Imported", Nowhere);
            Run(add.AddCommand.ExecuteAsync(null), 60);
            said.Add(add.Error);

            ProfileViewModel profile = SecureDemoProfile();
            profile.SecureBase()!.DaemonAddress = Nowhere;
            var secure = new SecureWalletViewModel(profile) { RestoreMode = 0 };
            secure.Passphrase.Set("rainy day lantern 9");
            secure.PassphraseConfirm.Set("rainy day lantern 9");
            Run(secure.OpenCommand.ExecuteAsync(null), 60);
            said.Add(secure.Error);
        }
        finally
        {
            (ProcessHardening.Enabled, ProcessHardening.SelfProtected, ProcessHardening.InsideAccountNamespace) = before;
            (settings.StayOffline, settings.UseBuiltInTor, settings.ProxyAddress) = route;
        }

        Expect(said.All(s => s == why), "Refused backend ok: the seed, the keys and the passphrase are not blamed when no backend may start.",
            $"Refused backend: said [{string.Join("] [", said)}]");
    }
}
