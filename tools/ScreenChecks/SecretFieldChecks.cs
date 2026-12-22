using System.ComponentModel;
using System.Reflection;
using System.Runtime.CompilerServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Shapes;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.VisualTree;
using CommunityToolkit.Mvvm.ComponentModel;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views.Wallet;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the secret fields, the start of Tor, Settings opened while locked, callouts that come back, and the
/// smaller behaviors around them.</summary>
internal static partial class Program
{
    private const string SampleSeed = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels " +
                                  "nabbing oyster pyramid duke vulture lukewarm tunnel efficient luggage gearbox glass tunnel";

    private static void CheckSecretFieldsAndCallouts(string outDir)
    {
        CheckSecretTextIsZeroed();
        CheckShownSecretsMaskAgain();
        CheckEyesOnLockAndSettings();
        CheckImportSeedsAreSecretFields(outDir);
        CheckLeftScreensDropTypedSecrets();
        CheckTorStartFailsCleanly();
        CheckOffFromCommandLineNotice();
        CheckLockedSettingsCloseWhenIdle();
        CheckSeedGenerationFollowsTheForm();
        CheckToastEndsQuietly();
        CheckClosingWindowTakesNoInput();
        CheckPinsThatCollide();
        CheckReserveProofWaitsLikeASend();
        CheckStartupWithUnreadSettings();
        CheckOtherWalletsAreKnown();
        CheckRemoveLeavesTheSwitcherAtOnce();
        CheckDismissedCalloutsReturn(outDir);
        CheckRejectedLinkNoteGoes();
        CheckSecondRecipientWarnsOnce();
        CheckSendTabFollowsOnlyOnScreen();
        CheckStartupGlowHonorsReducedMotion();
        CheckSeedGrids(outDir);
        CheckClosedWarningStaysAcrossARefresh();
        CheckRefusedTextIsSaid();
        CheckKeysOnTheEyeDoNotEdit();
        CheckTorRestartsStopForAFlakyTor();
        CheckSettingsFromAWalletLogsNothing();
        CheckShutdownDisablesTheWindow();
        CheckAPastedSeedLandsMasked();
        CheckSettingsEnterAfterTheEye();
    }

    /// <summary>Checks the close handler of the app. The first close disables the window and waits for the cleanup, a second
    /// close waits as well, and the window closes once the cleanup is done.</summary>
    private static void CheckShutdownDisablesTheWindow()
    {
        var window = new MainWindow { DataContext = new MainWindowViewModel(new UnlockViewModel()), Width = 1080, Height = 760 };
        bool closed = false;
        window.Closed += (_, _) => closed = true;
        window.Show();
        Settle();
        var cleanup = new TaskCompletionSource();
        int cleanups = 0;
        WalletApp.CloseAfterCleanup(window, () =>
        {
            cleanups++;
            return cleanup.Task;
        });
        window.Close();
        Settle();
        bool waitsDisabled = !closed && !window.IsEnabled && cleanups == 1;
        window.Close(); // the close button clicked again
        Settle();
        bool secondWaits = !closed && cleanups == 1;
        cleanup.SetResult();
        bool closesAfter = PumpUntil(() => closed, 5);
        Expect(waitsDisabled && secondWaits && closesAfter,
            "Shutdown ok: closing disables the window while the wallets stop, a second close waits, and the window closes after them.",
            $"Shutdown: waits disabled={waitsDisabled}, second close waits={secondWaits}, closes after={closesAfter} (cleanups {cleanups})");
    }

    /// <summary>Checks that a 25-word seed pasted into the masked import field, one word per line as in a backup file,
    /// reaches the form whole while the field stays masked.</summary>
    private static void CheckAPastedSeedLandsMasked()
    {
        AddWalletViewModel add = AddWalletNew();
        add.Mode = 1;
        Window w = ShowContent(new AddWalletView { DataContext = add });
        try
        {
            var box = (SecretTextBox)FindIn<TextBox>(w, "AddWallet.Seed")!;
            bool pasted = false;
            if (TopLevel.GetTopLevel(w)?.Clipboard is { } clipboard)
            {
                Run(clipboard.SetTextAsync(string.Join("\n", SampleSeed.Split(' '))));
                box.Focus();
                Settle();
                Tap(w, PhysicalKey.V, RawInputModifiers.Control);
                Run(Task.Delay(200));
                Settle();
                string typed = string.Join(' ', add.ImportMnemonic.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
                pasted = typed == SampleSeed && !box.RevealPassword && box.PasswordChar != default;
            }

            Expect(pasted,
                "Pasted seed ok: a 25-word seed pasted into the masked import field reaches the form whole and stays masked.",
                $"Pasted seed: '{add.ImportMnemonic.Length} chars', masked={!box.RevealPassword}");
        }
        finally
        {
            w.Close();
        }
    }

    /// <summary>Checks that in Settings a click on the eye of the password Save asks for keeps the typing in the box, so Enter
    /// then saves, takes the password, and leaves the field empty and masked again.</summary>
    private static void CheckSettingsEnterAfterTheEye()
    {
        var vm = new SettingsViewModel { VaultExists = true };
        Window window = ShowSettings(vm);
        try
        {
            vm.WalletRpcBinaryPath = "/opt/xrt-check/monero-wallet-rpc"; // another program, so Save takes the password
            Settle();
            vm.ConfirmPassword.Set("not-the-password-1");
            Pump(100);
            TextBox box = SettingsPart<TextBox>(window, "Settings.ConfirmPassword")!;
            ClickOn(window, SettingsPart<RevealButton>(window, "Settings.RevealConfirm")!);
            bool shownAndFocused = box.RevealPassword && box.IsFocused;
            Tap(window, PhysicalKey.Enter);
            Settle();
            bool taken = vm.ConfirmPassword.IsEmpty && !box.RevealPassword;
            PumpUntil(() => !vm.Busy, 30);
            Expect(shownAndFocused && taken,
                "Settings Enter ok: after a click on the eye, Enter in the password field saves and the field is emptied and masked.",
                $"Settings Enter: shown and focused={shownAndFocused}, taken by Save={taken} ('{vm.SavedMessage}')");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that opening Settings from each wallet tab with rows and closing it logs no binding error, because
    /// the row buttons reach the wallet through their tab, whose data context goes as the screen changes.</summary>
    private static void CheckSettingsFromAWalletLogsNothing()
    {
        WalletViewModel vm = Wallet();
        var shell = new MainWindowViewModel(vm);
        var window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
        window.Show();
        Settle();
        var logged = new List<string>();
        try
        {
            foreach (int tab in new[] { 0, 2, 3, 5 }) // Receive, History, Contacts, Coins
            {
                int before = BindingErrors.Count;
                SelectTab(window, tab);
                Settle();
                shell.Current = new SettingsViewModel();
                Settle();
                shell.Current = vm;
                Settle();
                logged.AddRange(BindingErrors.Skip(before).Select(e => $"tab {tab}: {e}"));
            }
        }
        finally
        {
            window.Close();
        }

        Expect(logged.Count == 0,
            "Settings from a wallet ok: going to Settings and back from each tab logs no binding error.",
            "Settings from a wallet: " + string.Join("; ", logged.Distinct().Take(4)));
    }

    /// <summary>Checks that a tor which connects and dies at once keeps counting its restarts and stops at the limit, while
    /// one that stayed connected for a minute gets them back.</summary>
    private static void CheckTorRestartsStopForAFlakyTor()
    {
        bool flakyCounts = TorController.RestartsSoFar(2, readySince: 10_000, now: 10_000 + 5_000) == 2;
        bool neverReadyCounts = TorController.RestartsSoFar(3, readySince: null, now: 99_000) == 3;
        bool stableResets = TorController.RestartsSoFar(3, readySince: 10_000, now: 10_000 + (long)TorController.StableAfter.TotalMilliseconds) == 0;
        Expect(flakyCounts && neverReadyCounts && stableResets,
            "Tor restarts ok: a tor that dies right after connecting uses up its restarts, and one that ran for a minute gets them back.",
            $"Tor restarts: flaky counts={flakyCounts}, never ready counts={neverReadyCounts}, stable resets={stableResets}");
    }

    /// <summary>Checks that with the focus on the eye of a field, Backspace, Delete and typed characters do not edit the
    /// field, for a password field and a seed field alike, while Space still works the eye.</summary>
    private static void CheckKeysOnTheEyeDoNotEdit()
    {
        var secret = new SecretText();
        var eye = new RevealButton();
        var box = new SecretTextBox { PasswordChar = '\u2022', Secret = secret, InnerRightContent = eye };
        var plainEye = new RevealButton();
        var plain = new SecretTextBox { PasswordChar = '\u2022', Text = "seed words here", InnerRightContent = plainEye };
        var window = new Window { Content = new StackPanel { Children = { box, plain } }, Width = 420, Height = 160 };
        window.Show();
        Settle();
        try
        {
            secret.Set("Kept-Pass7");
            Pump(50);
            eye.Focus();
            Pump(50);
            Tap(window, PhysicalKey.Backspace);
            Tap(window, PhysicalKey.Delete);
            window.KeyTextInput("x");
            Settle();
            bool passwordKept = new string(secret.Span) == "Kept-Pass7" && eye.IsFocused;
            Tap(window, PhysicalKey.Space);
            bool eyeWorks = box.RevealPassword;

            plainEye.Focus();
            Pump(50);
            Tap(window, PhysicalKey.Backspace);
            window.KeyTextInput("y");
            Settle();
            bool seedKept = plain.Text == "seed words here";
            Expect(passwordKept && eyeWorks && seedKept,
                "Eye keys ok: Backspace, Delete and typing with the focus on a field's eye leave the field unchanged, and Space works the eye.",
                $"Eye keys: password kept={passwordKept} ('{new string(secret.Span)}'), Space works the eye={eyeWorks}, seed kept={seedKept} ('{plain.Text}')");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that text refused by Enhanced Security is reported on screen once, in a closable notice that offers Settings.</summary>
    private static void CheckRefusedTextIsSaid()
    {
        var shell = new MainWindowViewModel(new UnlockViewModel());
        shell.EnhancedTextIgnored();
        shell.EnhancedTextIgnored();
        bool once = shell.HasNotice && shell.Notice == MainWindowViewModel.TextIgnoredNotice && !shell.Notice.Contains('\u2014');
        bool closable = shell.DismissNoticeCommand.CanExecute(null);
        shell.DismissNoticeCommand.Execute(null);
        Expect(once && closable && !shell.HasNotice,
            "Refused text ok: Enhanced Security reports the stopped text on screen in a closable notice.",
            $"Refused text: said once={once} ('{shell.Notice}'), closable={closable}, closed={!shell.HasNotice}");
    }

    /// <summary>Checks that a refresh which learns nothing new leaves a closed lookalike warning closed, even though each
    /// refresh notes the same addresses again every 20 seconds.</summary>
    private static void CheckClosedWarningStaysAcrossARefresh()
    {
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        try
        {
            SelectTab(window, 1);
            (string, string)[] known = [(SampleAddress('5', 81), "one of the addresses of this wallet"), (SampleAddress('5', 82), "an address you have paid before")];
            vm.NoteKnown(vm.AccountIndex, known);
            ContactRow carol = vm.Profile.Contacts.First(c => c.Name == "Mira");
            vm.SendAddress = Lookalike(carol.Address, 83);
            Settle();
            Border callout = Find<Border>(window, "Send.LookalikeCallout");
            bool shown = callout.IsEffectivelyVisible;
            CloseButtons.CloseButtonOf(callout)?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Settle();
            int raised = 0;
            vm.PropertyChanged += (_, e) => raised += e.PropertyName == nameof(WalletViewModel.SendAddressLookalike) ? 1 : 0;
            for (int i = 0; i < 3; i++)
            {
                vm.NoteKnown(vm.AccountIndex, known); // the same notes a refresh with nothing new makes
                Settle();
            }

            bool staysClosed = !callout.IsVisible && raised == 0;
            vm.NoteKnown(vm.AccountIndex, [(SampleAddress('5', 84), "one of the addresses of this wallet")]);
            bool newRaises = raised == 1;
            Expect(shown && staysClosed && newRaises,
                "Refresh ok: a closed lookalike warning stays closed across refreshes that learn nothing new, and anything new is still reported.",
                $"Refresh: shown={shown}, stays closed={staysClosed} (raised {raised}), a new address raises={newRaises}");
        }
        finally
        {
            window.Close();
        }
    }

    private static char[] CharsOf(SecretText secret) =>
        (char[])typeof(SecretText).GetField("_chars", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(secret)!;

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static char[] AbandonedSecret()
    {
        var secret = new SecretText();
        secret.Set("abandoned-Secret-41");
        return CharsOf(secret);
    }

    /// <summary>Checks that the characters of a password field are zeroed when it is cleared, when it shrinks, and when an
    /// uncleared field is collected by its finalizer.</summary>
    private static void CheckSecretTextIsZeroed()
    {
        char[] abandoned = AbandonedSecret();
        bool heldBefore = new string(abandoned, 0, 9) == "abandoned";
        for (int i = 0; i < 3; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }

        bool zeroedWhenCollected = abandoned.All(c => c == '\0');

        var shrinking = new SecretText();
        shrinking.Set("abcdefgh");
        char[] chars = CharsOf(shrinking);
        shrinking.Replace(2, 6, ReadOnlySpan<char>.Empty);
        bool tailZeroed = new string(shrinking.Span) == "ab" && chars.Skip(2).Take(6).All(c => c == '\0');
        shrinking.Clear();
        bool clearedZeroed = chars.All(c => c == '\0');

        Expect(heldBefore && zeroedWhenCollected && tailZeroed && clearedZeroed,
            "Secret text ok: the characters of a password field are zeroed when cleared, when they shrink, and when an uncleared field is collected.",
            $"Secret text: held={heldBefore}, zeroed when collected={zeroedWhenCollected}, tail zeroed={tailZeroed}, cleared zeroed={clearedZeroed}");
    }

    /// <summary>Checks that a shown password is masked again when the screen empties its field (a submit, a lock), that its
    /// eye follows, and that masking leaves nothing of what was shown in the edit buffer of Avalonia.</summary>
    private static void CheckShownSecretsMaskAgain()
    {
        var secret = new SecretText();
        var eye = new RevealButton();
        var box = new SecretTextBox { PasswordChar = '\u2022', Secret = secret, InnerRightContent = eye };
        var plain = new SecretTextBox { PasswordChar = '\u2022' };
        var window = new Window { Content = new StackPanel { Children = { box, plain } }, Width = 400, Height = 160 };
        window.Show();
        Settle();
        try
        {
            secret.Set("Shown-Pass4");
            box.RevealPassword = true;
            Settle();
            bool shown = box.Text == "Shown-Pass4" && eye.IsChecked == true;
            secret.Clear(); // the same as Unlock, Save and Change password do with the typing
            Settle();
            bool maskedWhenEmptied = !box.RevealPassword && eye.IsChecked == false && string.IsNullOrEmpty(box.Text);

            const string Offset = "QuietOffset7Moss";
            plain.Focus();
            plain.RevealPassword = true;
            Settle();
            foreach (char c in Offset)
            {
                window.KeyTextInput(c.ToString());
            }

            Settle();
            bool typed = plain.Text == Offset && EditBufferHolds(Offset[..8]);
            plain.RevealPassword = false;
            Settle();
            bool scrubbed = !EditBufferHolds(Offset[..8]) && plain.Text == Offset;

            Expect(shown && maskedWhenEmptied && typed && scrubbed,
                "Masking ok: a shown password is masked again when the screen empties it, and masking a field wipes the edit buffer.",
                $"Masking: shown={shown}, masked when emptied={maskedWhenEmptied}, typed={typed}, buffer scrubbed={scrubbed}");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that Unlock, the Settings gate and Settings use the same eye as the other screens. A shown password is
    /// masked again when the focus leaves, when it is submitted and when another Settings group opens, and a click on the
    /// eye keeps the typing in the box so Enter still submits.</summary>
    private static void CheckEyesOnLockAndSettings()
    {
        var failed = new List<string>();
        foreach ((Func<ViewModelBase> make, string prefix) in new (Func<ViewModelBase>, string)[]
                 {
                     (() => new UnlockViewModel(), "Unlock"),
                     (() => new SettingsGateViewModel(System.IO.Path.Combine(System.IO.Path.GetTempPath(), "no-vault-here.dat")), "SettingsGate"),
                 })
        {
            ViewModelBase vm = make();
            SecretText password = vm is UnlockViewModel u ? u.Password : ((SettingsGateViewModel)vm).Password;
            Control view = vm is UnlockViewModel ? new UnlockView { DataContext = vm } : new SettingsGateView { DataContext = vm };
            Window w = ShowContent(view);
            try
            {
                password.Set("Lock-Screen-Pass9");
                Pump(100);
                EyeCheck(w, prefix + ".Password", prefix + ".Reveal", "Lock-Screen-Pass9", failed);

                // Shown and then submitted, the field is emptied and masked, and Enter still submits after a click on the eye.
                TextBox box = FindIn<TextBox>(w, prefix + ".Password")!;
                ClickOn(w, FindIn<RevealButton>(w, prefix + ".Reveal")!);
                bool shown = box.RevealPassword && box.IsFocused;
                password.Clear();
                Pump(100);
                bool maskedOnSubmit = !box.RevealPassword && FindIn<RevealButton>(w, prefix + ".Reveal")!.IsChecked == false;
                Tap(w, PhysicalKey.Enter);
                Pump(100);
                string error = vm is UnlockViewModel uv ? uv.Error : ((SettingsGateViewModel)vm).Error;
                bool enterSubmits = error == "Type your password.";
                if (!shown || !maskedOnSubmit || !enterSubmits)
                {
                    failed.Add($"{prefix}: shown={shown}, masked on submit={maskedOnSubmit}, Enter submits after the eye={enterSubmits} ('{error}')");
                }
            }
            finally
            {
                w.Close();
            }
        }

        var settings = new SettingsViewModel { VaultExists = true, Section = SettingsSection.Vault };
        Window window = ShowSettings(settings);
        try
        {
            settings.CurrentPassword.Set("Old-Rove-41");
            Pump(100);
            EyeCheck(window, "Settings.CurrentPassword", "Settings.RevealCurrent", "Old-Rove-41", failed);
            ClickOn(window, SettingsPart<RevealButton>(window, "Settings.RevealCurrent")!);
            bool shownHere = SettingsPart<TextBox>(window, "Settings.CurrentPassword") is { RevealPassword: true };
            settings.Section = SettingsSection.Network;
            Settle();
            settings.Section = SettingsSection.Vault;
            Settle();
            bool maskedAndEmpty = SettingsPart<TextBox>(window, "Settings.CurrentPassword") is { RevealPassword: false }
                                  && settings.CurrentPassword.IsEmpty;
            if (!shownHere || !maskedAndEmpty)
            {
                failed.Add($"Settings: shown={shownHere}, masked and emptied after another group={maskedAndEmpty}");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Lock screen eyes ok: Unlock, the Settings gate and Settings mask a shown password when the focus leaves, on submit and on another group, and Enter still submits.",
            "Lock screen eyes: " + string.Join("; ", failed));
    }

    /// <summary>Checks one field holding a seed or an offset. It must be a secret box (masked, no undo history, nothing
    /// through UI Automation) with an eye of its own.</summary>
    private static void SecretField(Window window, string id, List<string> failed)
    {
        if (FindIn<TextBox>(window, id) is not SecretTextBox box)
        {
            failed.Add($"{id}: not a secret box");
            return;
        }

        string? exposed = Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(box)
            .GetProvider<Avalonia.Automation.Provider.IValueProvider>()?.Value;
        if (box.PasswordChar == default || box.IsUndoEnabled || !string.IsNullOrEmpty(exposed))
        {
            failed.Add($"{id}: masked={box.PasswordChar != default}, undo={box.IsUndoEnabled}, readable through UI Automation={!string.IsNullOrEmpty(exposed)}");
        }

        EyeCheck(window, id, id + ".Reveal", typed: null, failed);
    }

    /// <summary>Checks that the imported seeds and their offsets (on the create screen, the decoy included, and on Add a
    /// wallet) are secret boxes with an eye, like the passphrase of a new seed.</summary>
    private static void CheckImportSeedsAreSecretFields(string outDir)
    {
        var failed = new List<string>();
        var create = new CreateWalletViewModel { DaemonAddress = "http://127.0.0.1:9", CreateNewReal = false, EnableDuress = true, CreateNewDuress = false };
        create.RealMnemonic = SampleSeed;
        create.RealSeedOffset = "import-offset-9";
        create.DuressMnemonic = SampleSeed;
        create.DuressSeedOffset = "decoy-offset-3";
        Window w = ShowContent(new CreateWalletView { DataContext = create });
        try
        {
            foreach (string id in new[] { "Create.ImportSeed", "Create.ImportOffset", "Create.DecoyImportSeed", "Create.DecoyImportOffset" })
            {
                SecretField(w, id, failed);
            }

            FindIn<Control>(w, "Create.ImportSeed")?.BringIntoView();
            Settle();
            SaveFrame(w, outDir, "create-import-secret-fields");
        }
        finally
        {
            w.Close();
        }

        AddWalletViewModel add = AddWalletNew();
        add.Mode = 1;
        add.ImportMnemonic = SampleSeed;
        add.ImportSeedOffset = "import-offset-9";
        w = ShowContent(new AddWalletView { DataContext = add });
        try
        {
            SecretField(w, "AddWallet.Seed", failed);
            SecretField(w, "AddWallet.SeedOffset", failed);
            SaveFrame(w, outDir, "add-wallet-import-secret-fields");
        }
        finally
        {
            w.Close();
        }

        Expect(failed.Count == 0,
            "Import fields ok: imported seeds and offsets are masked secret boxes with an eye, no undo history and nothing readable through UI Automation.",
            "Import fields: " + string.Join("; ", failed));
    }

    /// <summary>Checks that typing goes when its screen does: another Settings group, Settings closed, the unlock screen or
    /// the gate left, Add a wallet left (kept while Settings are open over it, scrubbed by a lock meanwhile), and the
    /// passwords of the Manage sheet when another wallet comes on screen.</summary>
    private static void CheckLeftScreensDropTypedSecrets()
    {
        var failed = new List<string>();

        var settings = new SettingsViewModel { VaultExists = true, Section = SettingsSection.Vault };
        settings.CurrentPassword.Set("a");
        settings.NewPassword.Set("b");
        settings.NewPasswordConfirm.Set("b");
        settings.ConfirmPassword.Set("c");
        settings.Section = SettingsSection.Network;
        if (!settings.CurrentPassword.IsEmpty || !settings.NewPassword.IsEmpty || !settings.NewPasswordConfirm.IsEmpty || !settings.ConfirmPassword.IsEmpty)
        {
            failed.Add("Settings: another group kept a typed password");
        }

        settings.CurrentPassword.Set("a");
        settings.CloseCommand.Execute(null);
        if (!settings.CurrentPassword.IsEmpty)
        {
            failed.Add("Settings: closing kept a typed password");
        }

        var unlock = new UnlockViewModel();
        unlock.Password.Set("typed-on-unlock");
        var shell = new MainWindowViewModel(unlock);
        shell.Current = new SettingsViewModel();
        var gate = new SettingsGateViewModel(System.IO.Path.Combine(System.IO.Path.GetTempPath(), "no-vault-here.dat"));
        gate.Password.Set("typed-on-gate");
        shell.Current = gate;
        shell.Current = new UnlockViewModel();
        if (!unlock.Password.IsEmpty || !gate.Password.IsEmpty)
        {
            failed.Add($"left: unlock kept={!unlock.Password.IsEmpty}, gate kept={!gate.Password.IsEmpty}");
        }

        ProfileViewModel profile = ProfileViewModel.ForPreview(SampleProfile());
        shell = new MainWindowViewModel(new UnlockViewModel());
        shell.AttachProfile(profile);
        profile.AddWalletCommand.Execute(null);
        if (shell.Current is AddWalletViewModel add)
        {
            add.Mode = 1;
            add.ImportMnemonic = SampleSeed;
            add.ImportAddress = SampleAddress('5', 44);
            add.ConfirmAddress = SampleAddress('5', 45);
            shell.OpenSettingsCommand.Execute(null);
            bool keptUnderSettings = shell.Current is SettingsViewModel && add.ImportMnemonic.Length > 0;
            shell.ScrubUiSecretsForLock(closeLockedSettings: false);
            bool scrubbedByLock = add.ImportMnemonic.Length == 0 && add.ImportAddress.Length == 0 && add.ConfirmAddress.Length == 0;
            ((SettingsViewModel)shell.Current).CloseCommand.Execute(null);
            bool backToIt = ReferenceEquals(shell.Current, add);
            add.ImportMnemonic = SampleSeed;
            add.ImportAddress = SampleAddress('5', 44);
            shell.Current = profile.Active!; // the same as its Cancel, or the wallet just added
            bool leftClean = add.ImportMnemonic.Length == 0 && add.ImportAddress.Length == 0;
            if (!keptUnderSettings || !scrubbedByLock || !backToIt || !leftClean)
            {
                failed.Add($"Add wallet: kept under Settings={keptUnderSettings}, scrubbed by a lock={scrubbedByLock}, back after Settings={backToIt}, left clean={leftClean}");
            }
        }
        else
        {
            failed.Add($"Add wallet did not open ({shell.Current.GetType().Name})");
        }

        WalletViewModel wallet = Wallet();
        wallet.OpenManageCommand.Execute(null);
        wallet.ManageSection = 2;
        wallet.RevealPassword.Set("typed-in-manage");
        wallet.OnBackground();
        if (!wallet.RevealPassword.IsEmpty || wallet.ShowManage)
        {
            failed.Add($"Manage: another wallet on screen kept its password={!wallet.RevealPassword.IsEmpty}, sheet open={wallet.ShowManage}");
        }

        Expect(failed.Count == 0,
            "Left screens ok: typed passwords and seeds go with another Settings group, a closed Settings, a left unlock screen or gate, a left Add a wallet, and a Manage sheet in the background.",
            "Left screens: " + string.Join("; ", failed));
    }

    /// <summary>Checks that a start failing in an unexpected way (a port it cannot have, a file it may not run) ends in Failed
    /// with the reason instead of connecting forever, and that the app holds the ports of Tor again.</summary>
    private static void CheckTorStartFailsCleanly()
    {
        string temp = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "xrt-torfail-" + Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(temp);
        var outcomes = new List<string>();
        bool ok = true;
        try
        {
            foreach (Exception thrown in new Exception[] { new System.Net.Sockets.SocketException(10013), new UnauthorizedAccessException("denied") })
            {
                var tor = new TorController(() => temp, () => temp, () => System.IO.Path.Combine(temp, "tor"), () => false);
                int[] ports = new int[1 + TorController.WalletPortCount];
                var probes = new List<System.Net.Sockets.TcpListener>();
                for (int i = 0; i < ports.Length; i++)
                {
                    var probe = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
                    probe.Start();
                    ports[i] = ((System.Net.IPEndPoint)probe.LocalEndpoint).Port;
                    probes.Add(probe);
                }

                probes.ForEach(p => p.Stop());
                tor.UsePortsForPreview(ports[0], ports[1..]);
                tor.NewProcess = (_, _, _, _) => throw thrown;
                bool refused;
                try
                {
                    Run(tor.EnsureStartedAsync());
                    refused = false;
                }
                catch (TorNotReadyException)
                {
                    refused = true;
                }

                bool failedState = tor.State == TorState.Failed && tor.Detail.StartsWith("Tor did not start", StringComparison.Ordinal);
                bool guarded = tor.PortsGuarded;
                tor.ReleasePortGuards();
                ok &= refused && failedState && guarded;
                outcomes.Add($"{thrown.GetType().Name}: refused={refused}, state={tor.State}, guarded={guarded}");
            }
        }
        finally
        {
            try { System.IO.Directory.Delete(temp, recursive: true); } catch (System.IO.IOException) { }
        }

        Expect(ok,
            "Tor start ok: an unexpected failure ends in Failed with its reason, and the app holds the ports of Tor again.",
            "Tor start: " + string.Join("; ", outcomes));
    }

    /// <summary>Checks that --no-enhanced-security reports on screen that it turned Enhanced Security off, in a closable notice.</summary>
    private static void CheckOffFromCommandLineNotice()
    {
        var shell = new MainWindowViewModel(new UnlockViewModel());
        shell.EnhancedSecurityOffFromCommandLine();
        var window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
        window.Show();
        Settle();
        try
        {
            bool shown = shell.HasNotice && shell.Notice == MainWindowViewModel.OffFromCommandLineNotice
                         && shell.Notice.Contains("command line", StringComparison.Ordinal) && !shell.Notice.Contains('\u2014');
            bool closable = shell.DismissNoticeCommand.CanExecute(null);
            shell.DismissNoticeCommand.Execute(null);
            Settle();
            Expect(shown && closable && !shell.HasNotice,
                "Command line notice ok: --no-enhanced-security says Enhanced Security was turned off, and the notice closes.",
                $"Command line notice: shown={shown} ('{shell.Notice}'), closable={closable}, closed={!shell.HasNotice}");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that Settings opened from the lock screen (the gate and the Settings it opened) close after the
    /// auto-lock time without input, as a wallet locks, taking the typing with them; input postpones it, auto-lock off
    /// keeps them open, and Windows locking closes them too.</summary>
    private static void CheckLockedSettingsCloseWhenIdle()
    {
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-idle-check";
        bool hadVault = File.Exists(vaultPath);
        AppSettings settings = AppServices.Instance.Settings;
        int lockBefore = settings.AutoLockMinutes;
        var failed = new List<string>();
        try
        {
            RestrictedFiles.EnsureDirectory(System.IO.Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            static WalletCredentials Secrets(string words) => new()
            {
                Network = MoneroNetwork.Stagenet, Mnemonic = words, RestoreHeight = 1, DaemonAddress = "http://127.0.0.1:38081", EphemeralWalletPassword = "secret",
            };
            using (PinnedSecret main = PinnedSecret.FromPassword("main-password-123".ToCharArray()))
            using (PinnedSecret duress = PinnedSecret.FromPassword("duress-password-456".ToCharArray()))
            {
                VaultStore.Create(vaultPath, main, Secrets("real"), duress, Secrets("decoy"), new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            settings.AutoLockMinutes = 5;
            long now = Xrypt.Engine.Logging.SteadyClock.Now();
            long Minutes(int m) => Xrypt.Engine.Logging.SteadyClock.DelayTicks(m * 60_000);

            var shell = new MainWindowViewModel(new UnlockViewModel()) { Clock = () => now };
            shell.OpenSettingsCommand.Execute(null);
            var gate = shell.Current as SettingsGateViewModel;
            gate?.Password.Set("main-password-123");
            now += Minutes(4);
            bool openAt4 = !shell.CloseIdleLockedSettings() && ReferenceEquals(shell.Current, gate);
            now += Minutes(2);
            bool gateClosed = shell.CloseIdleLockedSettings() && shell.Current is UnlockViewModel && !shell.SettingsOpen && gate is { Password.IsEmpty: true };
            if (gate is null || !openAt4 || !gateClosed)
            {
                failed.Add($"gate: opened={gate is not null}, open at 4 min={openAt4}, closed at 6={gateClosed}");
            }

            shell.OpenSettingsCommand.Execute(null);
            gate = shell.Current as SettingsGateViewModel;
            gate!.Password.Set("main-password-123");
            Run(gate.OpenCommand.ExecuteAsync(null));
            if (shell.Current is SettingsViewModel opened)
            {
                opened.CurrentPassword.Set("typed-in-settings");
                now += Minutes(4);
                shell.NotifyActivity(); // input postpones it
                now += Minutes(4);
                bool putOff = !shell.CloseIdleLockedSettings() && ReferenceEquals(shell.Current, opened);
                now += Minutes(2);
                shell.NotifyActivity(); // too late: the time is over, and the next look closes them

                // A download of Tor or monero-wallet-rpc in progress keeps them open, however long it takes.
                opened.TorSetup.Installing = true;
                bool torKeeps = !shell.CloseIdleLockedSettings() && ReferenceEquals(shell.Current, opened);
                opened.TorSetup.Installing = false;
                opened.Setup.Installing = true;
                now += Minutes(30);
                bool rpcKeeps = !shell.CloseIdleLockedSettings() && ReferenceEquals(shell.Current, opened);

                // Input counts during the download, so the screen does not close in front of its user when it ends.
                shell.NotifyActivity();
                opened.Setup.Installing = false;
                now += Minutes(4);
                bool staysAfter = !shell.CloseIdleLockedSettings() && ReferenceEquals(shell.Current, opened);
                now += Minutes(2);

                bool closed = shell.CloseIdleLockedSettings() && shell.Current is UnlockViewModel && opened.CurrentPassword.IsEmpty;
                if (!putOff || !torKeeps || !rpcKeeps || !staysAfter || !closed)
                {
                    failed.Add($"Settings: put off by input={putOff}, kept by a Tor install={torKeeps}, by a wallet-rpc install={rpcKeeps}, open after input during it={staysAfter}, closed when idle={closed}");
                }
            }
            else
            {
                failed.Add($"the right password opened {shell.Current.GetType().Name}");
            }

            settings.AutoLockMinutes = 0;
            shell.OpenSettingsCommand.Execute(null);
            now += Minutes(600);
            bool offStays = !shell.CloseIdleLockedSettings() && shell.Current is SettingsGateViewModel;
            shell.LockForSystem();
            bool systemLockCloses = shell.Current is UnlockViewModel && !shell.SettingsOpen;
            if (!offStays || !systemLockCloses)
            {
                failed.Add($"auto-lock off keeps it={offStays}, Windows locking closes it={systemLockCloses}");
            }
        }
        finally
        {
            settings.AutoLockMinutes = lockBefore;
            try { File.Delete(vaultPath); } catch (IOException) { }
            if (hadVault)
            {
                File.Move(aside, vaultPath, overwrite: true);
            }
        }

        Expect(failed.Count == 0,
            "Locked Settings ok: Settings and their gate opened from the lock screen close after the auto-lock time without input, and Windows locking closes them.",
            "Locked Settings: " + string.Join("; ", failed));
    }

    /// <summary>Checks that a seed arriving after the network changed is discarded (its height belongs to the other chain),
    /// that leaving the screen stops the generation, and that a screen scrubbed at a lock still generates afterward.</summary>
    private static void CheckSeedGenerationFollowsTheForm()
    {
        var create = new CreateWalletViewModel { DaemonAddress = "http://127.0.0.1:9" };
        var first = new TaskCompletionSource<GeneratedSeed>();
        CancellationToken given = default;
        create.GenerateSeedForCheck = (_, _, ct) =>
        {
            given = ct;
            return first.Task.WaitAsync(ct);
        };
        Task generating = create.GenerateRealSeedCommand.ExecuteAsync(null);
        create.NetworkIndex = create.NetworkIndex == 1 ? 2 : 1;
        first.SetResult(new GeneratedSeed(SampleSeed, 100, SampleAddress('5', 50)));
        Run(generating);
        bool discarded = !create.RealSeedGenerated && create.RealMnemonic.Length == 0 && create.GeneratedRealAddress is null
                         && create.Error.Contains("network changed", StringComparison.Ordinal);

        var second = new TaskCompletionSource<GeneratedSeed>();
        create.GenerateSeedForCheck = (_, _, ct) =>
        {
            given = ct;
            return second.Task.WaitAsync(ct);
        };
        generating = create.GenerateDuressSeedCommand.ExecuteAsync(null);
        create.Leave();
        Run(generating);
        bool stopped = given.IsCancellationRequested && !create.DuressSeedGenerated && create.DuressMnemonic.Length == 0 && create.Error.Length == 0;

        create.GenerateSeedForCheck = (_, _, _) => Task.FromResult(new GeneratedSeed(SampleSeed, 100, SampleAddress('5', 51)));
        Run(create.GenerateRealSeedCommand.ExecuteAsync(null));
        bool generatesAfter = create.RealSeedGenerated && create.RealMnemonic == SampleSeed;

        Expect(discarded && stopped && generatesAfter,
            "Seed generation ok: a seed made for the earlier network is discarded, leaving stops the generation, and a scrubbed screen generates again.",
            $"Seed generation: discarded after a network change={discarded} ('{create.Error}'), stopped on leave={stopped}, generates after={generatesAfter}");
    }

    /// <summary>Checks that a toast is not async void, so one still running when its view leaves the window ends at once
    /// with no exception reaching the dispatcher.</summary>
    private static void CheckToastEndsQuietly()
    {
        MethodInfo? show = typeof(WalletView).GetMethod("ShowToast", BindingFlags.NonPublic | BindingFlags.Instance);
        bool notAsyncVoid = show is not null && show.GetCustomAttribute<AsyncStateMachineAttribute>() is null;
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        WalletView view = window.GetVisualDescendants().OfType<WalletView>().First();
        show?.Invoke(view, ["Copied.", true]);
        Pump(50);
        bool running = !view.ToastTask.IsCompleted;
        window.Close();
        bool endedAtOnce = PumpUntil(() => view.ToastTask.IsCompleted, 1) && !view.ToastTask.IsFaulted;
        Expect(notAsyncVoid && running && endedAtOnce,
            "Toast ok: it is not async void, and one still running ends at once with no error when its view goes.",
            $"Toast: not async void={notAsyncVoid}, running={running}, ended at once={endedAtOnce}");
    }

    /// <summary>Checks that the window takes no input during the seconds the app takes to shut down.</summary>
    private static void CheckClosingWindowTakesNoInput()
    {
        var window = new MainWindow { DataContext = new MainWindowViewModel(new UnlockViewModel()), Width = 1080, Height = 760 };
        window.Show();
        Settle();
        Button submit = Find<Button>(window, "Unlock.Submit");
        bool before = submit.IsEffectivelyEnabled;
        window.ShowClosing();
        Settle();
        bool after = !submit.IsEffectivelyEnabled && !window.IsEnabled;
        window.Close();
        Expect(before && after,
            "Closing ok: the window takes no input while the app shuts down.",
            $"Closing: enabled before={before}, disabled while closing={after}");
    }

    /// <summary>Checks that two pins in the settings file for one path, as Windows compares paths (ignoring case), do not stop
    /// the app at start. The first is kept, never none, and malformed pins are dropped.</summary>
    private static void CheckPinsThatCollide()
    {
        string hashA = new string('a', 64);
        string hashB = new string('B', 64);
        Dictionary<string, string> clean = AppSettings.CleanPins(
        [
            new("C:/Programs/Tor/tor.exe", hashA),
            new("c:/programs/tor/TOR.EXE", hashB),
            new("C:/Programs/other.exe", "not-a-hash"),
            new("C:/Programs/wallet-rpc.exe", hashB),
        ], StringComparer.OrdinalIgnoreCase);
        bool ok = clean.Count == 2 && clean["C:/PROGRAMS/TOR/TOR.EXE"] == hashA.ToUpperInvariant() && clean.ContainsKey("c:/programs/wallet-rpc.exe");
        Expect(ok,
            "Pins ok: two pins for one path (case aside) keep the first, and a malformed one goes, instead of stopping the app at start.",
            $"Pins: {string.Join(", ", clean.Select(p => p.Key + "=" + p.Value[..4]))}");
    }

    /// <summary>Checks that a reserve proof with a frozen coin waits for the refresh gate as a payment does, so no scan can
    /// find a frozen coin between its freeze and the proof.</summary>
    private static void CheckReserveProofWaitsLikeASend()
    {
        WalletViewModel vm = Wallet();
        vm.FreezeForPreview(SampleKeyImage(43));
        vm.RefreshGateForCheck.Wait();
        Task proof = vm.CreateReserveProofCommand.ExecuteAsync(null);
        bool waits = !PumpUntil(() => proof.IsCompleted, 1);
        vm.RefreshGateForCheck.Release();
        bool goesOn = PumpUntil(() => proof.IsCompleted, 5);
        Expect(waits && goesOn,
            "Reserve proof ok: with a coin frozen it waits for the refresh gate as a payment does.",
            $"Reserve proof: waits for the gate={waits}, goes on after={goesOn} ('{vm.ReserveNotice}')");
    }

    /// <summary>Checks that unreadable settings (every node held back) do not make the startup screen log an error; it gives
    /// the reason and continues, as with Tor not connected.</summary>
    private static void CheckStartupWithUnreadSettings()
    {
        AppSettings settings = AppServices.Instance.Settings;
        bool tor = settings.UseBuiltInTor;
        (string? Proxy, bool Routed) route = ("x", true);
        var startup = new StartupViewModel(preview: true);
        try
        {
            settings.UseBuiltInTor = false;
            settings.RequireReview("A check: settings that could not be read.");
            Task<(string?, bool)> asked = startup.RouteToNodeAsync("http://node.example:18081");
            Run(asked);
            route = asked.Result;
        }
        finally
        {
            settings.ConfirmReview();
            settings.UseBuiltInTor = tor;
            AppServices.Instance.SaveSettings(); // a clean save clears the damage the check simulated
        }

        Expect(!route.Routed && route.Proxy is null && startup.Detail.Contains("The settings file could not be read", StringComparison.Ordinal),
            "Startup ok: unreadable settings hold the node back with their reason, and the startup continues.",
            $"Startup: routed={route.Routed}, detail='{startup.Detail}'");
    }

    /// <summary>Checks that the lookalike warning knows the other wallets of the vault by their main address.</summary>
    private static void CheckOtherWalletsAreKnown()
    {
        WalletViewModel vm = Wallet();
        WalletCredentials savings = vm.Profile.Profile.Wallets.First(w => w.Name == "Reserve");
        vm.SendAddress = savings.Address;
        bool exactIsKnown = vm.PrimaryAddressLookalike.Length == 0;
        vm.SendAddress = Lookalike(savings.Address, 61);
        bool lookalikeWarned = vm.PrimaryAddressLookalike.Contains("your wallet Reserve", StringComparison.Ordinal);
        Expect(exactIsKnown && lookalikeWarned,
            "Other wallets ok: a lookalike of the address of another wallet in this vault is warned about, and that address itself is not.",
            $"Other wallets: exact quiet={exactIsKnown}, lookalike warned={lookalikeWarned} ('{vm.PrimaryAddressLookalike}')");
    }

    /// <summary>Checks that removing a wallet takes it out of the switcher before its backend is stopped, and that removal is
    /// refused while that wallet is sending a payment.</summary>
    private static void CheckRemoveLeavesTheSwitcherAtOnce()
    {
        ProfileViewModel profile = ProfileViewModel.ForPreview(SampleProfile());
        profile.Start();
        profile.PasswordCheckForCheck = password => new string(password) == "right-Password-1";
        string id = profile.Profile.Wallets.First(w => w.Name == "Reserve").Id;
        profile.Switch(id);
        WalletViewModel removing = profile.Active!;

        removing.RelayingForCheck(true);
        Task<string?> refused = profile.RemoveAsync(id, "right-Password-1".ToCharArray());
        Run(refused);
        bool refusedWhileSending = refused.Result == ProfileViewModel.SendingWhileRemoving && profile.Profile.Wallets.Any(w => w.Id == id);
        removing.RelayingForCheck(false);

        bool inSwitcherAtSwitch = true;
        profile.ActiveChanged += _ => inSwitcherAtSwitch = profile.Wallets.Any(c => c.Id == id);
        Task<string?> removed = profile.RemoveAsync(id, "right-Password-1".ToCharArray());
        Run(removed);
        bool gone = removed.Result is null && !profile.Profile.Wallets.Any(w => w.Id == id) && !profile.Wallets.Any(c => c.Id == id);
        Expect(refusedWhileSending && !inSwitcherAtSwitch && gone,
            "Remove wallet ok: refused while it sends a payment, and out of the switcher before its backend stops.",
            $"Remove wallet: refused while sending={refusedWhileSending} ('{refused.Result}'), in the switcher at the switch={inSwitcherAtSwitch}, gone={gone} ('{removed.Result}')");
    }

    /// <summary>Checks that a closed callout comes back for something new and still closes: the warning of the send review
    /// when the review opens again, and the lookalike warning of the form for another lookalike. A closed countdown stays
    /// closed while its words change.</summary>
    private static void CheckDismissedCalloutsReturn(string outDir)
    {
        var failed = new List<string>();
        var vm = (WalletViewModel)WalletSendConfirm();
        Window window = ShowWallet(vm);
        try
        {
            SelectTab(window, 1);
            Settle();
            Border Irreversible() => Find<Border>(window, "SendConfirm.Irreversible");
            Button? close = CloseButtons.CloseButtonOf(Irreversible());
            close?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Settle();
            bool closed = !Irreversible().IsVisible;
            vm.ShowSendConfirm = false;
            Settle();
            vm.ShowSendConfirm = true;
            Settle();
            bool back = Irreversible().IsEffectivelyVisible && CloseButtons.CloseButtonOf(Irreversible()) is not null;
            SaveFrame(window, outDir, "wallet-send-confirm-warning-back");
            if (close is null || !closed || !back)
            {
                failed.Add($"review warning: close button={close is not null}, closed={closed}, back when the review opens again={back}");
            }

            vm.ShowSendConfirm = false;
            Settle();
            ContactRow carol = vm.Profile.Contacts.First(c => c.Name == "Mira");
            vm.SendAddress = Lookalike(carol.Address, 77);
            Settle();
            Border lookalike = Find<Border>(window, "Send.LookalikeCallout");
            bool warned = lookalike.IsEffectivelyVisible;
            CloseButtons.CloseButtonOf(lookalike)?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Settle();
            bool lookalikeClosed = !lookalike.IsVisible;
            vm.SendAddress = Lookalike(carol.Address, 78);
            Settle();
            bool lookalikeBack = lookalike.IsEffectivelyVisible;
            if (!warned || !lookalikeClosed || !lookalikeBack)
            {
                failed.Add($"lookalike: warned={warned}, closed={lookalikeClosed}, back for another lookalike={lookalikeBack}");
            }

            vm.SendAddress = string.Empty;
            vm.Profile.LockCountdownText = "Locks in 20 s, because nothing was used";
            vm.Profile.LockImminent = true;
            Settle();
            Border? countdown = window.GetVisualDescendants().OfType<TextBlock>()
                .FirstOrDefault(t => t.Text == "Locks in 20 s, because nothing was used")?
                .GetVisualAncestors().OfType<Border>().FirstOrDefault(CloseButtons.GetEnabled);
            CloseButtons.CloseButtonOf(countdown!)?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Settle();
            vm.Profile.LockCountdownText = "Locks in 19 s, because nothing was used";
            Settle();
            bool countdownStaysClosed = countdown is { IsVisible: false };
            vm.Profile.LockImminent = false;
            if (!countdownStaysClosed)
            {
                failed.Add($"countdown: found={countdown is not null}, stays closed as it counts={countdownStaysClosed}");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Closed callouts ok: the review warning returns when the review opens again and the lookalike warning for another lookalike, each still closable, while a closed countdown stays closed.",
            "Closed callouts: " + string.Join("; ", failed));
    }

    /// <summary>Checks that the note on a rejected monero: link goes when the box is emptied or a good link follows, and that
    /// a request for another network is reported on a line of its own.</summary>
    private static void CheckRejectedLinkNoteGoes()
    {
        WalletViewModel vm = Wallet();
        vm.SendAddress = "monero:not-an-address?tx_amount=1";
        bool rejected = vm.PaymentRequestNote.Length > 0 && vm.PaymentRequestIsProblem;
        vm.SendAddress = string.Empty;
        bool goneWhenEmptied = vm.PaymentRequestNote.Length == 0 && !vm.PaymentRequestIsProblem;

        vm.SendAddress = "monero:not-an-address";
        vm.SendAddress = "monero:" + SampleAddress('5', 52) + "?tx_amount=1&recipient_name=Shop";
        bool goodAfter = vm.PaymentRequestNote.Contains("Shop", StringComparison.Ordinal) && !vm.PaymentRequestIsProblem;

        vm.SendAddress = "monero:" + SampleAddress('4', 53) + "?recipient_name=Shop";
        string[] lines = vm.PaymentRequestNote.Split('\n');
        bool ownLine = vm.PaymentRequestIsProblem && lines.Length == 3 && lines[1].Contains("Shop", StringComparison.Ordinal) && lines[2].Length > 0;
        Expect(rejected && goneWhenEmptied && goodAfter && ownLine,
            "Payment link note ok: the note on a rejected link goes when the box is emptied or a good link follows, and a wrong network gets its own line.",
            $"Payment link note: rejected={rejected}, gone when emptied={goneWhenEmptied}, good after={goodAfter}, wrong network on its own line={ownLine} ('{vm.PaymentRequestNote}')");
    }

    /// <summary>Checks that a second recipient resembling a known address is warned about once, at its own row, and that the
    /// warning under the first recipient belongs to the first recipient alone.</summary>
    private static void CheckSecondRecipientWarnsOnce()
    {
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        try
        {
            SelectTab(window, 1);
            ContactRow carol = vm.Profile.Contacts.First(c => c.Name == "Mira");
            vm.SendAddress = carol.Address;
            vm.AddRecipientCommand.Execute(null);
            Settle();
            vm.ExtraRecipients[0].Address = Lookalike(carol.Address, 79);
            Settle();
            bool firstQuiet = !Find<Border>(window, "Send.LookalikeCallout").IsEffectivelyVisible && vm.PrimaryAddressLookalike.Length == 0;
            bool atItsRow = window.GetVisualDescendants().OfType<Border>()
                .Any(b => Avalonia.Automation.AutomationProperties.GetAutomationId(b) == "Send.ExtraLookalike" && b.IsEffectivelyVisible);
            bool aggregateKept = vm.SendAddressLookalike.StartsWith("Recipient 2: ", StringComparison.Ordinal);
            Expect(firstQuiet && atItsRow && aggregateKept,
                "Recipient warnings ok: a lookalike second recipient is warned about once, at its own row.",
                $"Recipient warnings: first recipient quiet={firstQuiet}, at its row={atItsRow}, confirmation's list kept={aggregateKept}");
        }
        finally
        {
            window.Close();
        }
    }

    private static int SendTabHandlers(WalletViewModel vm) =>
        typeof(ObservableObject).GetField("PropertyChanged", BindingFlags.NonPublic | BindingFlags.Instance)?.GetValue(vm) is PropertyChangedEventHandler handlers
            ? handlers.GetInvocationList().Count(d => d.Target is SendTab)
            : -1;

    /// <summary>Checks that the Send tab follows its view model only while on screen (showing and removing the wallet many
    /// times leaves at most one subscriber, and none once it is gone), and that a closing wallet stops its hold timers.</summary>
    private static void CheckSendTabFollowsOnlyOnScreen()
    {
        WalletViewModel vm = Wallet();
        int onScreen = -1;
        int most = 0;
        for (int i = 0; i < 4; i++)
        {
            Window shown = ShowWallet(vm); // a new view each time, as after Settings or a lock
            SelectTab(shown, 1);
            Settle();
            onScreen = SendTabHandlers(vm);
            most = Math.Max(most, onScreen);
            shown.Close();
            Settle();
        }

        int afterSettings = most;
        int afterClose = SendTabHandlers(vm);

        vm.ShowSendConfirm = true; // Send now is held for a moment
        bool holding = vm.HoldTimerRunning;
        Run(vm.DisposeAsync().AsTask());
        Settle();
        bool timersStopped = holding && !vm.HoldTimerRunning;
        Expect(onScreen == 1 && afterSettings <= 1 && afterClose == 0 && timersStopped,
            "Send tab ok: it follows its view model only while on screen, and a closed wallet stops its hold timers.",
            $"Send tab: subscribers on screen={onScreen}, most over 4 showings={afterSettings}, after close={afterClose}, holding={holding}, hold timers stopped={timersStopped}");
    }

    /// <summary>Checks that the startup glow breathes only under Window.motion and stays still with motion reduced.</summary>
    private static void CheckStartupGlowHonorsReducedMotion()
    {
        static (double Min, double Max) Glow(Window window)
        {
            Ellipse glow = window.GetVisualDescendants().OfType<Ellipse>().First(e => e.Classes.Contains("glowPulse"));
            double min = 1, max = 0;
            for (int i = 0; i < 40; i++)
            {
                Pump(50);
                min = Math.Min(min, glow.Opacity);
                max = Math.Max(max, glow.Opacity);
            }

            return (min, max);
        }

        Window still = ShowContent(new StartupView { DataContext = new StartupViewModel(preview: true) });
        (double Min, double Max) without;
        try
        {
            without = Glow(still); // a window without the motion class, as when the animations of Windows are off
        }
        finally
        {
            still.Close();
        }

        bool breathes = true;
        (double Min, double Max) with = (0, 0);
        if (!Motion.Reduced)
        {
            var window = new MainWindow { DataContext = new MainWindowViewModel(new StartupViewModel(preview: true)), Width = 1080, Height = 760 };
            window.Show();
            try
            {
                with = Glow(window);
                breathes = with.Max - with.Min > 0.1;
            }
            finally
            {
                window.Close();
            }
        }

        bool stays = Math.Abs(without.Max - without.Min) < 0.001;
        Expect(stays && breathes,
            "Startup glow ok: it breathes only with motion on, and stays still with motion reduced.",
            $"Startup glow: reduced {without.Min:0.00}-{without.Max:0.00}, with motion {with.Min:0.00}-{with.Max:0.00}");
    }

    /// <summary>Checks that the revealed seed in Manage is the numbered grid of the create screen, and that Add a wallet saves
    /// a backup file of a new seed, which counts as the backup until the passphrase changes, as on the create screen.</summary>
    private static void CheckSeedGrids(string outDir)
    {
        var failed = new List<string>();
        var manage = (WalletViewModel)WalletManageSecrets();
        Window window = ShowWallet(manage);
        try
        {
            ItemsControl? grid = FindIn<ItemsControl>(window, "Manage.Seed");
            var first = grid?.Items.OfType<SeedWord>().FirstOrDefault();
            if (grid is null || grid.ItemCount != 25 || first is not { Number: 1, Word: "sober" } || !grid.IsEffectivelyVisible)
            {
                failed.Add($"Manage: grid={grid is not null}, words={grid?.ItemCount}, first={first}");
            }

            SaveFrame(window, outDir, "sheets-manage-seed-grid");
        }
        finally
        {
            window.Close();
        }

        AddWalletViewModel add = AddWalletNew();
        add.ShowGeneratedForCheck(SampleSeed, 1_580_123);
        Window w = ShowContent(new AddWalletView { DataContext = add });
        try
        {
            string? saved = null;
            add.SaveBackupHandler = (contents, _) =>
            {
                saved = contents();
                return Task.FromResult(true);
            };
            bool offered = OnScreen(w, "AddWallet.SaveBackup");
            Run(add.SaveBackupCommand.ExecuteAsync(null));
            Settle();
            bool backedUp = add.SeedBackedUp && saved is not null && saved.Contains(SampleSeed, StringComparison.Ordinal)
                            && OnScreen(w, "AddWallet.BackupNotice");
            SaveFrame(w, outDir, "add-wallet-backup-saved");
            add.NewPassphrase = "a passphrase now";
            bool resetByPassphrase = !add.SeedBackedUp && add.BackupNotice.Length == 0;
            if (!offered || !backedUp || !resetByPassphrase)
            {
                failed.Add($"Add wallet: offered={offered}, saved={backedUp}, reset by a passphrase={resetByPassphrase}");
            }
        }
        finally
        {
            w.Close();
        }

        Expect(failed.Count == 0,
            "Seed grids ok: Manage shows the revealed seed numbered, and Add a wallet saves a backup file of a new seed.",
            "Seed grids: " + string.Join("; ", failed));
    }
}
