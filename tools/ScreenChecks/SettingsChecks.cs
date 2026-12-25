using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.VisualTree;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Browser;

namespace Xrypt.ScreenChecks;

/// <summary>Checks Settings: the groups and their rail, what waits for Save changes, the motion of the password panel,
/// the eye and meter of the password fields, and the status pills of the browser link.</summary>
internal static partial class Program
{
    /// <summary>Lists every control of Settings, each of which must sit in a group the rail reaches or in the header that
    /// stays above the groups.</summary>
    private static readonly string[] SettingsPageIds =
    [
        "Settings.AppVersion", "Settings.AppearanceCard", "Settings.AutoLock", "Settings.AutoRefresh",
        "Settings.BackupResult", "Settings.BinaryPath", "Settings.BinaryTestResult", "Settings.Browse", "Settings.BrowseTor",
        "Settings.ChangePassword", "Settings.ChangePasswordResult", "Settings.ChromeStatus",
        "Settings.CompanionCard", "Settings.CompanionResult", "Settings.CompanionSiteNames", "Settings.ConnectChrome",
        "Settings.ConnectFirefox", "Settings.CurrentPassword", "Settings.DaemonTestResult", "Settings.DataFolder",
        "Settings.DefaultDaemon", "Settings.DisconnectChrome", "Settings.DisconnectFirefox", "Settings.EnhancedCard",
        "Settings.EnhancedOffPanel", "Settings.EnhancedSecurity", "Settings.ExportVault", "Settings.FirefoxStatus",
        "Settings.KeepSyncProgress", "Settings.LinksStatus",
        "Settings.LockWhenSystemLocks", "Settings.LockoutCard", "Settings.Lockout.Slowdown", "Settings.LogsFolder", "Settings.ModeDirect", "Settings.ModeProxy", "Settings.ModeTor",
        "Settings.Network", "Settings.NewPassword", "Settings.NewPasswordConfirm", "Settings.PresetNodes",
        "Settings.Proxy", "Settings.RatesCard", "Settings.RatesPrivacy", "Settings.FiatRates", "Settings.RegisterLinks", "Settings.RestartTor", "Settings.RestoreVault", 
        "Settings.StopTor", "Settings.SyncPanel", "Settings.SystemLockPanel", "Settings.SystemLockProblem", "Settings.TestBinary",
        "Settings.TestDaemon", "Settings.TestTor", "Settings.ThemeDark", "Settings.ThemeLight", "Settings.ThemeSystem",
        "Settings.TorPanel", "Settings.TorPath", "Settings.TorStatus", "Settings.TorTestResult", "Settings.UnregisterLinks",
    ];

    /// <summary>Lists what stays in the header, above the groups.</summary>
    private static readonly string[] SettingsHeaderIds =
        ["Settings.Save", "Settings.Close", "Settings.SavedMessage", "Settings.SavedMessageCallout", "Settings.SavedMessageCallout.Dismiss", "Settings.ConfirmPanel", "Settings.ConfirmPassword", "Settings.ConfirmReason"];

    private static Window ShowSettings(SettingsViewModel vm)
    {
        var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 1080, Height = 760 };
        window.Show();
        Settle();
        return window;
    }

    private static T? SettingsPart<T>(Visual root, string automationId) where T : Control =>
        root.GetVisualDescendants().OfType<T>()
            .FirstOrDefault(c => Avalonia.Automation.AutomationProperties.GetAutomationId(c) == automationId);

    private static void ClickAt(Window window, Control control)
    {
        Point center = control.TranslatePoint(new Point(control.Bounds.Width / 2, control.Bounds.Height / 2), window) ?? default;
        window.MouseMove(center, RawInputModifiers.None);
        window.MouseDown(center, MouseButton.Left, RawInputModifiers.None);
        window.MouseUp(center, MouseButton.Left, RawInputModifiers.None);
        Settle();
    }

    private static void CheckSettingsScreen(string outDir)
    {
        CheckSettingsGroups(outDir);
        CheckSettingsUnsavedChanges(outDir);
        CheckSettingsNumberBoxes(outDir);
        CheckSettingsPasswordPanelMotion(outDir);
        CheckSettingsPasswordFields(outDir);
        CheckSettingsStatusPills(outDir);
        CheckHelpNotesAndCardText();
    }

    /// <summary>Checks that Settings is divided into six groups, each reached from the rail beside them by mouse and keyboard,
    /// that only one shows at a time, and that every listed control is still in one of them.</summary>
    private static void CheckSettingsGroups(string outDir)
    {
        var failed = new List<string>();
        var vm = new SettingsViewModel();
        Window window = ShowSettings(vm);
        try
        {
            SettingsView view = window.GetVisualDescendants().OfType<SettingsView>().First();

            foreach (string id in SettingsPageIds.Concat(SettingsHeaderIds))
            {
                if (SettingsPart<Control>(window, id) is not { } part)
                {
                    failed.Add("missing " + id);
                }
                else if (view.SectionOf(part) < 0 && !SettingsHeaderIds.Contains(id))
                {
                    failed.Add(id + " is in no group");
                }
            }

            string[] rail = ["Backend", "Network", "Security", "Companion", "Vault", "Appearance"];
            string[] sample = ["Settings.BinaryPath", "Settings.DefaultDaemon", "Settings.AutoLock", "Settings.CompanionSiteNames", "Settings.ExportVault", "Settings.ThemeDark"];
            string[] names = ["backend", "network", "security", "browser-link", "vault", "appearance"];
            for (int i = 0; i < rail.Length; i++)
            {
                ListBoxItem? item = SettingsPart<ListBoxItem>(window, "Settings.Section." + rail[i]);
                if (item is null)
                {
                    failed.Add("no rail item " + rail[i]);
                    continue;
                }

                ClickAt(window, item);
                if (vm.Section != i)
                {
                    failed.Add($"clicking {rail[i]} left Section at {vm.Section}");
                }

                for (int other = 0; other < rail.Length; other++)
                {
                    bool shown = SettingsPart<Control>(window, sample[other])!.IsEffectivelyVisible;
                    if (shown != (other == i))
                    {
                        failed.Add($"in group {rail[i]}, {sample[other]} shows={shown}");
                    }
                }

                Shoot(window, Path.Combine(outDir, "settings-group-" + names[i] + ".png"));
                CheckAccessibleNames("settings-group-" + names[i], window);
            }

            // By keyboard, Tab from Close reaches the rail and the arrow keys move between the groups.
            vm.Section = 0;
            Settle();
            SettingsPart<Button>(window, "Settings.Close")!.Focus();
            Press(window, PhysicalKey.Tab);
            var focused = window.FocusManager?.GetFocusedElement() as ListBoxItem;
            if (focused is null || Avalonia.Automation.AutomationProperties.GetAutomationId(focused) != "Settings.Section.Backend")
            {
                failed.Add("Tab from Close reached " + (window.FocusManager?.GetFocusedElement()?.GetType().Name ?? "nothing") + ", not the rail");
            }

            Press(window, PhysicalKey.ArrowDown);
            Press(window, PhysicalKey.ArrowDown);
            if (vm.Section != 2)
            {
                failed.Add("two Down keys in the rail left Section at " + vm.Section);
            }

            // Changing groups shows the next one from its top.
            vm.Section = 5;
            Settle();
            ScrollViewer scroller = window.GetVisualDescendants().OfType<ScrollViewer>().First(s => s.Name == "PaneScroll");
            scroller.Offset = new Vector(0, 200);
            vm.Section = 4;
            Pump(100);
            if (scroller.Offset.Y != 0)
            {
                failed.Add("a new group opened scrolled to " + scroller.Offset.Y);
            }
        }
        finally
        {
            window.Close();
        }

        // At the smallest window the app allows, the header, the rail and a group still fit, as seen in the render.
        var narrow = new SettingsViewModel { Section = SettingsSection.Security };
        var small = new MainWindow { DataContext = new MainWindowViewModel(narrow), Width = 900, Height = 560 };
        small.Show();
        Settle();
        try
        {
            narrow.AutoLockMinutes += 1;
            narrow.SavedMessage = "Some changes are not saved. Save changes keeps them; Close without saving drops them.";
            Pump(300);
            Shoot(small, Path.Combine(outDir, "settings-smallest-window.png"));
            CheckAccessibleNames("settings-smallest-window", small);
        }
        finally
        {
            small.Close();
            narrow.AutoLockMinutes -= 1;
        }

        Expect(failed.Count == 0,
            "Settings groups ok: six groups behind a rail that mouse and keyboard reach, one shown at a time, with every listed control in one of them.",
            "Settings groups: " + string.Join("; ", failed));
    }

    /// <summary>Checks that Save changes stays flat until a choice differs from what is saved, that the header and the group
    /// show which, that Close warns once and then discards, and that a save, or settings held for review, behave as usual.</summary>
    private static void CheckSettingsUnsavedChanges(string outDir)
    {
        var failed = new List<string>();
        AppSettings settings = AppServices.Instance.Settings;
        (int refresh, int idle) = (settings.AutoRefreshSeconds, settings.AutoLockMinutes);
        bool keep = settings.KeepSyncProgress;
        var vm = new SettingsViewModel();
        Window window = ShowSettings(vm);
        try
        {
            Button save = SettingsPart<Button>(window, "Settings.Save")!;
            TextBlock badge = SettingsPart<TextBlock>(window, "Settings.Unsaved")!;
            ListBoxItem securityItem = SettingsPart<ListBoxItem>(window, "Settings.Section.Security")!;
            bool Dot(ListBoxItem item) => item.GetVisualDescendants().OfType<Avalonia.Controls.Shapes.Ellipse>().Any(e => e.IsEffectivelyVisible);

            if (vm.IsDirty || vm.CanSave || save.IsEffectivelyEnabled || badge.IsEffectivelyVisible || Dot(securityItem))
            {
                failed.Add($"untouched: dirty={vm.IsDirty}, can save={vm.CanSave}, Save enabled={save.IsEffectivelyEnabled}, badge={badge.IsEffectivelyVisible}, dot={Dot(securityItem)}");
            }

            Shoot(window, Path.Combine(outDir, "settings-clean.png"));

            vm.AutoLockMinutes = idle + 5;
            Pump(300);
            if (!vm.IsDirty || !vm.SecurityDirty || vm.NetworkDirty || vm.BackendDirty || !vm.CanSave || !save.IsEffectivelyEnabled
                || !badge.IsEffectivelyVisible || !Dot(securityItem))
            {
                failed.Add($"changed: dirty={vm.IsDirty}, security={vm.SecurityDirty}, network={vm.NetworkDirty}, can save={vm.CanSave}, Save enabled={save.IsEffectivelyEnabled}, badge={badge.IsEffectivelyVisible}, dot={Dot(securityItem)}");
            }

            vm.Section = SettingsSection.Appearance;
            Pump(300);
            Shoot(window, Path.Combine(outDir, "settings-unsaved.png"));
            AppTheme.Apply(AppTheme.Light);
            Settle();
            Shoot(window, Path.Combine(outDir, "settings-unsaved-light.png"));
            AppTheme.Apply(AppTheme.Dark);
            Settle();

            // A change taken back counts as no change.
            vm.AutoLockMinutes = idle;
            Pump(100);
            if (vm.IsDirty || save.IsEffectivelyEnabled || badge.IsEffectivelyVisible)
            {
                failed.Add($"taken back: dirty={vm.IsDirty}, Save enabled={save.IsEffectivelyEnabled}, badge={badge.IsEffectivelyVisible}");
            }

            // Close warns once and then leaves, and another change after the warning asks again.
            int closed = 0;
            vm.Closed += () => closed++;
            vm.KeepSyncProgress = !keep;
            vm.CloseCommand.Execute(null);
            bool warned = vm.CloseWarned && closed == 0 && vm.CloseLabel == "Close without saving" && vm.SavedMessage.StartsWith("Some changes are not saved", StringComparison.Ordinal);
            vm.LockWhenSystemLocks = !vm.LockWhenSystemLocks;
            bool askedAgain = !vm.CloseWarned && vm.CloseLabel == "Close" && !vm.SavedMessage.StartsWith("Some changes are not saved", StringComparison.Ordinal);
            vm.CloseCommand.Execute(null);
            vm.CloseCommand.Execute(null);
            if (!warned || !askedAgain || closed != 1)
            {
                failed.Add($"close: warned={warned}, asked again after another change={askedAgain}, closed {closed} times");
            }

            vm.LockWhenSystemLocks = !vm.LockWhenSystemLocks;
            vm.KeepSyncProgress = keep;

            // Once saved, the screen shows what is saved.
            vm.AutoRefreshSeconds = refresh + 5;
            Pump(100);
            Run(vm.SaveCommand.ExecuteAsync(null));
            Pump(100);
            if (settings.AutoRefreshSeconds != refresh + 5 || vm.IsDirty || vm.CanSave || save.IsEffectivelyEnabled || badge.IsEffectivelyVisible)
            {
                failed.Add($"saved: saved value={settings.AutoRefreshSeconds}, dirty={vm.IsDirty}, can save={vm.CanSave}, Save enabled={save.IsEffectivelyEnabled}, badge={badge.IsEffectivelyVisible}");
            }

            // Badly read settings are held until reviewed and saved, so Save works with nothing changed.
            settings.RequireReview("A check made these up.");
            var held = new SettingsViewModel();
            held.NetworkMode = settings.UseBuiltInTor ? 1 : settings.ProxyAddress.Trim().Length > 0 ? 2 : 0; // the review starts from Tor (S1-06); keep the saved route here
            bool saveable = held.CanSave && !held.IsDirty;
            Run(held.SaveCommand.ExecuteAsync(null));
            if (!saveable || settings.NeedsReview || held.CanSave)
            {
                failed.Add($"held for review: could save={saveable}, still held={settings.NeedsReview}, can save after={held.CanSave}");
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
            window.Close();
            (settings.AutoRefreshSeconds, settings.AutoLockMinutes, settings.KeepSyncProgress) = (refresh, idle, keep);
            settings.ConfirmReview();
            AppSettings.Load(Path.Combine(Path.GetTempPath(), "xrt-no-such-settings-" + Guid.NewGuid().ToString("N") + ".json"));
            AppServices.Instance.SaveSettings();
        }

        Expect(failed.Count == 0,
            "Settings unsaved ok: Save changes is flat until a choice differs from what is saved, the header and the group show it, Close warns once and asks again after another change, and held settings can still be saved.",
            "Settings unsaved: " + string.Join("; ", failed));
    }

    /// <summary>Checks the number boxes of Settings as typed into: an emptied box keeps its setting and shows no error,
    /// a number typed after it counts, a box left empty shows its number again, and a fraction becomes a whole
    /// number.</summary>
    private static void CheckSettingsNumberBoxes(string outDir)
    {
        var failed = new List<string>();
        var vm = new SettingsViewModel { Section = SettingsSection.Security };
        Window window = ShowSettings(vm);
        try
        {
            // The count shows only with automatic destroy on; it is shown here without the question.
            if (SettingsPart<NumericUpDown>(window, "Settings.Lockout.DestroyCount")?.GetVisualAncestors().OfType<Grid>().FirstOrDefault() is { } countRow)
            {
                countRow.IsVisible = true;
                Settle();
            }

            Button close = SettingsPart<Button>(window, "Settings.Close")!;
            (string Id, Func<int> Setting, string Typed)[] boxes =
            [
                ("Settings.AutoLock", () => vm.AutoLockMinutes, "15"),
                ("Settings.AutoRefresh", () => vm.AutoRefreshSeconds, "45"),
                ("Settings.Lockout.DestroyCount", () => vm.LockoutDestroyCount, "30"),
            ];

            TextBox? TextOf(NumericUpDown field) => field.GetVisualDescendants().OfType<TextBox>().FirstOrDefault(t => t.Name == "PART_TextBox");
            void Empty(TextBox box)
            {
                box.Focus();
                box.SelectAll();
                Press(window, PhysicalKey.Backspace);
            }

            foreach ((string id, Func<int> setting, string typed) in boxes)
            {
                if (SettingsPart<NumericUpDown>(window, id) is not { } field || TextOf(field) is not { } box || !field.IsEffectivelyVisible)
                {
                    failed.Add(id + ": not on screen");
                    continue;
                }

                int before = setting();
                Empty(box);
                if (!string.IsNullOrEmpty(box.Text) || setting() != before || field.Value != before || DataValidationErrors.GetHasErrors(field))
                {
                    failed.Add($"{id} emptied: text '{box.Text}', setting {setting()} (was {before}), value {field.Value}, error shown={DataValidationErrors.GetHasErrors(field)}");
                }

                if (id == "Settings.AutoLock")
                {
                    Shoot(window, Path.Combine(outDir, "settings-number-box-emptied.png"));
                }

                window.KeyTextInput(typed);
                Settle();
                int wanted = int.Parse(typed, System.Globalization.CultureInfo.InvariantCulture);
                if (setting() != wanted || DataValidationErrors.GetHasErrors(field))
                {
                    failed.Add($"{id} typed {typed}: setting {setting()}, error shown={DataValidationErrors.GetHasErrors(field)}");
                }

                Empty(box);
                close.Focus();
                Settle();
                if (box.Text != typed || setting() != wanted || DataValidationErrors.GetHasErrors(field))
                {
                    failed.Add($"{id} left empty: text '{box.Text}', setting {setting()}, error shown={DataValidationErrors.GetHasErrors(field)}");
                }
            }

            // A fraction counts as the nearest whole number, and the box shows that number once left.
            if (SettingsPart<NumericUpDown>(window, "Settings.AutoLock") is { } lockField && TextOf(lockField) is { } lockBox)
            {
                Empty(lockBox);
                window.KeyTextInput("7" + lockField.NumberFormat!.NumberDecimalSeparator + "6");
                Settle();
                close.Focus();
                Settle();
                if (vm.AutoLockMinutes != 8 || lockBox.Text != "8" || DataValidationErrors.GetHasErrors(lockField))
                {
                    failed.Add($"fraction: setting {vm.AutoLockMinutes}, text '{lockBox.Text}', error shown={DataValidationErrors.GetHasErrors(lockField)}");
                }
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Settings number boxes ok: an emptied box keeps its setting without an error, a typed number counts, a box left empty shows its number again, and a fraction becomes a whole number.",
            "Settings number boxes: " + string.Join("; ", failed));
    }

    /// <summary>Checks that a change needing a password raises its panel once, and that a refused password shakes it.</summary>
    private static void CheckSettingsPasswordPanelMotion(string outDir)
    {
        var failed = new List<string>();
        var vm = new SettingsViewModel { VaultExists = true };
        Window window = ShowSettings(vm);
        try
        {
            Border panel = SettingsPart<Border>(window, "Settings.ConfirmPanel")!;
            if (panel.IsVisible)
            {
                failed.Add("the panel shows before anything asks for a password");
            }

            vm.WalletRpcBinaryPath = "/opt/xrt-check/monero-wallet-rpc"; // another program, so it takes the password
            Pump(0); // after one pass it has started from nothing and is not yet in place
            double rising = panel.Opacity;
            bool shown = panel.IsVisible && vm.SaveNeedsPassword;
            Pump(500);
            if (!shown || !(rising < 0.99) || panel.Opacity != 1 || !IsResting(panel))
            {
                failed.Add($"rise: shown={shown}, opacity {rising:0.00} as it appeared (expected it still rising), {panel.Opacity:0.00} at rest, at rest={IsResting(panel)}");
            }

            vm.WalletRpcBinaryPath += "2"; // still asking, so there is no second rise
            Pump(0);
            if (panel.Opacity != 1)
            {
                failed.Add($"typing on made the panel rise again ({panel.Opacity:0.00})");
            }

            Shoot(window, Path.Combine(outDir, "settings-password-panel.png"));

            Run(vm.SaveCommand.ExecuteAsync(null)); // refused, with no password typed
            bool shook = false;
            for (int i = 0; i < 80 && !shook; i++)
            {
                Pump(0);
                shook |= !IsResting(panel);
            }

            Pump(600);
            if (!shook || !IsResting(panel) || vm.SavedMessage.StartsWith("Type your password", StringComparison.Ordinal) is false)
            {
                failed.Add($"shake: moved={shook}, at rest after={IsResting(panel)}, message='{vm.SavedMessage}'");
            }

            vm.WalletRpcBinaryPath = AppServices.Instance.Settings.WalletRpcBinaryPath; // taken back, so the panel goes
            Pump(100);
            if (panel.IsVisible)
            {
                failed.Add("the panel stayed after the change was taken back");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Settings password panel ok: it rises in once when a change takes a password, and shakes when the password is refused.",
            "Settings password panel: " + string.Join("; ", failed));
    }

    /// <summary>Checks that each password field has an eye showing that field alone, that a click on it leaves the typing in
    /// the field, and that the new password has a meter following its strength.</summary>
    private static void CheckSettingsPasswordFields(string outDir)
    {
        var failed = new List<string>();
        var vm = new SettingsViewModel { VaultExists = true, Section = SettingsSection.Vault };
        Window window = ShowSettings(vm);
        try
        {
            foreach ((string field, string eye, SecretText secret, string word) in new (string, string, SecretText, string)[]
                     {
                         ("Settings.CurrentPassword", "Settings.RevealCurrent", vm.CurrentPassword, "Old-Rove-41"),
                         ("Settings.NewPassword", "Settings.RevealNew", vm.NewPassword, "Hunter2-Rove"),
                         ("Settings.NewPasswordConfirm", "Settings.RevealNewConfirm", vm.NewPasswordConfirm, "Hunter2-Rove"),
                     })
            {
                var box = SettingsPart<SecretTextBox>(window, field);
                RevealButton? button = SettingsPart<RevealButton>(window, eye);
                if (box is null || button is null)
                {
                    failed.Add($"{field}: field={box is not null}, eye={button is not null}");
                    continue;
                }

                secret.Set(word);
                Pump(100);
                string masked = new((char)0x2022, word.Length);
                bool hiddenFirst = box.Text == masked && !box.RevealPassword;

                box.Focus();
                Settle();
                ClickAt(window, button);
                bool shown = box.RevealPassword && box.Text == word && box.IsFocused;

                // The others stay hidden while this one shows.
                bool othersHidden = vm.CurrentPassword.Length == 0 || field == "Settings.CurrentPassword"
                                    || SettingsPart<SecretTextBox>(window, "Settings.CurrentPassword") is not { RevealPassword: true };
                ClickAt(window, button);
                bool hiddenAgain = !box.RevealPassword && box.Text == masked && box.IsFocused;
                if (!hiddenFirst || !shown || !othersHidden || !hiddenAgain)
                {
                    failed.Add($"{field}: hidden at first={hiddenFirst}, eye shows it and keeps the focus={shown}, hidden again={hiddenAgain}");
                }

                // Tab reaches it after its field.
                box.Focus();
                Settle();
                Press(window, PhysicalKey.Tab);
                if (!button.IsFocused)
                {
                    failed.Add($"{field}: Tab from the field did not reach its eye");
                }

                secret.Clear();
                Pump(50);
            }

            // The meter follows the strength of the new password.
            ProgressBar meter = window.GetVisualDescendants().OfType<ProgressBar>().First(p => p.Classes.Contains("meter"));
            bool hiddenEmpty = !meter.IsEffectivelyVisible && vm.NewPasswordStrength.Length == 0;
            vm.NewPassword.Set("abcd1234");
            Pump(150);
            bool weak = meter.IsEffectivelyVisible && vm.NewPasswordStrength == "Easy to guess" && !meter.Classes.Contains("strong") && meter.Value <= 2;
            vm.NewPassword.Set("correct horse battery staple 41!");
            for (int i = 0; i < 30 && meter.Value != vm.NewPasswordScore; i++)
            {
                Pump(100); // the bar eases toward its value
            }

            bool strong = meter.IsEffectivelyVisible && vm.NewPasswordIsStrong && meter.Classes.Contains("strong") && vm.NewPasswordScore >= 4 && meter.Value == vm.NewPasswordScore
                          && vm.NewPasswordStrength.Contains("roughly", StringComparison.Ordinal) && !vm.NewPasswordStrength.Contains("VeryStrong", StringComparison.Ordinal);
            Shoot(window, Path.Combine(outDir, "settings-password-meter.png"));
            if (!hiddenEmpty || !weak || !strong)
            {
                failed.Add($"meter: hidden while empty={hiddenEmpty}, weak={weak}, strong={strong} ('{vm.NewPasswordStrength}', score {vm.NewPasswordScore}, bar {meter.Value})");
            }

            // Changing the password empties the fields and hides them again.
            SecretTextBox newBox = SettingsPart<SecretTextBox>(window, "Settings.NewPassword")!;
            vm.CurrentPassword.Set("not-the-password");
            vm.NewPassword.Set("another-Rove-Hunter-77");
            vm.NewPasswordConfirm.Set("another-Rove-Hunter-77");
            Pump(50);
            newBox.RevealPassword = true;
            Run(vm.ChangePasswordCommand.ExecuteAsync(null));
            Pump(50);
            RevealButton? newEye = SettingsPart<RevealButton>(window, "Settings.RevealNew");
            if (newBox.RevealPassword || newEye?.IsChecked == true || vm.NewPassword.Length != 0)
            {
                failed.Add($"after a change the new password stayed shown (box {newBox.RevealPassword}, eye {newEye?.IsChecked}) or its text stayed ({vm.NewPassword.Length})");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Settings password fields ok: an eye on each shows that field alone and a click keeps the typing in it, Tab reaches it, and the new password has a meter.",
            "Settings password fields: " + string.Join("; ", failed));
    }

    /// <summary>Checks that the state of each browser and of the monero: links is a word in a pill, with anything else known
    /// on a line beside it. Earlier screens may have connected Chrome in this profile, so the state is described for Firefox
    /// under a key nobody watches, and whatever the check connects on screen it takes back.</summary>
    private static void CheckSettingsStatusPills(string outDir)
    {
        var failed = new List<string>();
        AppServices app = AppServices.Instance;
        string folder = Path.Combine(Path.GetTempPath(), "xrt-pill-check-" + Guid.NewGuid().ToString("N"));
        string exe = Path.Combine(folder, "Xrypt");
        const string Key = "pill-check"; // no browser is watched under this key

        var (state, detail, on, elsewhere, canDisconnect) = SettingsViewModel.DescribeBrowser(CompanionBrowser.Firefox, Key, string.Empty);
        if ((state, detail, on, elsewhere, canDisconnect) != ("Not offered on this system", string.Empty, false, false, false))
        {
            failed.Add($"without a program to point at: {state}, '{detail}'");
        }

        Directory.CreateDirectory(folder);
        File.WriteAllText(exe, "check");
        try
        {
            BrowserRegistration.Unregister(CompanionBrowser.Firefox, app.BrowserPaths, app.UserRegistry);
            var idle = SettingsViewModel.DescribeBrowser(CompanionBrowser.Firefox, Key, exe);
            if (idle != ("Not connected", string.Empty, false, false, false))
            {
                failed.Add($"before connecting: {idle}");
            }

            // A registration is connected while the settings list the browser.
            BrowserRegistration.Register(CompanionBrowser.Firefox, exe, app.BrowserPaths, app.UserRegistry);
            var unused = SettingsViewModel.DescribeBrowser(CompanionBrowser.Firefox, Key, exe);
            if (unused.state != "Not in use" || unused.on || unused.elsewhere || !unused.canDisconnect)
            {
                failed.Add($"set up earlier and not in the settings: {unused}"); // the program refuses it, so Connect is offered
            }

            app.Settings.ConnectedBrowsers.Add(Key);
            var connected = SettingsViewModel.DescribeBrowser(CompanionBrowser.Firefox, Key, exe);
            app.Settings.ConnectedBrowsers.Remove(Key);
            if (connected.state != "Connected" || !connected.on || connected.elsewhere || !connected.canDisconnect
                || connected.detail.Contains((char)0x00B7) || (connected.detail.Length > 0 && !connected.detail.Contains("its extension", StringComparison.OrdinalIgnoreCase)))
            {
                failed.Add($"after connecting: {connected}");
            }

            // Asked about the file of another program, the same registration leads elsewhere.
            string other = Path.Combine(folder, "Other");
            File.WriteAllText(other, "other");
            var elsewhereOf = SettingsViewModel.DescribeBrowser(CompanionBrowser.Firefox, Key, other);
            if (elsewhereOf.state != "A different program" || !elsewhereOf.elsewhere || elsewhereOf.on || !elsewhereOf.detail.StartsWith("Points to", StringComparison.Ordinal))
            {
                failed.Add($"a registration that leads to another program: {elsewhereOf}");
            }
        }
        finally
        {
            BrowserRegistration.Unregister(CompanionBrowser.Firefox, app.BrowserPaths, app.UserRegistry);
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch (IOException)
            {
            }
        }

        // On screen, where the app can be pointed at (not under dotnet), the state is a pill instead of a sentence, green once connected.
        if (AppServices.ExecutablePath is not null)
        {
            var vm = new SettingsViewModel { Section = SettingsSection.Companion };
            bool chromeWasConnected = vm.ChromeConnected;
            Window window = ShowSettings(vm);
            try
            {
                Border? PillOf(string id) => SettingsPart<TextBlock>(window, id)?.GetVisualAncestors().OfType<Border>().FirstOrDefault(b => b.Classes.Contains("pill"));
                if (SettingsPart<TextBlock>(window, "Settings.ChromeState")?.Text != vm.ChromeState || PillOf("Settings.ChromeState") is null || PillOf("Settings.LinksState") is null)
                {
                    failed.Add("on screen: the state of each connection is not in a pill");
                }

                if (!chromeWasConnected && PillOf("Settings.ChromeState")?.Classes.Contains("success") == true)
                {
                    failed.Add("on screen: Chrome is not connected, yet its pill is green");
                }

                vm.ConnectBrowserCommand.Execute("chrome");
                Pump(300);
                if (vm.ChromeState != "Connected" || SettingsPart<TextBlock>(window, "Settings.ChromeState")?.Text != "Connected"
                    || PillOf("Settings.ChromeState")?.Classes.Contains("success") != true || PillOf("Settings.FirefoxState")?.Classes.Contains("success") == true)
                {
                    failed.Add($"on screen after connecting Chrome: '{vm.ChromeState}', green={PillOf("Settings.ChromeState")?.Classes.Contains("success")}, Firefox green={PillOf("Settings.FirefoxState")?.Classes.Contains("success")}");
                }

                Shoot(window, Path.Combine(outDir, "settings-browser-link-pills.png"));
                AppTheme.Apply(AppTheme.Light);
                Settle();
                Shoot(window, Path.Combine(outDir, "settings-browser-link-pills-light.png"));
            }
            finally
            {
                AppTheme.Apply(AppTheme.Dark);
                if (!chromeWasConnected)
                {
                    vm.DisconnectBrowserCommand.Execute("chrome");
                }

                window.Close();
            }
        }

        Expect(failed.Count == 0,
            "Settings status pills ok: the state of each browser is a word in a pill, with anything else known beside it.",
            "Settings status pills: " + string.Join("; ", failed));
    }
}
