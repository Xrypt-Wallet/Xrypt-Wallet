using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the modal sheets. The entry point below also runs the checks for the backup note, the number fields,
/// the Manage sections, the reveal buttons, the editor keys and the help notes outside Settings, kept in the files beside
/// this one; renders land beside the other screens.</summary>
internal static partial class Program
{
    private static void CheckSheetsAndForms(string outDir)
    {
        CheckSheetsAreOpaque(outDir);
        CheckModalSheetsKeepTab();
        CheckShortcutsWaitUnderASheet();
        CheckBackupSavedIsSeen(outDir);
        CheckNumberFieldsAreFields(outDir);
        CheckManageSections(outDir);
        CheckNodePicker(outDir);
        CheckWalletInfo(outDir);
        CheckEdgeCases();
        CheckRevealButtons(outDir);
        CheckEscCancelsEditors();
        CheckTabShortcutHints();
        CheckScreenHelpNotes();
    }

    private static void SaveFrame(Window window, string outDir, string name)
    {
        using var frame = window.CaptureRenderedFrame();
        frame!.Save(Path.Combine(outDir, name + ".png"), Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
    }

    private static string Describe(IInputElement? element) =>
        element is Control c ? $"{c.GetType().Name} {Avalonia.Automation.AutomationProperties.GetAutomationId(c)}".Trim() : "nothing";

    private static string IdOf(IInputElement? element) =>
        element is Control c ? Avalonia.Automation.AutomationProperties.GetAutomationId(c) ?? string.Empty : string.Empty;

    /// <summary>Checks that the sheets over a scrim (Manage, the backup check, the imported-seed address and the two of an
    /// added wallet) are opaque in both themes, so the receive QR, the balance and the form behind them do not show through.</summary>
    private static void CheckSheetsAreOpaque(string outDir)
    {
        var failed = new List<string>();
        try
        {
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                void Opaque(string what, Border? sheet)
                {
                    if (sheet?.Background is not ISolidColorBrush { Color.A: 255 })
                    {
                        failed.Add($"{theme} {what}: background {(sheet?.Background as ISolidColorBrush)?.Color.ToString() ?? "(none)"}");
                    }
                }

                WalletViewModel wallet = Wallet();
                wallet.OpenManageCommand.Execute(null);
                Window window = ShowWallet(wallet);
                try
                {
                    Opaque("Manage", window.GetVisualDescendants().OfType<Xrypt.App.Views.Wallet.ManageSheet>().First()
                        .GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Classes.Contains("card")));
                    SaveFrame(window, outDir, $"sheets-manage-over-balance-{theme.ToLowerInvariant()}");
                }
                finally
                {
                    window.Close();
                }

                var create = (CreateWalletViewModel)CreateVaultWithSeed();
                create.RealVerified = false;
                create.ShowVerifyOverlay = true;
                create.ConfirmRealAddress = SampleAddress('5', 51);
                create.ShowAddressConfirm = true;
                window = ShowContent(new CreateWalletView { DataContext = create });
                try
                {
                    Opaque("Create, backup check", window.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Name == "VerifySheet"));
                    Opaque("Create, address", window.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Name == "AddressSheet"));
                    create.ShowAddressConfirm = false;
                    Settle();
                    SaveFrame(window, outDir, $"sheets-create-verify-{theme.ToLowerInvariant()}");
                }
                finally
                {
                    window.Close();
                }

                var add = (AddWalletViewModel)AddWalletNewWithSeed();
                add.ConfirmAddress = SampleAddress('5', 52);
                add.ShowVerifyOverlay = true;
                add.ShowConfirm = true;
                window = ShowContent(new AddWalletView { DataContext = add });
                try
                {
                    Opaque("Add, backup check", window.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Name == "VerifySheet"));
                    Opaque("Add, address", window.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Name == "ConfirmSheet"));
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
            "Sheets ok: Manage and the backup and address sheets of Create and Add are opaque in both themes.",
            "Sheets: " + string.Join("; ", failed));
    }

    /// <summary>Checks that while a sheet of the create or add screen is open the focus is on it and not on the form behind the
    /// scrim, Tab and Shift+Tab cycle through its controls, it scrolls in a short window as the send review does, and Esc
    /// closes it as its Cancel button does.</summary>
    private static void CheckModalSheetsKeepTab()
    {
        var failed = new List<string>();

        void Round(Window window, Visual sheet, string what, string expectedFocus)
        {
            if (IdOf(Focused(window)) != expectedFocus)
            {
                failed.Add($"{what}: opened with the focus on {Describe(Focused(window))}, wanted {expectedFocus}");
            }

            if (KeyboardNavigation.GetTabNavigation((InputElement)sheet) != KeyboardNavigationMode.Cycle
                || !sheet.GetVisualAncestors().OfType<ScrollViewer>().Any())
            {
                failed.Add($"{what}: no tab cycle or no scroll viewer");
            }

            for (int i = 0; i < 16; i++)
            {
                RawInputModifiers mods = i < 8 ? RawInputModifiers.None : RawInputModifiers.Shift;
                window.KeyPressQwerty(PhysicalKey.Tab, mods);
                window.KeyReleaseQwerty(PhysicalKey.Tab, mods);
                Settle();
                if (!Within(Focused(window), sheet))
                {
                    failed.Add($"{what}: Tab {i + 1} focused {Describe(Focused(window))}");
                    break;
                }
            }
        }

        var create = (CreateWalletViewModel)CreateVaultWithSeed();
        create.RealVerified = false;
        Window w = ShowContent(new CreateWalletView { DataContext = create });
        try
        {
            FindIn<Control>(w, "Create.Password")!.Focus();
            Settle();
            create.ShowVerifyOverlay = true;
            Settle();
            Round(w, w.GetVisualDescendants().OfType<Border>().First(b => b.Name == "VerifySheet"), "Create, backup check", "Verify.Input1");
            Press(w, PhysicalKey.Escape);
            if (create.ShowVerifyOverlay)
            {
                failed.Add("Create: Esc left the backup check open");
            }

            create.ConfirmRealAddress = SampleAddress('5', 53);
            create.ShowAddressConfirm = true;
            Settle();
            Round(w, w.GetVisualDescendants().OfType<Border>().First(b => b.Name == "AddressSheet"), "Create, address", "Confirm.No");
            Press(w, PhysicalKey.Escape);
            if (create.ShowAddressConfirm)
            {
                failed.Add("Create: Esc left the address sheet open");
            }
        }
        finally
        {
            w.Close();
        }

        var add = (AddWalletViewModel)AddWalletNewWithSeed();
        w = ShowContent(new AddWalletView { DataContext = add });
        try
        {
            FindIn<Control>(w, "AddWallet.Name")!.Focus();
            Settle();
            add.ShowVerifyOverlay = true;
            Settle();
            Round(w, w.GetVisualDescendants().OfType<Border>().First(b => b.Name == "VerifySheet"), "Add, backup check", "AddWallet.Verify.Input1");
            Press(w, PhysicalKey.Escape);
            if (add.ShowVerifyOverlay)
            {
                failed.Add("Add: Esc left the backup check open");
            }

            add.ConfirmAddress = SampleAddress('5', 54);
            add.ShowConfirm = true;
            Settle();
            Round(w, w.GetVisualDescendants().OfType<Border>().First(b => b.Name == "ConfirmSheet"), "Add, address", "AddWallet.ConfirmNo");
            Press(w, PhysicalKey.Escape);
            if (add.ShowConfirm)
            {
                failed.Add("Add: Esc left the address sheet open");
            }
        }
        finally
        {
            w.Close();
        }

        Expect(failed.Count == 0,
            "Modal sheets ok: the backup check and the address sheet of Create and Add take the focus, keep Tab inside, scroll, and close on Esc.",
            "Modal sheets: " + string.Join("; ", failed));
    }

    /// <summary>Checks that with the send review or the Manage sheet open, Ctrl+1 to 6 and Ctrl+R leave the screen under it
    /// alone, Ctrl+H still hides the amounts, and the shortcuts work again once the sheet closes.</summary>
    private static void CheckShortcutsWaitUnderASheet()
    {
        var failed = new List<string>();
        WalletViewModel vm = Wallet();
        vm.SelectedTab = 0;
        Window window = ShowWallet(vm);
        try
        {
            RawInputModifiers command = OperatingSystem.IsMacOS() ? RawInputModifiers.Meta : RawInputModifiers.Control;
            void Chord(PhysicalKey key)
            {
                window.KeyPressQwerty(key, command);
                window.KeyReleaseQwerty(key, command);
                Settle();
            }

            foreach ((string sheet, Action open, Action close) in new (string, Action, Action)[]
                     {
                         ("Manage", () => vm.OpenManageCommand.Execute(null), () => vm.CloseManageCommand.Execute(null)),
                         ("send review", () => vm.ShowSendConfirm = true, () => vm.ShowSendConfirm = false),
                     })
            {
                open();
                Settle();
                Chord(PhysicalKey.Digit3);
                if (vm.SelectedTab != 0)
                {
                    failed.Add($"{sheet}: Ctrl+3 went to tab {vm.SelectedTab}");
                }

                vm.Status = "no refresh yet"; // a refresh shows "Refreshing..." as soon as it starts
                Chord(PhysicalKey.R);
                if (vm.Status != "no refresh yet")
                {
                    failed.Add($"{sheet}: Ctrl+R started a refresh ('{vm.Status}')");
                }

                bool hiddenBefore = vm.HideBalances;
                Chord(PhysicalKey.H);
                if (vm.HideBalances == hiddenBefore)
                {
                    failed.Add($"{sheet}: Ctrl+H no longer hides the amounts");
                }

                Chord(PhysicalKey.H);
                close();
                Settle();
                Chord(PhysicalKey.Digit3);
                if (vm.SelectedTab != 2)
                {
                    failed.Add($"{sheet}: Ctrl+3 stayed away after the sheet closed (tab {vm.SelectedTab})");
                }

                vm.SelectedTab = 0;
            }
        }
        finally
        {
            vm.Profile.SetHideBalances(false);
            window.Close();
        }

        Expect(failed.Count == 0,
            "Shortcuts under a sheet ok: Ctrl+1 to 6 and Ctrl+R wait while the send review or Manage is open, Ctrl+H still works, and all of them work again afterward.",
            "Shortcuts under a sheet: " + string.Join("; ", failed));
    }

}
