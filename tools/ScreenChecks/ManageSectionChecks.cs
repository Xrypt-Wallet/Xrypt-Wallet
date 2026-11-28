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

/// <summary>Checks the Manage sheet and its sections.</summary>
internal static partial class Program
{
    private static void Tap(Window window, PhysicalKey key, RawInputModifiers modifiers = RawInputModifiers.None)
    {
        window.KeyPressQwerty(key, modifiers);
        window.KeyReleaseQwerty(key, modifiers);
        Pump(100);
    }

    private static bool OnScreen(Window window, string id) => FindIn<Control>(window, id) is { IsEffectivelyVisible: true };

    /// <summary>Chooses the pill of a section. The TabControl of the sheet is not the wallet's, so SelectTab does not apply.</summary>
    private static void ShowManageSection(WalletViewModel vm, int section)
    {
        vm.ManageSection = section;
        Pump(150);
    }

    /// <summary>Checks that the Manage sheet is four sections on a pill strip in the look of the wallet: name and node,
    /// accounts, backup and keys, remove. It opens on the first with the fields of the others off screen, each section
    /// fits a 760 px window, the arrow keys move between the pills, and leaving a section takes the seed and keys, the
    /// typed passwords and the last notice with it.</summary>
    private static void CheckManageSections(string outDir)
    {
        var failed = new List<string>();
        var heights = new List<string>();
        try
        {
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                WalletViewModel vm = Wallet();
                Window window = ShowWallet(vm);
                try
                {
                    vm.OpenManageCommand.Execute(null);
                    Settle();
                    bool Has(string id) => OnScreen(window, id);
                    var sheet = window.GetVisualDescendants().OfType<Xrypt.App.Views.Wallet.ManageSheet>().First();
                    TabControl sections = FindIn<TabControl>(window, "Manage.Sections")!;
                    string[] only = ["Manage.Name", "Manage.NewAccountLabel", "Manage.RevealPassword", "Manage.RemoveName"];
                    string[] names = ["general", "accounts", "backup", "remove"];

                    if (sections.ItemCount != 4)
                    {
                        failed.Add($"{theme}: {sections.ItemCount} pills");
                    }

                    for (int section = 0; section < 4; section++)
                    {
                        ShowManageSection(vm, section);
                        for (int other = 0; other < 4; other++)
                        {
                            if (Has(only[other]) != (other == section))
                            {
                                failed.Add($"{theme}: section {section}, {only[other]} on screen={Has(only[other])}");
                            }
                        }

                        Settle();
                        if (theme == AppTheme.Dark)
                        {
                            heights.Add($"{names[section]} {sheet.Bounds.Height + 32:0}");
                        }

                        if (sheet.Bounds.Height + 32 > 760 - 46)
                        {
                            failed.Add($"{theme}: the {names[section]} section is {sheet.Bounds.Height + 32:0} px, the window shows {760 - 46}");
                        }

                        SaveFrame(window, outDir, $"sheets-manage-{names[section]}-{theme.ToLowerInvariant()}");
                    }

                    // The tallest is backup and keys with the seed and both keys shown.
                    var shown = (WalletViewModel)WalletManageSecrets();
                    Window tall = ShowWallet(shown);
                    try
                    {
                        var tallSheet = tall.GetVisualDescendants().OfType<Xrypt.App.Views.Wallet.ManageSheet>().First();
                        if (theme == AppTheme.Dark)
                        {
                            heights.Add($"backup with the seed shown {tallSheet.Bounds.Height + 32:0}");
                        }

                        if (!OnScreen(tall, "Manage.Seed") || tallSheet.Bounds.Height + 32 > 760 - 46)
                        {
                            failed.Add($"{theme}: the backup section with the seed shown: seed on screen={OnScreen(tall, "Manage.Seed")}, {tallSheet.Bounds.Height + 32:0} px");
                        }

                        SaveFrame(tall, outDir, $"sheets-manage-backup-shown-{theme.ToLowerInvariant()}");
                    }
                    finally
                    {
                        tall.Close();
                    }

                    if (theme == AppTheme.Dark)
                    {
                        // Leaving a section takes the seed and keys, what was typed and the notice.
                        ShowManageSection(vm, 2);
                        (vm.RevealedMnemonic, vm.RevealedViewKey) = ("abbey ability able", SampleTxId(68));
                        vm.SecretsShown = true;
                        vm.RevealPassword.Set("typed-here");
                        vm.RemovePassword.Set("typed-there");
                        vm.RemoveConfirmName = "Daily";
                        Run(vm.RemoveWalletCommand.ExecuteAsync(null)); // leaves a notice in the section
                        string said = vm.ManageNotice;
                        ShowManageSection(vm, 0);
                        if (vm.SecretsShown || vm.RevealedMnemonic.Length > 0 || vm.RevealedViewKey.Length > 0)
                        {
                            failed.Add("leaving Backup left the seed and keys shown");
                        }

                        if (!vm.RevealPassword.IsEmpty || !vm.RemovePassword.IsEmpty || vm.RemoveConfirmName.Length > 0)
                        {
                            failed.Add("leaving a section kept a typed password or name");
                        }

                        if (said.Length == 0 || vm.ManageNotice.Length > 0)
                        {
                            failed.Add($"the notice ('{said}') stayed after leaving its section ('{vm.ManageNotice}')");
                        }

                        ShowManageSection(vm, 2);
                        if (Has("Manage.Seed"))
                        {
                            failed.Add("the seed was on screen again on returning to Backup");
                        }

                        // The arrow keys move between the pills.
                        ShowManageSection(vm, 0);
                        TabItem first = sections.GetVisualDescendants().OfType<TabItem>().First();
                        first.Focus();
                        Pump(100);
                        Tap(window, PhysicalKey.ArrowRight);
                        if (vm.ManageSection != 1)
                        {
                            failed.Add($"Right arrow on the first pill went to section {vm.ManageSection}");
                        }

                        // The sheet opens on the first section again.
                        vm.CloseManageCommand.Execute(null);
                        vm.ManageSection = 3;
                        vm.OpenManageCommand.Execute(null);
                        if (vm.ManageSection != 0)
                        {
                            failed.Add("the sheet did not open on its first section");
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
            $"Manage sections ok: four pills with one section on screen at a time, each under 714 px ({string.Join(", ", heights)}); the arrow keys move between them, and leaving one hides the seed and keys and clears the typing.",
            "Manage sections: " + string.Join("; ", failed));
    }
}
