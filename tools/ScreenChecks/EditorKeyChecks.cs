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

/// <summary>Checks Esc in the inline editors and the shortcut hints of the tabs.</summary>
internal static partial class Program
{
    /// <summary>Checks that Esc cancels the contact or address label being edited while the focus is in its editor, as
    /// its Cancel button does, and that an Esc with the focus elsewhere leaves the draft alone.</summary>
    private static void CheckEscCancelsEditors()
    {
        var failed = new List<string>();
        WalletViewModel vm = Wallet();
        vm.SelectedTab = 3;
        Window window = ShowWallet(vm);
        try
        {
            vm.NewContactCommand.Execute(null);
            vm.ContactName = "Otto";
            Settle();
            FindIn<Control>(window, "Wallet.Refresh")!.Focus();
            Pump(100);
            Tap(window, PhysicalKey.Escape);
            if (!vm.ContactEditorOpen || vm.ContactName != "Otto")
            {
                failed.Add("Esc with the focus outside the contact editor closed it or lost the draft");
            }

            FindIn<Control>(window, "Contacts.Note")!.Focus();
            Pump(100);
            Tap(window, PhysicalKey.Escape);
            if (vm.ContactEditorOpen)
            {
                failed.Add("Esc in the contact editor left it open");
            }

            vm.SelectedTab = 0;
            Settle();
            AddressRow row = vm.Addresses[1];
            vm.EditLabelCommand.Execute(row);
            Settle();
            TextBox editor = window.GetVisualDescendants().OfType<TextBox>()
                .First(t => Avalonia.Automation.AutomationProperties.GetAutomationId(t) == "Receive.LabelEditor" && t.IsEffectivelyVisible);
            string label = row.Label;
            row.LabelDraft = "half typed";
            FindIn<Control>(window, "Wallet.Refresh")!.Focus();
            Pump(100);
            Tap(window, PhysicalKey.Escape);
            if (!row.IsEditing)
            {
                failed.Add("Esc with the focus outside the label editor closed it");
            }

            editor.Focus();
            Pump(100);
            Tap(window, PhysicalKey.Escape);
            if (row.IsEditing || row.Label != label)
            {
                failed.Add($"Esc in the label editor: editing={row.IsEditing}, label '{row.Label}' (was '{label}')");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Esc ok: the key cancels the contact or address label being edited while the focus is in it, and otherwise leaves the draft alone.",
            "Esc: " + string.Join("; ", failed));
    }

    /// <summary>Checks that the tooltip of each wallet tab names its shortcut, Ctrl (Cmd on macOS) and its number.</summary>
    private static void CheckTabShortcutHints()
    {
        string command = OperatingSystem.IsMacOS() ? "Cmd" : "Ctrl";
        string[] names = ["Receive", "Send", "History", "Contacts", "Tools", "Coins"];
        Window window = ShowWallet(Wallet());
        try
        {
            TabItem[] tabs = FindIn<TabControl>(window, "Wallet.Tabs")!.GetVisualDescendants().OfType<TabItem>().ToArray();
            var got = new List<string>();
            for (int i = 0; i < names.Length; i++)
            {
                got.Add(i < tabs.Length ? $"{ToolTip.GetTip(tabs[i])} / {Avalonia.Automation.AutomationProperties.GetAcceleratorKey(tabs[i])}" : "(missing)");
            }

            Expect(tabs.Length == names.Length && got.Select((g, i) => g == $"{names[i]} ({command}+{i + 1}) / {command}+{i + 1}").All(ok => ok),
                "Tab hints ok: the tooltip and accelerator of each tab name its Ctrl+1 to Ctrl+6 shortcut.",
                "Tab hints: " + string.Join("; ", got));
        }
        finally
        {
            window.Close();
        }
    }
}
