using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.VisualTree;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the help notes of Settings (a short caption with an "i" that holds the full explanation) and that the
/// text of Settings stays inside its cards at the narrow and the usual window width.</summary>
internal static partial class Program
{
    private static void CheckHelpNotesAndCardText()
    {
        CheckHelpNotesAreComplete();
        CheckHelpNoteOpensAndCloses();
        CheckSettingsTextStaysInCards();
    }

    /// <summary>Checks every help note of Settings: an explanation behind the "i", a button named "More about ..." with the
    /// explanation as its help text and in its tooltip, a stable id of its own ending in ".Info", and no em dash.</summary>
    private static void CheckHelpNotesAreComplete()
    {
        var failed = new List<string>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var vm = new SettingsViewModel();
        Window window = ShowSettings(vm);
        try
        {
            // Each group is shown once, since the content of a radio button is only built while its group shows.
            var notes = new HashSet<HelpNote>();
            for (int section = 0; section < 6; section++)
            {
                vm.Section = section;
                Pump(150);
                notes.UnionWith(window.GetVisualDescendants().OfType<HelpNote>());
            }

            foreach (HelpNote note in notes)
            {
                Button button = note.InfoButton;
                string id = Avalonia.Automation.AutomationProperties.GetAutomationId(button) ?? string.Empty;
                string detail = note.Detail ?? string.Empty;
                string name = Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(button).GetName();
                string help = Avalonia.Automation.AutomationProperties.GetHelpText(button) ?? string.Empty;
                string tip = ToolTip.GetTip(button) is ToolTip { Content: TextBlock t } ? t.Text ?? string.Empty : string.Empty;
                if (!id.EndsWith(".Info", StringComparison.Ordinal) || id.Length <= ".Info".Length || !ids.Add(id))
                {
                    failed.Add($"a note has the id '{id}' (each needs one of its own, ending in .Info)");
                }

                if (detail.Trim().Length == 0)
                {
                    failed.Add(id + ": no explanation");
                }

                if (string.IsNullOrWhiteSpace(note.Title) || name != "More about " + note.Title)
                {
                    failed.Add($"{id}: the button is announced as '{name}'");
                }

                if (help != detail || tip != detail)
                {
                    failed.Add($"{id}: help text or tooltip differs from the explanation");
                }

                if ((note.Summary ?? string.Empty).Contains('—') || detail.Contains('—'))
                {
                    failed.Add(id + ": an em dash");
                }
            }

            if (notes.Count < 23)
            {
                failed.Add($"only {notes.Count} notes in Settings");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            $"Help notes ok: the {ids.Count} notes of Settings (with the setup panels it holds) each hold an explanation, read as the help text of a button named after its subject, with an id of its own.",
            "Help notes: " + string.Join("; ", failed));
    }

    /// <summary>Checks that the explanation of a note opens in a flyout on a click, Enter or Space, that Esc closes the
    /// flyout and not Settings, that Tab reaches the "i" after the switch it explains, and that keyboard focus on the "i"
    /// shows the explanation as a tooltip.</summary>
    private static void CheckHelpNoteOpensAndCloses()
    {
        var failed = new List<string>();
        var vm = new SettingsViewModel { Section = SettingsSection.Security };
        Window window = ShowSettings(vm);
        try
        {
            HelpNote? note = window.GetVisualDescendants().OfType<HelpNote>()
                .FirstOrDefault(n => Avalonia.Automation.AutomationProperties.GetAutomationId(n.InfoButton) == "Settings.KeepSyncProgress.Info");
            ToggleSwitch? toggle = SettingsPart<ToggleSwitch>(window, "Settings.KeepSyncProgress");
            if (note is null || toggle is null)
            {
                Expect(false, string.Empty, "Help note: the note of Remember sync progress is missing");
                return;
            }

            note.InfoButton.BringIntoView();
            Settle();
            bool StillOnSettings() => window.DataContext is MainWindowViewModel { Current: SettingsViewModel };
            bool Shows()
            {
                return note.IsDetailOpen && note.InfoButton.Flyout is Flyout { Content: TextBlock shown }
                       && shown.Text == note.Detail && shown.IsEffectivelyVisible && TopLevel.GetTopLevel(shown) is not null;
            }

            ClickAt(window, note.InfoButton);
            if (!Shows())
            {
                failed.Add("a click did not show the explanation");
            }

            Press(window, PhysicalKey.Escape);
            if (note.IsDetailOpen || !StillOnSettings())
            {
                failed.Add($"Esc: explanation open={note.IsDetailOpen}, still on Settings={StillOnSettings()}");
            }

            // By keyboard: Tab from the switch reaches its "i", focus shows the tooltip, and Enter and Space open the flyout.
            toggle.Focus(NavigationMethod.Tab);
            Settle();
            Press(window, PhysicalKey.Tab);
            IInputElement? focused = window.FocusManager?.GetFocusedElement();
            if (!ReferenceEquals(focused, note.InfoButton))
            {
                failed.Add("Tab from the switch reached " + Describe(focused));
                note.InfoButton.Focus(NavigationMethod.Tab);
                Settle();
            }

            if (!ToolTip.GetIsOpen(note.InfoButton))
            {
                failed.Add("keyboard focus on the i did not show the tooltip");
            }

            foreach (PhysicalKey key in new[] { PhysicalKey.Enter, PhysicalKey.Space })
            {
                Press(window, key);
                if (!Shows())
                {
                    failed.Add(key + " did not show the explanation");
                }

                Press(window, PhysicalKey.Escape);
                if (note.IsDetailOpen || !StillOnSettings())
                {
                    failed.Add($"Esc after {key}: explanation open={note.IsDetailOpen}, still on Settings={StillOnSettings()}");
                }
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Help note ok: a click, Enter or Space shows the explanation in a flyout, Esc closes it and leaves Settings open, and Tab reaches the i after its switch with the tooltip shown.",
            "Help note: " + string.Join("; ", failed));
    }

    /// <summary>Checks that no text of Settings runs past the right edge of its card, and no card past the page, at the
    /// smallest window (900 px) and the usual one (1080 px), in both themes and every group. Text that would draw wider
    /// than its own box counts too, since that part would be cut off.</summary>
    private static void CheckSettingsTextStaysInCards()
    {
        var failed = new List<string>();
        int measured = 0;
        try
        {
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                foreach (double width in new[] { 900d, 1080d })
                {
                    var vm = new SettingsViewModel();
                    var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = width, Height = 760 };
                    window.Show();
                    Settle();
                    try
                    {
                        ScrollViewer page = window.GetVisualDescendants().OfType<ScrollViewer>().First(s => s.Name == "PaneScroll");
                        for (int section = 0; section < 6; section++)
                        {
                            vm.Section = section;
                            Pump(250);
                            Rect pageAt = BoxIn(page, window);
                            foreach (Border card in page.GetVisualDescendants().OfType<Border>().Where(b => b.Classes.Contains("section") && b.IsEffectivelyVisible))
                            {
                                Rect cardAt = BoxIn(card, window);
                                if (cardAt.Right > pageAt.Right + 0.5)
                                {
                                    failed.Add($"{theme} {width}: a card of group {section} ends at {cardAt.Right:0}, past the page at {pageAt.Right:0}");
                                }

                                double limit = cardAt.Right - card.Padding.Right + 0.5;
                                foreach (TextBlock text in card.GetVisualDescendants().OfType<TextBlock>()
                                             .Where(t => t.IsEffectivelyVisible && t.Bounds.Width > 0 && !string.IsNullOrEmpty(t.Text ?? t.Inlines?.Text)
                                                         && !t.GetVisualAncestors().Any(a => a is TextBox or ComboBox)))
                                {
                                    measured++;
                                    Rect at = BoxIn(text, window);
                                    double drawn = text.TextLayout.TextLines.Select(l => l.Start + l.Width).DefaultIfEmpty(0).Max();
                                    if (at.Right > limit || at.X + drawn > at.Right + 0.5)
                                    {
                                        string words = text.Text ?? text.Inlines?.Text ?? string.Empty;
                                        failed.Add($"{theme} {width}: \"{words[..Math.Min(40, words.Length)]}\" reaches {Math.Max(at.Right, at.X + drawn):0}, the card ends at {limit:0}");
                                    }
                                }
                            }
                        }
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0 && measured > 0,
            $"Settings text ok: {measured} text blocks stay inside their cards at 900 and 1080 px, in both themes and every group.",
            "Settings text past the card: " + string.Join("; ", failed.Distinct().Take(20)) + (measured == 0 ? " (nothing measured)" : string.Empty));
    }
}
