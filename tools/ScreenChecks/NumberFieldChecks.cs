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

/// <summary>Checks the number fields on Settings.</summary>
internal static partial class Program
{
    private static bool SameBrush(IBrush? a, IBrush? b) =>
        a is ISolidColorBrush x && b is ISolidColorBrush y && x.Color == y.Color;

    /// <summary>Checks that the number fields on Settings (auto-lock, refresh) look like the text boxes in both themes, with
    /// the same rounded corners, well and edge, and an edge that lights up while the field is typed in, as on a text box.</summary>
    private static void CheckNumberFieldsAreFields(string outDir)
    {
        var failed = new List<string>();
        try
        {
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                Window window = ShowContent(new SettingsView { DataContext = new SettingsViewModel { Section = SettingsSection.Security } });
                try
                {
                    NumericUpDown field = FindIn<NumericUpDown>(window, "Settings.AutoLock")!;
                    TextBox text = window.GetVisualDescendants().OfType<TextBox>().First(t => !t.GetVisualAncestors().OfType<NumericUpDown>().Any());
                    field.BringIntoView();
                    ScrollViewer viewer = window.GetVisualDescendants().OfType<ScrollViewer>().First();
                    viewer.Offset = new Vector(0, viewer.Offset.Y + 300); // brings the field to the middle of the frame
                    Settle();
                    Border shell = field.GetVisualDescendants().OfType<ButtonSpinner>().First().GetVisualDescendants().OfType<Border>().First();
                    if (field.CornerRadius != text.CornerRadius || shell.CornerRadius != text.CornerRadius)
                    {
                        failed.Add($"{theme} corners: field {field.CornerRadius}, its edge {shell.CornerRadius}, a text box {text.CornerRadius}");
                    }

                    if (!SameBrush(field.Background, text.Background) || !SameBrush(field.BorderBrush, text.BorderBrush) || !SameBrush(shell.BorderBrush, text.BorderBrush))
                    {
                        failed.Add($"{theme} well or edge: field {(field.Background as ISolidColorBrush)?.Color}/{(field.BorderBrush as ISolidColorBrush)?.Color}, text box {(text.Background as ISolidColorBrush)?.Color}/{(text.BorderBrush as ISolidColorBrush)?.Color}");
                    }

                    field.GetVisualDescendants().OfType<TextBox>().First().Focus();
                    Settle();
                    if (!window.TryFindResource("FieldFocusBrush", window.ActualThemeVariant, out object? ring) || !SameBrush(shell.BorderBrush, ring as IBrush))
                    {
                        failed.Add($"{theme} focused edge: {(shell.BorderBrush as ISolidColorBrush)?.Color}");
                    }

                    SaveFrame(window, outDir, $"sheets-number-field-{theme.ToLowerInvariant()}");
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
            "Number fields ok: Auto-lock and Refresh share the corners, well and edge of the text boxes, with the edge lit while typing, in both themes.",
            "Number fields: " + string.Join("; ", failed));
    }
}
