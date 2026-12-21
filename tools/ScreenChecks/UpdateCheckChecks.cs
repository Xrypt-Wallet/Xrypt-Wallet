using Avalonia.Controls;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Updates;

namespace Xrypt.ScreenChecks;

internal static partial class Program
{
    /// <summary>Check for updates in Settings: opening Settings asks nothing; a press asks once, holds the button while
    /// it waits (a second press asks nothing), and shows what came back: a newer release with the Release page button,
    /// an up-to-date one without it, or a failure in words. The text reads at 4.5:1 in every theme. The answers are
    /// supplied here, so nothing reaches the network.</summary>
    private static void CheckUpdateButton(string outDir)
    {
        var failed = new List<string>();
        var newer = new UpdateResult(UpdateStatus.Newer, "1.0.11", "Xrypt 1.0.11 is available. You have 1.0.10.");
        var upToDate = new UpdateResult(UpdateStatus.UpToDate, "1.0.10", "Xrypt 1.0.10 is up to date. The latest release is 1.0.10.");
        var refused = new UpdateResult(UpdateStatus.Failed, string.Empty, "GitHub could not be reached.");
        try
        {
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                string suffix = SuffixOf(theme);
                int asked = 0;
                var answer = new TaskCompletionSource<UpdateResult>();
                var vm = new SettingsViewModel { Section = SettingsSection.Appearance };
                vm.CheckUpdates = (_, _) =>
                {
                    asked++;
                    return answer.Task;
                };

                var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 1080, Height = 760 };
                window.Show();
                try
                {
                    Settle();
                    if (asked != 0 || OnScreen(window, "Settings.UpdateText") || OnScreen(window, "Settings.ReleasePage"))
                    {
                        failed.Add($"{theme}: something was asked or shown before a press (asked {asked})");
                    }

                    ScrollToNamed(window, "Settings.CheckUpdates", above: 200);
                    Settle();
                    if (FindIn<Button>(window, "Settings.CheckUpdates") is not { IsEffectivelyVisible: true } button)
                    {
                        failed.Add($"{theme}: no Check for updates button");
                        continue;
                    }

                    vm.CheckForUpdatesCommand.Execute(null);
                    Settle();
                    string waitingText = UpdateTextOn(window);
                    bool held = !button.IsEffectivelyEnabled && !vm.CheckForUpdatesCommand.CanExecute(null);
                    vm.CheckForUpdatesCommand.Execute(null); // a second press while the first waits
                    Settle();
                    if (asked != 1 || !held || !waitingText.StartsWith("Asking GitHub", StringComparison.Ordinal))
                    {
                        failed.Add($"{theme}: while waiting asked {asked}, held={held}, text '{waitingText}'");
                    }

                    answer.SetResult(newer);
                    Settle();
                    if (UpdateTextOn(window) != newer.Message || !OnScreen(window, "Settings.ReleasePage") || !button.IsEffectivelyEnabled)
                    {
                        failed.Add($"{theme}: newer release shows '{UpdateTextOn(window)}', Release page={OnScreen(window, "Settings.ReleasePage")}, button back={button.IsEffectivelyEnabled}");
                    }

                    MeasureUpdateText(window, theme, "newer", failed);
                    CheckAccessibleNames("settings-update-available" + suffix, window);
                    SaveFrame(window, outDir, "settings-update-available" + suffix);

                    vm.CheckUpdates = (_, _) => Task.FromResult(upToDate);
                    vm.CheckForUpdatesCommand.Execute(null);
                    Settle();
                    if (UpdateTextOn(window) != upToDate.Message || OnScreen(window, "Settings.ReleasePage"))
                    {
                        failed.Add($"{theme}: up to date shows '{UpdateTextOn(window)}', Release page={OnScreen(window, "Settings.ReleasePage")}");
                    }

                    MeasureUpdateText(window, theme, "up to date", failed);

                    vm.CheckUpdates = (_, _) => Task.FromResult(refused);
                    vm.CheckForUpdatesCommand.Execute(null);
                    Settle();
                    if (UpdateTextOn(window) != refused.Message || OnScreen(window, "Settings.ReleasePage"))
                    {
                        failed.Add($"{theme}: a failure shows '{UpdateTextOn(window)}', Release page={OnScreen(window, "Settings.ReleasePage")}");
                    }

                    vm.CheckUpdates = (_, _) => throw new InvalidOperationException("from the check");
                    vm.CheckForUpdatesCommand.Execute(null);
                    Settle();
                    if (!UpdateTextOn(window).StartsWith("The check could not be made", StringComparison.Ordinal) || !button.IsEffectivelyEnabled)
                    {
                        failed.Add($"{theme}: a check that threw shows '{UpdateTextOn(window)}', button back={button.IsEffectivelyEnabled}");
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
            "Update check ok: Settings asks nothing until Check for updates is pressed, one press asks once and holds the button, and a newer release (with Release page), an up-to-date one and a failure each read at 4.5:1 in every theme.",
            "Update check: " + string.Join("; ", failed));
    }

    private static string UpdateTextOn(Window window) =>
        FindIn<TextBlock>(window, "Settings.UpdateText") is { IsEffectivelyVisible: true } text ? text.Text ?? string.Empty : string.Empty;

    private static void MeasureUpdateText(Window window, string theme, string what, List<string> failed)
    {
        if (FindIn<TextBlock>(window, "Settings.UpdateText") is not { IsEffectivelyVisible: true } text)
        {
            failed.Add($"{theme} {what}: no text shown");
            return;
        }

        (double p5, _) = MeasuredContrast(window, text);
        if (p5 < 4.5)
        {
            failed.Add($"{theme} {what}: {p5:0.00}:1, needs 4.5:1");
        }
    }
}
