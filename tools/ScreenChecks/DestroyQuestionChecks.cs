using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the question asked before auto-destroy is turned on, in both themes. Cancel has the focus, Esc and the
/// close button answer Cancel, and only Turn on answers yes. The switch in Settings and the destroy itself are checked
/// in DestroyFlowChecks.cs.</summary>
internal static partial class Program
{
    private static void CheckAutoDestroy(string outDir)
    {
        RunCheck(nameof(CheckDestroyConfirm), () => CheckDestroyConfirm(outDir));
        RunCheck(nameof(CheckDestroyControls), () => CheckDestroyControls(outDir));
        RunCheck(nameof(CheckDestroyFromTheLockScreen), () => CheckDestroyFromTheLockScreen(outDir));
        RunCheck(nameof(CheckDestroyInUse), () => CheckDestroyInUse(outDir));
        RunCheck(nameof(CheckGateBackCannotDropADestroy), CheckGateBackCannotDropADestroy);
        RunCheck(nameof(CheckLockedSettingsCountWithTheLockScreen), CheckLockedSettingsCountWithTheLockScreen);
        RunCheck(nameof(CheckDestroyCountAskedAgainWhenChanged), CheckDestroyCountAskedAgainWhenChanged);
        RunCheck(nameof(CheckHeldLockScreenHidesTheWaitingRequest), CheckHeldLockScreenHidesTheWaitingRequest);
    }

    private static void CheckDestroyConfirm(string outDir)
    {
        var failed = new List<string>();
        try
        {
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                string name = "destroy-confirm-" + theme.ToLowerInvariant();
                var dialog = new DestroyConfirmViewModel();
                var window = new MainWindow
                {
                    DataContext = new MainWindowViewModel(new SettingsViewModel { Section = SettingsSection.Security }),
                    Width = 1080,
                    Height = 760,
                };
                window.Show();
                Settle();
                var view = new DestroyConfirmView { DataContext = dialog };
                Grid.SetRow(view, 2); // over the screen and under the title bar, where Settings places it
                ((Grid)window.Content!).Children.Add(view);
                Settle();
                try
                {
                    if (view.IsEffectivelyVisible)
                    {
                        failed.Add($"{name}: shown before it was asked");
                    }

                    Task<bool> answer = dialog.AskAsync(20);
                    Settle();
                    string focused = IdOf(window.FocusManager?.GetFocusedElement());
                    if (!view.IsEffectivelyVisible || focused != "Settings.Lockout.DestroyConfirm.Cancel")
                    {
                        failed.Add($"{name}: shown={view.IsEffectivelyVisible}, focus on '{focused}' (not Cancel)");
                    }

                    string text = string.Join(" ", TextsUnder(view));
                    foreach (string must in new[]
                             {
                                 "deletes the vault and all copies it manages", "Recovery requires the seed (and passphrase) or the keys of each wallet, or an exported backup",
                                 "External copies remain intact", "Anyone at the lock screen can trigger deletion by entering wrong passwords",
                             })
                    {
                        if (!text.Contains(must, StringComparison.Ordinal))
                        {
                            failed.Add($"{name}: does not say '{must}'");
                        }
                    }

                    if (text.Contains('\u2014', StringComparison.Ordinal))
                    {
                        failed.Add($"{name}: an em dash in its words");
                    }

                    if (text.Contains("profile", StringComparison.OrdinalIgnoreCase))
                    {
                        failed.Add($"{name}: speaks of profiles (a second one is never named)");
                    }

                    SaveFrame(window, outDir, name);
                    CheckAccessibleNames(name, window);

                    Press(window, PhysicalKey.Escape);
                    if (!answer.IsCompleted || answer.Result || dialog.IsOpen || view.IsEffectivelyVisible)
                    {
                        failed.Add($"{name}: Esc did not answer Cancel (done={answer.IsCompleted}, open={dialog.IsOpen})");
                    }

                    answer = dialog.AskAsync(20);
                    Settle();
                    Press(window, PhysicalKey.Enter); // a stray Enter goes to Cancel
                    if (!answer.IsCompleted || answer.Result)
                    {
                        failed.Add($"{name}: Enter on opening did not answer Cancel (done={answer.IsCompleted})");
                    }

                    answer = dialog.AskAsync(20);
                    Settle();
                    Invoke(Find<Button>(window, "Settings.Lockout.DestroyConfirm.Close"));
                    Settle();
                    if (!answer.IsCompleted || answer.Result)
                    {
                        failed.Add($"{name}: the close button did not answer Cancel");
                    }

                    answer = dialog.AskAsync(37);
                    Settle();
                    if (!dialog.Title.Contains("37 wrong passwords", StringComparison.Ordinal))
                    {
                        failed.Add($"{name}: the title says '{dialog.Title}' for 37");
                    }

                    Invoke(Find<Button>(window, "Settings.Lockout.DestroyConfirm.TurnOn"));
                    Settle();
                    if (!answer.IsCompleted || !answer.Result || dialog.IsOpen)
                    {
                        failed.Add($"{name}: Turn on did not answer yes (done={answer.IsCompleted})");
                    }
                }
                finally
                {
                    window.Close();
                }
            }

            var outOfRange = new DestroyConfirmViewModel();
            if (!ThrowsOutOfRange(() => outOfRange.AskAsync(4)) || !ThrowsOutOfRange(() => outOfRange.AskAsync(101)) || outOfRange.IsOpen)
            {
                failed.Add("a count outside 5 to 100 was asked");
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0,
            "Destroy confirm ok: the question says what goes, what is left and who can trigger it; Cancel has the focus, Esc, an early Enter and the close button answer Cancel, and only Turn on answers yes, in both themes.",
            "Destroy confirm: " + string.Join("; ", failed));
    }

    private static bool ThrowsOutOfRange(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (ArgumentOutOfRangeException)
        {
            return true;
        }
    }

    /// <summary>Presses <paramref name="button"/> the way UI Automation does, since a raised Click event never reaches its command.</summary>
    private static void Invoke(Button button) =>
        ((Avalonia.Automation.Provider.IInvokeProvider)Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(button)).Invoke();

    /// <summary>Returns the text of every TextBlock under <paramref name="root"/>, in order.</summary>
    private static IEnumerable<string> TextsUnder(Control root) =>
        root.GetVisualDescendants().OfType<TextBlock>().Select(t => t.Text ?? string.Empty);
}

