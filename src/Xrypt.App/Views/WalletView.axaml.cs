using System;
using System.ComponentModel;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;

namespace Xrypt.App.Views;

public partial class WalletView : UserControl
{
    private WalletViewModel? _vm;
    private bool _balanceShown;
    private int _toastSequence;
    private System.Threading.CancellationTokenSource? _toastMotion;
    private readonly SheetFocus _reviewFocus = new();
    private readonly SheetFocus _manageFocus = new();

    public WalletView()
    {
        InitializeComponent();

        // The tooltip of each tab names its shortcut (Ctrl, or Cmd on macOS, plus its number).
        string command = OperatingSystem.IsMacOS() ? "Cmd" : "Ctrl";
        for (int i = 0; i < Tabs.Items.Count; i++)
        {
            if (Tabs.Items[i] is TabItem tab)
            {
                ToolTip.SetTip(tab, $"{Avalonia.Automation.AutomationProperties.GetName(tab)} ({command}+{i + 1})");
                Avalonia.Automation.AutomationProperties.SetAcceleratorKey(tab, $"{command}+{i + 1}");
            }
        }

        // The content of a tab plays its entrance when the tab is chosen. SelectionChanged bubbles
        // up from every selector inside the tabs (the priority box and others), hence the source
        // check.
        Tabs.SelectionChanged += (_, e) =>
        {
            if (ReferenceEquals(e.Source, Tabs) && Tabs.SelectedContent is Visual page)
            {
                _ = Motion.RiseInAsync(page, distance: 8, milliseconds: 240);
            }
        };

        // Choosing a wallet starts it (a monero-wallet-rpc and a restore). A closed combo box steps
        // its selection on Up, Down and the mouse wheel, which would start every wallet along the way,
        // so those keys open the list instead and the choice is made in it (Enter or a click).
        Switcher.AddHandler(KeyDownEvent, OnSwitcherKeyDown, RoutingStrategies.Tunnel);
        Switcher.AddHandler(PointerWheelChangedEvent, OnSwitcherWheel, RoutingStrategies.Tunnel);

        // The switcher takes the space left after Add, Manage and the badges, so a long wallet name is
        // trimmed rather than pushing Refresh and Lock out of a narrow window.
        WalletBar.SizeChanged += (_, _) => FitSwitcher();
        BarActions.SizeChanged += (_, _) => FitSwitcher();
        BarBadges.SizeChanged += (_, _) => FitSwitcher();

        // The node status explains itself in a flyout on the tooltip surface, and its link opens Manage, Name & node.
        ((Flyout)ProtectionButton.Flyout!).FlyoutPresenterClasses.Add("helpNote");
        ProtectionManage.Click += (_, _) => ((Flyout)ProtectionButton.Flyout!).Hide();

        // Below a window height the header takes the compact layout (see UpdateCompact).
        SizeChanged += (_, _) => UpdateCompact();

        // Send now holds again whenever it moves in the window while the review shows: a callout above it closed (the
        // second click of a double-click on its X would otherwise land on Send now), a late notice, a resize or a scroll.
        ConfirmSend.LayoutUpdated += (_, _) => NoteSendNowPlace();

        // A selection copied with Ctrl+C or the context menu (an address, a transaction ID or key, a proof) takes the
        // guarded path of the Copy buttons instead of going to the clipboard directly: kept out of clipboard history,
        // cleared after 30 s and, for an address, watched for a swap.
        AddHandler(SelectableTextBlock.CopyingToClipboardEvent, OnSelectionCopying);
    }

    private void OnSelectionCopying(object? sender, RoutedEventArgs e)
    {
        if (e.Handled || e.Source is not SelectableTextBlock block)
        {
            return;
        }

        e.Handled = true;
        string selected = block.SelectedText;
        if (string.IsNullOrEmpty(selected))
        {
            return; // nothing selected: nothing is copied, and no toast says the clipboard failed
        }

        _ = CopyToClipboardAsync(selected, MoneroAddress.AddressIn(selected) is not null ? "Address" : "Text");
    }

    /// <summary>Where Send now was laid out last while the review showed, in window coordinates, or null when it has
    /// not been laid out since the review appeared.</summary>
    private Point? _sendNowPlace;

    private void NoteSendNowPlace()
    {
        if (_vm is not { ShowSendConfirm: true } || !ConfirmSend.IsEffectivelyVisible)
        {
            _sendNowPlace = null;
            return;
        }

        // The layout position alone, without render transforms, so the entrance motion of the sheet is not a move.
        double x = 0, y = 0;
        for (Visual? v = ConfirmSend; v is not null; v = v.GetVisualParent())
        {
            x += v.Bounds.X;
            y += v.Bounds.Y;
        }

        if (_sendNowPlace is { } before && (Math.Abs(before.X - x) > 0.5 || Math.Abs(before.Y - y) > 0.5))
        {
            _vm.SendNowMoved();
        }

        _sendNowPlace = new Point(x, y);
    }

    /// <summary>The window height under which the header is compact: the balance and its status labels share
    /// one line, the balance label is left out, and the rows around the header tighten. A window of this height or taller
    /// keeps the header as it was.</summary>
    internal const double CompactBelowHeight = 680;

    private bool? _compact;

    /// <summary>Returns whether a window <paramref name="height"/> high gets the compact header.</summary>
    internal static bool IsCompactHeight(double height) => height < CompactBelowHeight;

    /// <summary>Switches the header between its two layouts by the height of the window. The values stand where the layout
    /// has no style of its own (a local value in the markup would beat one).</summary>
    private void UpdateCompact()
    {
        bool compact = TopLevel.GetTopLevel(this) is { } top && IsCompactHeight(top.ClientSize.Height);
        if (_compact == compact)
        {
            return;
        }

        _compact = compact;
        if (compact)
        {
            WalletRoot.Classes.Add("compact");
        }
        else
        {
            WalletRoot.Classes.Remove("compact");
        }

        WalletRoot.Margin = compact ? new Thickness(28, 8, 28, 12) : new Thickness(28, 14, 28, 22);
        HeaderCard.Padding = compact ? new Thickness(20, 8, 22, 10) : new Thickness(20, 12, 22, 18);
        HeaderStack.Spacing = compact ? 6 : 12;
        SyncStack.Spacing = compact ? 4 : 8;
        Tabs.Margin = compact ? new Thickness(0, 8, 0, 0) : new Thickness(0, 16, 0, 0);
        BalanceText.FontSize = compact ? 32 : 46;
        if (BalanceText.Inlines is { Count: >= 3 } parts)
        {
            parts[1].FontSize = parts[2].FontSize = compact ? 20 : 27;
        }
    }

    /// <summary>The width of the word beside the Manage icon (and the space before it), measured while it shows.</summary>
    private double _manageLabelWidth;

    /// <summary>The room the wallet name needs before the word beside the Manage icon gives way to it.</summary>
    private const double SwitcherRoom = 210;

    private void FitSwitcher()
    {
        double bar = WalletBar.Bounds.Width;
        double others = BarActions.Bounds.Width + BarActions.Margin.Left + BarBadges.Bounds.Width + 8;
        bool shown = ManageLabel.IsVisible;
        if (shown && ManageLabel.Bounds.Width > 0)
        {
            _manageLabelWidth = ManageLabel.Bounds.Width + 7;
        }

        // A narrow bar with many badges (the connection type beside the route) leaves a long wallet name almost nothing, so Manage
        // keeps its icon and its tooltip and gives up its word until the bar has room again.
        double withoutLabel = shown ? others - _manageLabelWidth : others;
        bool hide = _manageLabelWidth > 0 && bar - (withoutLabel + _manageLabelWidth) < SwitcherRoom;
        if (hide == shown)
        {
            ManageLabel.IsVisible = !hide;
        }

        double left = bar - (hide ? withoutLabel : withoutLabel + _manageLabelWidth);
        Switcher.MaxWidth = Math.Clamp(left, 120, 360);
    }

    /// <summary>Returns whether a help note of this screen shows its explanation, in its flyout or as the tooltip of
    /// its focused button. The note then answers Esc itself.</summary>
    private bool HelpNoteTakesEscape() => this.GetVisualDescendants().OfType<Controls.HelpNote>()
        .Any(note => note.IsDetailOpen || (note.InfoButton.IsFocused && ToolTip.GetIsOpen(note.InfoButton)));

    /// <summary>The window the shortcuts listen on while this view is shown. They are attached to the window,
    /// not the view, because with nothing focused (a tab change removes the focused box) keys reach only the
    /// window.</summary>
    private TopLevel? _shortcutHost;

    /// <summary>Ctrl (Cmd on macOS) plus 1 to 6 picks a tab, plus R refreshes, plus L locks, and plus H hides amounts.
    /// While the send review or the Manage sheet is open the first two wait, because the screen under the sheet is not
    /// the one in use.</summary>
    private void OnShortcutKeyDown(object? sender, KeyEventArgs e)
    {
        // Esc closes the send review (Cancel) or the Manage sheet, like their buttons, or otherwise the contact or
        // address label being edited when the focus is inside it. It never confirms anything; Send now needs a
        // click.
        if (e.Key == Key.Escape && e.KeyModifiers == KeyModifiers.None && DataContext is WalletViewModel open)
        {
            // An open explanation of a help note takes Esc first and closes itself, so the sheet under it stays.
            if (HelpNoteTakesEscape())
            {
                return;
            }

            System.Windows.Input.ICommand? close = open.HistorySync.Question is { } question ? question.ChooseAnotherCommand
                : open.ExportSheet is { } exportSheet ? exportSheet.CloseCommand
                : open.OfflineSheet is { } offlineSheet ? offlineSheet.CloseCommand
                : open.ShowSendConfirm ? open.CancelSendCommand
                : open.ShowManage ? open.CloseManageCommand
                : null;
            if (close is not null ? close.CanExecute(null) : CancelEditorWithFocus(open))
            {
                close?.Execute(null);
                e.Handled = true;
            }

            return;
        }

        KeyModifiers command = OperatingSystem.IsMacOS() ? KeyModifiers.Meta : KeyModifiers.Control;
        if (e.KeyModifiers != command || DataContext is not WalletViewModel vm)
        {
            return;
        }

        bool underSheet = vm.ShowSendConfirm || vm.ShowManage || vm.OfflineSheet is not null;
        int tab = e.Key switch
        {
            >= Key.D1 and <= Key.D6 => e.Key - Key.D1,
            >= Key.NumPad1 and <= Key.NumPad6 => e.Key - Key.NumPad1,
            _ => -1,
        };
        if (tab >= 0)
        {
            if (!underSheet)
            {
                vm.GoToTab(tab);
            }

            e.Handled = true;
            return;
        }

        System.Windows.Input.ICommand? action = e.Key switch
        {
            Key.R when !underSheet => vm.RefreshCommand,
            Key.L => vm.LockCommand,
            Key.H => vm.ToggleBalancesCommand,
            _ => null,
        };
        if (action is not null)
        {
            if (action.CanExecute(null))
            {
                action.Execute(null);
            }

            e.Handled = true;
        }
    }

    /// <summary>Cancels the contact or address label being edited when the keyboard focus is inside its editor, as its
    /// Cancel button does. Returns false otherwise, so Esc elsewhere leaves a draft alone.</summary>
    private bool CancelEditorWithFocus(WalletViewModel vm)
    {
        for (Visual? v = TopLevel.GetTopLevel(this)?.FocusManager?.GetFocusedElement() as Visual; v is not null; v = v.GetVisualParent())
        {
            if (v is Control { DataContext: AddressRow { IsEditing: true } row })
            {
                vm.CancelLabelCommand.Execute(row);
                return true;
            }

            if (v is Border border && vm.ContactEditorOpen && Avalonia.Automation.AutomationProperties.GetAutomationId(border) == "Contacts.Editor")
            {
                vm.CancelContactCommand.Execute(null);
                return true;
            }
        }

        return false;
    }

    private void OnSwitcherKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key is not (Key.Up or Key.Down) || e.KeyModifiers != KeyModifiers.None)
        {
            return;
        }

        if (!Switcher.IsDropDownOpen)
        {
            Switcher.IsDropDownOpen = true;
            e.Handled = true;
            // The combo box tries this itself when opening, before its list is laid out (then
            // nothing gets focus and the arrow keys do nothing in the list), so it is repeated once
            // the list is ready.
            Dispatcher.UIThread.Post(FocusShownWallet, DispatcherPriority.Loaded);
        }
        else if (Switcher.IsFocused)
        {
            FocusShownWallet(); // open, but the focus never entered the list
            e.Handled = true;
        }
    }

    /// <summary>Puts the keyboard focus on the entry of the shown wallet in the open list, from which
    /// the arrow keys move and Enter chooses.</summary>
    private void FocusShownWallet()
    {
        if (Switcher.IsDropDownOpen && Switcher.ContainerFromIndex(Math.Max(0, Switcher.SelectedIndex)) is { } entry)
        {
            entry.Focus(NavigationMethod.Directional);
        }
    }

    private void OnSwitcherWheel(object? sender, PointerWheelEventArgs e)
    {
        if (!Switcher.IsDropDownOpen && Switcher.IsFocused)
        {
            e.Handled = true;
        }
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        Unsubscribe();
        _vm = DataContext as WalletViewModel;
        _balanceShown = false;
        Subscribe();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        _shortcutHost?.RemoveHandler(KeyDownEvent, OnShortcutKeyDown);
        _shortcutHost = null;
        _vm?.HistorySync.Dismiss(); // a question about the export's folder still open ends, and writes nothing
        Unsubscribe();
        _vm = null;
        _toastSequence++; // a running toast ends now, not seconds later on a view that is gone
        _toastMotion?.Cancel();
        Toast.IsVisible = false;
        // Lock replaces this view, so clear any wallet data on the clipboard that is still ours.
        _ = GuardedClipboard.ClearIfStillOursAsync();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);

        // Keyboard shortcuts, wherever the focus is (none of these keys means anything in a text
        // box).
        _shortcutHost = TopLevel.GetTopLevel(this);
        _shortcutHost?.AddHandler(KeyDownEvent, OnShortcutKeyDown, RoutingStrategies.Tunnel);
        UpdateCompact();
        if (_vm is null && DataContext is WalletViewModel vm)
        {
            _vm = vm;
            Subscribe();
        }
    }

    private void Subscribe()
    {
        if (_vm is null)
        {
            return;
        }

        _vm.PropertyChanged += OnViewModelChanged;
        _vm.CopyRequested += OnCopyRequested;
        _vm.ToastRequested += OnToastRequested;
        _vm.ExportHistoryRequested += OnExportHistoryRequested;
        _vm.OfflineFiles = new OfflineFilePicker(this, _vm);
    }

    private void Unsubscribe()
    {
        if (_vm is null)
        {
            return;
        }

        _vm.PropertyChanged -= OnViewModelChanged;
        _vm.CopyRequested -= OnCopyRequested;
        _vm.ToastRequested -= OnToastRequested;
        _vm.ExportHistoryRequested -= OnExportHistoryRequested;
        _vm.OfflineFiles = null;
    }

    /// <summary>Plays motion that follows the wallet state, so the eye goes to what
    /// changed.</summary>
    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_vm is null)
        {
            return;
        }

        switch (e.PropertyName)
        {
            case nameof(WalletViewModel.Balance):
                // Not the first figure after unlocking, only money arriving or leaving.
                if (_balanceShown)
                {
                    _ = Motion.PulseAsync(BalanceText);
                }

                _balanceShown = true;
                break;
            case nameof(WalletViewModel.ShowSendConfirm) when _vm.ShowSendConfirm:
                _sendNowPlace = null; // the first layout of a new review is where Send now starts, not a move
                _ = Motion.FadeInAsync(ConfirmScrim, 180);
                _ = Motion.RiseInAsync(ConfirmSheet, distance: 16, milliseconds: 300);

                // Keyboard focus moves to the heading of the review instead of staying on the form behind the scrim, so a
                // screen reader starts at the top and reads on in order (Tab then reaches the address, the notices and
                // Cancel). Where it was is noted, and it goes back there when the review closes (never to Send now, which
                // takes no focus).
                _reviewFocus.Opening(ConfirmScrim);
                Dispatcher.UIThread.Post(() => ConfirmHeading.Focus(NavigationMethod.Unspecified), DispatcherPriority.Loaded);
                break;
            case nameof(WalletViewModel.ShowSendConfirm):
                _reviewFocus.Closed(ConfirmScrim);
                break;
            case nameof(WalletViewModel.ShowManage) when _vm.ShowManage:
                _ = Motion.FadeInAsync(ManageScrim, 180);
                _ = Motion.RiseInAsync(ManageSheet, distance: 16, milliseconds: 300);

                // As with the review, focus moves to the sheet, where Tab then cycles, and back when it closes.
                _manageFocus.Opening(ManageScrim);
                Dispatcher.UIThread.Post(ManageSheet.FocusClose, DispatcherPriority.Loaded);
                break;
            case nameof(WalletViewModel.ShowManage):
                _manageFocus.Closed(ManageScrim);
                break;
        }
    }

    private void OnToastRequested(string text, bool ok) => ShowToast(text, ok);

    private void OnCopyRequested(string text, string what) => _ = CopyToClipboardAsync(text, what);

    private void OnExportHistoryRequested(HistoryCsvOptions options) => _ = ExportHistoryAsync(options);

    /// <summary>Shows brief feedback at the bottom of the window, on whichever tab is
    /// open.</summary>
    private void ShowToast(string text, bool ok = true) => ToastTask = ShowToastAsync(text, ok);

    /// <summary>Gets the run of the last toast (for the checks, which expect it to end without throwing however
    /// the view goes).</summary>
    internal Task ToastTask { get; private set; } = Task.CompletedTask;

    private async Task ShowToastAsync(string text, bool ok)
    {
        int sequence = ++_toastSequence;
        _toastMotion?.Cancel(); // for example the fade-out of the previous toast; two opacity animations never run at once
        var motion = _toastMotion = new System.Threading.CancellationTokenSource();
        try
        {
            ToastText.Text = text;
            ToastOk.IsVisible = ok;
            ToastProblem.IsVisible = !ok;
            Toast.IsVisible = true;
            await Motion.RiseInAsync(Toast, distance: 10, milliseconds: 220, motion.Token);
            await Task.Delay(TimeSpan.FromSeconds(ok ? 3.5 : 6), motion.Token);
            if (sequence != _toastSequence)
            {
                return; // a newer message took over
            }

            await Motion.FadeOutAsync(Toast, 240, motion.Token);
            if (sequence == _toastSequence)
            {
                Toast.IsVisible = false;
            }
        }
        catch (OperationCanceledException)
        {
            // a newer toast, a dismissal, or the view leaving the window ended this one
        }
        catch (Exception ex)
        {
            Log.Warn("A toast could not be shown: " + ex.GetType().Name); // never the end of the app
        }
    }

    /// <summary>Removes the toast now if it is still number <paramref name="sequence"/>; a newer message of
    /// another kind runs its course.</summary>
    private void DismissToast(int sequence)
    {
        if (sequence != _toastSequence)
        {
            return;
        }

        _toastSequence++; // the wait of the running toast ends there
        _toastMotion?.Cancel();
        Toast.IsVisible = false;
    }

    /// <summary>Returns whether this view still shows <paramref name="vm"/>. A lock or another screen detaches the view
    /// and drops its wallet, so an export whose dialog outlived that writes nothing.</summary>
    internal bool ShowsWallet(WalletViewModel vm) => _vm is not null && ReferenceEquals(_vm, vm);

    /// <summary>Saves the history as CSV, with the rows and columns chosen in the export sheet, through the platform save
    /// dialog. A folder that a cloud service syncs is asked about before the file is written.</summary>
    private async Task ExportHistoryAsync(HistoryCsvOptions options)
    {
        if (DataContext is not WalletViewModel vm)
        {
            return;
        }

        try
        {
            if (TopLevel.GetTopLevel(this)?.StorageProvider is not { } storage)
            {
                return;
            }

            IStorageFile? file;
            while (true)
            {
                file = await storage.SaveFilePickerAsync(new FilePickerSaveOptions
                {
                    Title = "Export the transaction history",
                    SuggestedFileName = $"xrypt-history-{DateTime.Now:yyyyMMdd}.csv",
                    DefaultExtension = "csv",
                    FileTypeChoices = new[] { new FilePickerFileType("CSV") { Patterns = new[] { "*.csv" } } },
                });

                if (file is null)
                {
                    return; // canceled by the user
                }

                if (!ShowsWallet(vm))
                {
                    return; // the vault locked, or another screen replaced the wallet, while the dialog was open
                }

                SyncChoice choice = file.TryGetLocalPath() is { } path
                    ? await PickedFile.AskIfSyncedAsync(path, folder => vm.HistorySync.AskAsync(folder, isSeedBackup: false))
                    : SyncChoice.SaveHere;
                if (!ShowsWallet(vm))
                {
                    return; // the question was open while the wallet left the screen
                }

                if (choice == SyncChoice.SaveHere)
                {
                    break;
                }
            }

            await PickedFile.WriteTextAsync(file, vm.BuildHistoryCsv(options));
            ShowToast("The history is exported.");
        }
        catch (Exception ex)
        {
            ShowToast("Exporting failed: " + ex.Message, ok: false);
        }
    }

    private async Task CopyToClipboardAsync(string? text, string what = "Value")
    {
        try
        {
            if (string.IsNullOrWhiteSpace(text)
                || TopLevel.GetTopLevel(this)?.Clipboard is not { } clipboard)
            {
                // A copy never fails silently, because the user might otherwise paste stale
                // clipboard content (an older address, for example) somewhere irreversible.
                ShowToast("Nothing was copied, because the clipboard is not available.", ok: false);
                return;
            }

            // The swap watch keeps running. If another program replaces the address, the warning at the top reports
            // it and this toast (copied, clears in 30 s) would contradict it, so the toast goes.
            int copyToast = 0;
            await AddressClipboard.CopyAsync(clipboard, text, TopLevel.GetTopLevel(this)?.DataContext as MainWindowViewModel,
                swapped: () => DismissToast(copyToast));
            ShowToast($"{what} copied. The clipboard is cleared after {AddressClipboard.ClearDelay.TotalSeconds:0} s.");
            copyToast = _toastSequence;
            _vm?.NoteCopied(text, what);
        }
        catch
        {
            // The clipboard can be unavailable on some platforms or headless, so the user is told
            // rather than misled about the copy.
            ShowToast("Copying failed, because the clipboard is not available.", ok: false);
        }
    }
}
