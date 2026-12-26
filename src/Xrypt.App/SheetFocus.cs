using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace Xrypt.App;

/// <summary>Looks after the keyboard focus of a sheet, so that a keyboard or screen-reader user is on the sheet while it is
/// open and goes on from the right place afterwards. As the sheet opens, the focus moves onto it. When the control that has
/// the focus is hidden, disabled or taken away meanwhile, the focus goes to another control of the sheet, never to a button
/// other than the one the sheet starts on: from nothing, Tab would go on behind the sheet and Esc would not reach it. As the
/// sheet closes, the focus goes back to the control that had it before. Every sheet is followed by one of these, made with
/// its view; Settings, a screen of their own, are followed for the first two.</summary>
internal sealed class SheetFocus
{
    /// <summary>What shows now, in the order it opened, so the last one of a window lies on top. UI thread only.</summary>
    private static readonly List<SheetFocus> Showing = [];

    private readonly Control _sheet;
    private readonly Func<Control?> _first;
    private readonly bool _isScreen;

    /// <summary>The window while the sheet shows in it.</summary>
    private TopLevel? _window;

    /// <summary>The control that had the focus as the sheet opened, held weakly and only until the sheet closes.</summary>
    private WeakReference<Control>? _opener;
    private bool _openerShowedFocus;

    /// <summary>The control of the sheet that had the focus last, and whether it was reached by keyboard.</summary>
    private WeakReference<Control>? _last;
    private bool _byKeyboard;

    private SheetFocus(Control sheet, Func<Control?> first, bool isScreen)
    {
        (_sheet, _first, _isScreen) = (sheet, first, isScreen);
        sheet.AttachedToVisualTree += (_, _) => Update(TopLevel.GetTopLevel(sheet));
        sheet.DetachedFromVisualTree += (_, _) => Update(null);
        sheet.PropertyChanged += OnSheetChanged;
        sheet.AddHandler(InputElement.GotFocusEvent, OnGotFocus, RoutingStrategies.Bubble, handledEventsToo: true);
        if (first() is { } control)
        {
            control.PropertyChanged += OnFirstChanged;
        }
    }

    /// <summary>Follows <paramref name="sheet"/>, which shows whenever it is visible. <paramref name="first"/> is the control
    /// the focus starts on: one where a stray Enter does no harm.</summary>
    public static void Follow(Control sheet, Control first) => _ = new SheetFocus(sheet, () => first, isScreen: false);

    /// <summary>Follows a whole screen in the same way. Tab may leave it, and nothing gets the focus back when it goes.</summary>
    public static void FollowScreen(Control screen, Func<Control?> first) => _ = new SheetFocus(screen, first, isScreen: true);

    private bool IsOnTop => _window is not null && ReferenceEquals(Showing.FindLast(s => ReferenceEquals(s._window, _window)), this);

    private void OnSheetChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == Visual.IsVisibleProperty)
        {
            Update(TopLevel.GetTopLevel(_sheet));
        }
        else if (e.Property == InputElement.IsKeyboardFocusWithinProperty && !_sheet.IsKeyboardFocusWithin)
        {
            LookAfter();
        }
    }

    /// <summary>A sheet that is disabled while it works holds no focus until it is enabled again.</summary>
    private void OnFirstChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == InputElement.IsEffectivelyEnabledProperty && e.GetNewValue<bool>())
        {
            LookAfter();
        }
    }

    private void OnGotFocus(object? sender, FocusChangedEventArgs e)
    {
        if (e.Source is Control control)
        {
            _last = new WeakReference<Control>(control);
            _byKeyboard = e.NavigationMethod is NavigationMethod.Tab or NavigationMethod.Directional;
        }
    }

    private void OnActivated(object? sender, EventArgs e) => LookAfter();

    private void Update(TopLevel? attachedTo)
    {
        TopLevel? window = _sheet.IsVisible ? attachedTo : null;
        if (ReferenceEquals(window, _window))
        {
            return;
        }

        if (_window is { } before)
        {
            Gone(before, isScreenLeft: attachedTo is null);
        }

        if (window is not null)
        {
            Shown(window);
        }
    }

    private void Shown(TopLevel window)
    {
        _window = window;
        Showing.Add(this);
        if (window is WindowBase top)
        {
            top.Activated += OnActivated;
        }

        if (!_isScreen)
        {
            window.AddHandler(InputElement.KeyDownEvent, OnWindowKeyDown, RoutingStrategies.Tunnel);

            // Focus already on the sheet, or on nothing, is not noted.
            Control? focused = window.FocusManager?.GetFocusedElement() as Control;
            bool isNoted = focused is not null && !_sheet.IsVisualAncestorOf(focused);
            _opener = isNoted ? new WeakReference<Control>(focused!) : null;
            _openerShowedFocus = isNoted && focused!.Classes.Contains(":focus-visible"); // it was reached by keyboard
        }

        Dispatcher.UIThread.Post(() =>
        {
            if (IsOnTop)
            {
                _first()?.Focus(NavigationMethod.Unspecified);
            }
        }, DispatcherPriority.Loaded);
    }

    private void Gone(TopLevel window, bool isScreenLeft)
    {
        Showing.Remove(this);
        _window = null;
        _last = null;
        window.RemoveHandler(InputElement.KeyDownEvent, OnWindowKeyDown);
        if (window is WindowBase top)
        {
            top.Activated -= OnActivated;
        }

        (WeakReference<Control>? opener, bool byKeyboard) = (_opener, _openerShowedFocus);
        (_opener, _openerShowedFocus) = (null, false);
        if (opener is not null && !isScreenLeft)
        {
            Dispatcher.UIThread.Post(() => GiveBack(opener, byKeyboard), DispatcherPriority.Loaded);
        }

        Showing.FindLast(s => ReferenceEquals(s._window, window))?.LookAfter(); // when the control that opened this one cannot take it back
    }

    /// <summary>Gives the focus back when the opener is still on screen and enabled and the focus is on nothing or was left on
    /// the hidden sheet. Focus that went elsewhere meanwhile stays there.</summary>
    private void GiveBack(WeakReference<Control> opener, bool byKeyboard)
    {
        if (!opener.TryGetTarget(out Control? target) || !CanTakeFocus(target) || TopLevel.GetTopLevel(target) is not { FocusManager: { } focus })
        {
            return;
        }

        if (focus.GetFocusedElement() is not Visual now || !now.IsEffectivelyVisible || _sheet.IsVisualAncestorOf(now))
        {
            // A keyboard user gets the ring back with the focus; a mouse user keeps the quiet return.
            target.Focus(byKeyboard ? NavigationMethod.Tab : NavigationMethod.Unspecified);
        }
    }

    /// <summary>Takes the focus back when it is on nothing, once what changed on the sheet is laid out. A window in the
    /// background has none (a password manager or a file window is in use), and gets back what it had with the next click on
    /// it.</summary>
    private void LookAfter() => Dispatcher.UIThread.Post(() =>
    {
        if (IsOnTop && _window is not WindowBase { IsActive: false }
            && (_window!.FocusManager?.GetFocusedElement() is not Visual now || !now.IsEffectivelyVisible))
        {
            TakeBack(_byKeyboard);
        }
    }, DispatcherPriority.Loaded);

    /// <summary>Keeps Tab on the open sheet also when the focus is on nothing or on something behind it (a click on the title
    /// bar, a sheet that is disabled while it works). A list or an explanation the sheet opened over itself has its own
    /// Tab.</summary>
    private void OnWindowKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Tab && (e.KeyModifiers & ~KeyModifiers.Shift) == KeyModifiers.None && IsOnTop && !_sheet.IsKeyboardFocusWithin
            && !(_window!.FocusManager?.GetFocusedElement() is Visual now && now.GetVisualAncestors().Any(v => v is PopupRoot or OverlayPopupHost)))
        {
            TakeBack(byKeyboard: true);
            e.Handled = true;
        }
    }

    private void TakeBack(bool byKeyboard)
    {
        Control? target = (byKeyboard ? NearestBeforeLast() : null) ?? _first();
        if (target is null)
        {
            return;
        }

        if (byKeyboard)
        {
            target.Focus(NavigationMethod.Tab);
            return;
        }

        // For a mouse user nothing moves: the sheet stays scrolled to where the pointer is.
        target.AddHandler(Control.RequestBringIntoViewEvent, StayInPlace);
        target.Focus(NavigationMethod.Unspecified);
        target.RemoveHandler(Control.RequestBringIntoViewEvent, StayInPlace);
    }

    private static void StayInPlace(object? sender, RequestBringIntoViewEventArgs e) => e.Handled = true;

    /// <summary>Returns the closest place to read or type in before the control that lost the focus, from which Tab goes on in
    /// the same section: a field, a text that takes the focus, or the tab that is open. Null when there is none.</summary>
    private Control? NearestBeforeLast()
    {
        if (_last is null || !_last.TryGetTarget(out Control? last))
        {
            return null;
        }

        Control? nearest = null;
        foreach (Control control in _sheet.GetVisualDescendants().OfType<Control>())
        {
            if (ReferenceEquals(control, last))
            {
                return nearest;
            }

            if (control is TextBox or TextBlock or TabItem { IsSelected: true } && CanTakeFocus(control))
            {
                nearest = control;
            }
        }

        return null; // it is no longer on the sheet
    }

    private static bool CanTakeFocus(Control control) => control is { Focusable: true, IsEffectivelyEnabled: true, IsEffectivelyVisible: true };
}
