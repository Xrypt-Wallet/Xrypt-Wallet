using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace Xrypt.App;

/// <summary>Gives the keyboard focus back to the control that had it when a sheet opened, once the sheet closes, so a
/// keyboard or screen-reader user goes on from there instead of from the top of the window. The views whose sheet takes the
/// focus as it opens use it. The opener is held weakly, and only until the sheet closes.</summary>
internal sealed class SheetFocus
{
    private WeakReference<Control>? _opener;
    private bool _openerShowedFocus;

    /// <summary>Notes the control that has the focus as <paramref name="sheet"/> opens, before the focus moves onto the
    /// sheet. Focus already on the sheet, or on nothing, is not noted.</summary>
    public void Opening(Visual sheet)
    {
        Control? focused = TopLevel.GetTopLevel(sheet)?.FocusManager?.GetFocusedElement() as Control;
        bool isNoted = focused is not null && !sheet.IsVisualAncestorOf(focused);
        _opener = isNoted ? new WeakReference<Control>(focused!) : null;
        _openerShowedFocus = isNoted && focused!.Classes.Contains(":focus-visible"); // it was reached by keyboard
    }

    /// <summary>Gives the focus back once <paramref name="sheet"/> has closed, when the opener is still on screen and
    /// enabled and the focus is on nothing or was left on the hidden sheet. Focus that went elsewhere meanwhile stays
    /// there.</summary>
    public void Closed(Visual sheet)
    {
        WeakReference<Control>? opener = _opener;
        bool byKeyboard = _openerShowedFocus;
        _opener = null;
        _openerShowedFocus = false;
        if (opener is null)
        {
            return;
        }

        Dispatcher.UIThread.Post(() =>
        {
            if (!opener.TryGetTarget(out Control? target) || !target.IsEffectivelyVisible || !target.IsEffectivelyEnabled || !target.Focusable
                || TopLevel.GetTopLevel(target) is not { FocusManager: { } focus })
            {
                return;
            }

            if (focus.GetFocusedElement() is not Visual now || !now.IsEffectivelyVisible || sheet.IsVisualAncestorOf(now))
            {
                // A keyboard user gets the ring back with the focus; a mouse user keeps the quiet return.
                target.Focus(byKeyboard ? NavigationMethod.Tab : NavigationMethod.Unspecified);
            }
        }, DispatcherPriority.Loaded);
    }
}
