using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Automation.Provider;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Threading;

namespace Xrypt.App.Controls;

/// <summary>A password box that does not expose its text to other programs. The Avalonia TextBox reports
/// its full Text through the UI Automation Value pattern even when masked with PasswordChar, so any
/// process in the same desktop session could read a vault password while it is typed, without hooks or
/// injection (the WPF PasswordBox refuses this). Automation input (SetValue) still works, so assistive
/// tools and the end-to-end tests can type into it, but reading it back returns nothing.
///
/// When bound to a <see cref="SecretText"/> (<see cref="Secret"/>, used by the vault password fields),
/// it keeps no string of the input. Every key, paste and deletion goes into the pinned characters of
/// that holder, and Text holds only the same number of mask characters, so the Avalonia editing code
/// (per-key strings, edit buffer, undo history) never sees the password. A string exists only while the
/// password is revealed (<see cref="TextBox.RevealPassword"/>), during a paste (the clipboard copy) and
/// when automation sets it. Without a holder (a seed passphrase or a key, which become strings in the
/// wallet anyway) it edits Text like a TextBox, and the edit buffer behind it is wiped when the field is
/// emptied or leaves the screen (<see cref="ScrubEditBuffer"/>). It never cuts, copies or keeps an undo
/// history.</summary>
public sealed class SecretTextBox : TextBox
{
    public static readonly StyledProperty<SecretText?> SecretProperty =
        AvaloniaProperty.Register<SecretTextBox, SecretText?>(nameof(Secret));

    private const char Mask = '\u2022';

    private SecretText? _watched;
    private bool _showing; // Text written by this control rather than by the user
    private bool _editing; // this control is updating the holder

    public SecretTextBox()
    {
        IsUndoEnabled = false; // the undo history would keep snapshots of the input for the life of the field
        DragDrop.SetAllowDrop(this, false);
        AddHandler(PastingFromClipboardEvent, OnPasting);

        // Copy and cut can come from more than the keys handled below: the context menu, Ctrl+Insert,
        // Shift+Delete and code. TextBox allows them once the password is revealed, so they are refused where
        // TextBox asks, and the context menu offers Paste only.
        AddHandler(CopyingToClipboardEvent, Refuse);
        AddHandler(CuttingToClipboardEvent, Refuse);
        var paste = new MenuItem { Header = "Paste", InputGesture = PasteGesture };
        paste.Click += (_, _) => Paste();
        paste.Bind(IsEnabledProperty, this.GetObservable(CanPasteProperty));
        var menu = new MenuFlyout { Items = { paste } };
        ContextFlyout = menu;

        // TextBox masks a shown field when it loses the focus only while its menu is closed, so a focus that left
        // while the Paste menu was open (another window, another control) is checked once the menu closes. The check
        // waits for the focus to return to the field, which happens after Closed.
        menu.Closed += (_, _) => Dispatcher.UIThread.Post(() =>
        {
            if (RevealPassword && !IsKeyboardFocusWithin)
            {
                RevealPassword = false;
            }
        }, DispatcherPriority.Input);
    }

    private static void Refuse(object? sender, RoutedEventArgs e) => e.Handled = true;

    /// <summary>Collapses a selection made with the mouse in a shown field before TextBox publishes it. On X11 a
    /// selection made with the mouse goes to the PRIMARY selection, which any program of the session can read, and
    /// TextBox skips that only while the field is masked. Windows and macOS have no PRIMARY selection.</summary>
    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        if (RevealPassword && !OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS() && SelectionStart != SelectionEnd)
        {
            SelectionStart = SelectionEnd = CaretIndex;
        }

        base.OnPointerReleased(e);
    }

    /// <summary>Gets or sets the holder of the typed characters (see the class summary); null for a field bound
    /// to Text.</summary>
    public SecretText? Secret
    {
        get => GetValue(SecretProperty);
        set => SetValue(SecretProperty, value);
    }

    protected override Type StyleKeyOverride => typeof(TextBox);

    protected override AutomationPeer OnCreateAutomationPeer() => new SecretTextBoxPeer(this);

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == SecretProperty)
        {
            if (VisualRoot is not null)
            {
                Watch(Secret);
            }

            Show();
        }
        else if (change.Property == RevealPasswordProperty)
        {
            Show();
            if (!change.GetNewValue<bool>())
            {
                ScrubEditBuffer(); // the revealed text was edited as plain text, so masking again also discards that copy
                DrawnText.ClearSoon();
            }
        }
        else if (change.Property == TextProperty)
        {
            if (Secret is { } secret)
            {
                if (!_showing)
                {
                    // Set without the keyboard, through UI Automation SetValue or code.
                    string? text = change.GetNewValue<string?>();
                    _editing = true;
                    try
                    {
                        secret.Set(text);
                    }
                    finally
                    {
                        _editing = false;
                    }

                    Show(secret.Length);
                }
            }
            else if (string.IsNullOrEmpty(change.GetNewValue<string?>()) && !string.IsNullOrEmpty(change.GetOldValue<string?>()))
            {
                ScrubEditBuffer();
            }
        }
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Watch(Secret);
        Show();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        Watch(null); // the holder belongs to a view model, which must not keep an off-screen field alive
        ScrubEditBuffer();
    }

    /// <summary>Returns whether the event comes from a button inside the box (the reveal eye in InnerRightContent)
    /// and only bubbles through it. A key pressed or a character typed with focus on the eye must not edit the
    /// field.</summary>
    private bool FromInnerButton(RoutedEventArgs e) =>
        e.Source is Visual source && !ReferenceEquals(source, this)
        && Avalonia.VisualTree.VisualExtensions.FindAncestorOfType<Button>(source, includeSelf: true) is { } button
        && Avalonia.VisualTree.VisualExtensions.IsVisualAncestorOf(this, button);

    protected override void OnTextInput(TextInputEventArgs e)
    {
        if (FromInnerButton(e))
        {
            return;
        }

        if (Secret is null)
        {
            base.OnTextInput(e);
            return;
        }

        if (!e.Handled && !IsReadOnly && !string.IsNullOrEmpty(e.Text))
        {
            Insert(e.Text);
        }

        e.Handled = true;
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        if (FromInnerButton(e))
        {
            return;
        }

        if (Secret is { } secret && !e.Handled)
        {
            bool word = e.KeyModifiers.HasFlag(KeyModifiers.Control) || e.KeyModifiers.HasFlag(KeyModifiers.Alt);
            if (e.Key is Key.Back or Key.Delete)
            {
                if (!IsReadOnly)
                {
                    Delete(secret, forward: e.Key == Key.Delete, word);
                }

                e.Handled = true;
                return;
            }
        }

        if (!e.Handled && IsCopyOrCut(e))
        {
            e.Handled = true; // nothing leaves a password field, revealed or not
            return;
        }

        base.OnKeyDown(e);
    }

    private static bool IsCopyOrCut(KeyEventArgs e) =>
        CopyGesture?.Matches(e) == true || CutGesture?.Matches(e) == true;

    private async void OnPasting(object? sender, RoutedEventArgs e)
    {
        if (Secret is null)
        {
            return; // TextBox would paste into Text
        }

        // The event names the clipboard the paste is from: a middle click on X11 pastes the PRIMARY selection, and the
        // regular clipboard in its place would put another text behind the mask.
        e.Handled = true;
        if (IsReadOnly || ((e as PastingFromClipboardEventArgs)?.Clipboard ?? TopLevel.GetTopLevel(this)?.Clipboard) is not { } clipboard)
        {
            return;
        }

        try
        {
            // The clipboard text is already a string; it goes into the holder instead of Text. A field that left the screen
            // (a lock) or turned read-only while the clipboard was read takes nothing.
            if (await clipboard.TryGetTextAsync() is { Length: > 0 } text && Secret is not null && VisualRoot is not null && !IsReadOnly)
            {
                Insert(text);
            }
        }
        catch (Exception)
        {
            // The clipboard is unreadable (locked by another program), so nothing is pasted, as in any
            // field.
        }
    }

    /// <summary>Inserts <paramref name="input"/> at the selection as a single-line field does: line
    /// breaks and control characters are dropped and MaxLength is respected.</summary>
    private void Insert(ReadOnlySpan<char> input)
    {
        SecretText secret = Secret!;
        (int start, int end) = Selection(secret);
        char[] kept = GC.AllocateArray<char>(input.Length, pinned: true);
        try
        {
            int count = 0;
            foreach (char c in input)
            {
                if (c >= ' ' && c != '\u007F')
                {
                    kept[count++] = c;
                }
            }

            if (MaxLength > 0)
            {
                count = Math.Min(count, Math.Max(0, MaxLength - (secret.Length - (end - start))));
            }

            if (count == 0 && start == end)
            {
                return;
            }

            Edit(secret, start, end - start, kept.AsSpan(0, count), caret: start + count);
        }
        finally
        {
            Array.Clear(kept);
        }
    }

    /// <summary>Handles Backspace or Delete: removes the selection if any, otherwise the character before
    /// or after the caret, or with Ctrl everything before or after it. A surrogate pair counts as one
    /// character.</summary>
    private void Delete(SecretText secret, bool forward, bool word)
    {
        (int start, int end) = Selection(secret);
        if (start == end)
        {
            ReadOnlySpan<char> chars = secret.Span;
            if (forward)
            {
                end = word ? chars.Length : Math.Min(chars.Length, start + (start + 1 < chars.Length && char.IsSurrogatePair(chars[start], chars[start + 1]) ? 2 : 1));
            }
            else
            {
                start = word ? 0 : Math.Max(0, end - (end >= 2 && char.IsSurrogatePair(chars[end - 2], chars[end - 1]) ? 2 : 1));
            }
        }

        if (start < end)
        {
            Edit(secret, start, end - start, ReadOnlySpan<char>.Empty, caret: start);
        }
    }

    private (int Start, int End) Selection(SecretText secret)
    {
        int a = Math.Clamp(SelectionStart, 0, secret.Length);
        int b = Math.Clamp(SelectionEnd, 0, secret.Length);
        return (Math.Min(a, b), Math.Max(a, b));
    }

    private void Edit(SecretText secret, int start, int count, ReadOnlySpan<char> text, int caret)
    {
        _editing = true;
        try
        {
            secret.Replace(start, count, text);
        }
        finally
        {
            _editing = false;
        }

        Show(caret);
    }

    private void Watch(SecretText? secret)
    {
        if (ReferenceEquals(_watched, secret))
        {
            return;
        }

        if (_watched is not null)
        {
            _watched.Changed -= OnSecretChanged;
        }

        _watched = secret;
        if (_watched is not null)
        {
            _watched.Changed += OnSecretChanged;
        }
    }

    private void OnSecretChanged()
    {
        if (_editing)
        {
            return;
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            OnEmptiedOrSet();
        }
        else
        {
            Dispatcher.UIThread.Post(OnEmptiedOrSet);
        }
    }

    /// <summary>Reacts to a holder change made without the keyboard: emptied by a submit (Unlock, Save, Change
    /// password) or a lock, or set by code. An emptied field is masked again, so the next input is not
    /// revealed.</summary>
    private void OnEmptiedOrSet()
    {
        if (Secret is { IsEmpty: true } && RevealPassword)
        {
            SetCurrentValue(RevealPasswordProperty, false); // shows the mask and scrubs (see OnPropertyChanged)
            return;
        }

        Show();
    }

    /// <summary>Returns Text for the current holder content: one mask character per character, or
    /// the characters themselves while revealed.</summary>
    private void Show(int? caret = null)
    {
        if (Secret is not { } secret)
        {
            return;
        }

        int at = Math.Clamp(caret ?? CaretIndex, 0, secret.Length);
        _showing = true;
        try
        {
            SetCurrentValue(TextProperty, RevealPassword ? new string(secret.Span) : new string(Mask, secret.Length));
        }
        finally
        {
            _showing = false;
        }

        CaretIndex = at;
        SelectionStart = at;
        SelectionEnd = at;
    }

    // Avalonia.Utilities.StringBuilderCache (Avalonia.Base) holds one [ThreadStatic] StringBuilder
    // that TextBox editing acquires and releases. It is located by type, not by field name.
    private static readonly FieldInfo[] CachedBuilders = FindCachedBuilders();

    private static FieldInfo[] FindCachedBuilders()
    {
        Type? cache = typeof(AvaloniaObject).Assembly.GetType("Avalonia.Utilities.StringBuilderCache");
        return cache?.GetFields(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)
            .Where(f => f.FieldType == typeof(StringBuilder))
            .ToArray() ?? [];
    }

    /// <summary>Gets whether the edit buffer of this Avalonia version was found, so <see cref="ScrubEditBuffer"/> can
    /// wipe it.</summary>
    internal static bool CanScrubEditBuffer => CachedBuilders.Length > 0;

    /// <summary>Returns the builder that text editing on this thread will reuse, or null (for the
    /// checks).</summary>
    internal static StringBuilder? CachedEditBuffer() =>
        CachedBuilders.Select(f => f.GetValue(null) as StringBuilder).FirstOrDefault(sb => sb is not null);

    /// <summary>Zeroes the StringBuilder that Avalonia text editing caches on the calling thread (call
    /// it on the UI thread). A seed typed or pasted into an ordinary TextBox also ends up there, so
    /// screens that take a seed call this once it is sealed.</summary>
    internal static void ScrubEditBuffer()
    {
        foreach (FieldInfo field in CachedBuilders)
        {
            if (field.GetValue(null) is StringBuilder builder)
            {
                Zero(builder);
            }
        }
    }

    /// <summary>Overwrites every character a StringBuilder holds, including unused capacity (a
    /// shorter later text leaves the tail of a longer earlier one behind), then empties
    /// it.</summary>
    internal static void Zero(StringBuilder builder)
    {
        builder.Append('\0', builder.Capacity - builder.Length);
        foreach (ReadOnlyMemory<char> chunk in builder.GetChunks())
        {
            MemoryMarshal.AsMemory(chunk).Span.Clear();
        }

        builder.Clear();
    }

    // Implements IValueProvider again so the value getter is this class's own; IsReadOnly and
    // SetValue remain those of the TextBox peer.
    private sealed class SecretTextBoxPeer(TextBox owner) : TextBoxAutomationPeer(owner), IValueProvider
    {
        string? IValueProvider.Value => null;
    }
}
