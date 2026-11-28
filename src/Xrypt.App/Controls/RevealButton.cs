using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace Xrypt.App.Controls;

/// <summary>An eye button for a password, passphrase or key field. Placed in the field's <c>InnerRightContent</c>, it
/// shows or hides the field text (<see cref="TextBox.RevealPassword"/>). Tab reaches it, and a click returns the focus
/// to the field so typing continues. A text box hides its text when it loses the focus; because the eye sits inside the
/// box, focus moving between them does not count, only focus leaving both. A field that leaves the screen (a closed
/// sheet, a hidden section, another screen) is masked again before it is shown next.</summary>
public sealed class RevealButton : ToggleButton
{
    public static readonly StyledProperty<TextBox?> TargetProperty =
        AvaloniaProperty.Register<RevealButton, TextBox?>(nameof(Target));

    public static readonly StyledProperty<string> WhatProperty =
        AvaloniaProperty.Register<RevealButton, string>(nameof(What), "password");

    private readonly Icon _eye = new() { Width = 16, Height = 16 };
    private readonly Icon _eyeOff = new() { Width = 16, Height = 16, IsVisible = false };
    private readonly List<IDisposable> _watching = [];
    private TextBox? _field;
    private bool _syncing;
    private bool _pressing;

    public RevealButton()
    {
        Classes.Add("ghost");
        Classes.Add("icon");
        Content = new Panel { Children = { _eye, _eyeOff } };
        ApplyWhat(What);

        // Runs before the press moves the focus (which would hide the text), so what follows is this button's action.
        AddHandler(PointerPressedEvent, (_, _) => _pressing = true, RoutingStrategies.Tunnel, handledEventsToo: true);
    }

    /// <summary>Gets or sets the field this button controls; by default the text box that contains
    /// it.</summary>
    public TextBox? Target
    {
        get => GetValue(TargetProperty);
        set => SetValue(TargetProperty, value);
    }

    /// <summary>Gets or sets what the field holds, used in the tooltip and accessible name ("Show or hide the
    /// password").</summary>
    public string What
    {
        get => GetValue(WhatProperty);
        set => SetValue(WhatProperty, value);
    }

    // Uses the plain ghost icon button look, because the toggle template would paint the pressed state as a
    // filled accent button.
    protected override Type StyleKeyOverride => typeof(Button);

    private void ApplyWhat(string what)
    {
        string name = $"Show or hide the {what}";
        ToolTip.SetTip(this, name);
        Avalonia.Automation.AutomationProperties.SetName(this, name);
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        if (this.TryFindResource("IconEye", out object? eye))
        {
            _eye.Data = eye as Avalonia.Media.Geometry;
        }

        if (this.TryFindResource("IconEyeOff", out object? off))
        {
            _eyeOff.Data = off as Avalonia.Media.Geometry;
        }

        Follow(Target ?? this.FindAncestorOfType<TextBox>());
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        if (_field is not null)
        {
            _field.RevealPassword = false; // a field that leaves the screen is masked when it comes back
        }

        Follow(null);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == TargetProperty && VisualRoot is not null)
        {
            Follow(Target ?? this.FindAncestorOfType<TextBox>());
        }
        else if (change.Property == WhatProperty)
        {
            ApplyWhat(What);
        }
        else if (change.Property == IsCheckedProperty)
        {
            bool shown = IsChecked == true;
            _eye.IsVisible = !shown;
            _eyeOff.IsVisible = shown;
            if (!_syncing && _field is not null)
            {
                _field.RevealPassword = shown;
            }
        }
    }

    protected override void OnClick()
    {
        base.OnClick(); // toggles the text

        // A pointer click returns the focus to the field, so Enter still submits; a key press on the focused
        // button keeps the focus on the button.
        if (IsPointerOver && _field is { } field)
        {
            bool shown = IsChecked == true;
            field.Focus();
            field.RevealPassword = shown;
        }
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        try
        {
            base.OnPointerReleased(e);
        }
        finally
        {
            EndPress();
        }
    }

    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        EndPress();
    }

    protected override void OnLostFocus(FocusChangedEventArgs e)
    {
        base.OnLostFocus(e);

        // The box would treat this as its own focus loss and hide its text; that applies only once the focus has left
        // both the box and the eye.
        e.Handled = true;
        Dispatcher.UIThread.Post(() =>
        {
            if (_field is { IsKeyboardFocusWithin: false } field && !IsKeyboardFocusWithin)
            {
                field.RevealPassword = false;
            }
        }, DispatcherPriority.Input);
    }

    private void EndPress()
    {
        _pressing = false;
        if (_field is not null)
        {
            SyncFromField(_field.RevealPassword); // not a click, so the button follows what the box shows
        }
    }

    private void Follow(TextBox? field)
    {
        foreach (IDisposable watch in _watching)
        {
            watch.Dispose();
        }

        _watching.Clear();
        _field = field;
        if (field is null)
        {
            return;
        }

        SyncFromField(field.RevealPassword);
        _watching.Add(field.GetObservable(TextBox.RevealPasswordProperty).Subscribe(new Watcher<bool>(shown =>
        {
            if (shown || !_pressing)
            {
                SyncFromField(shown); // not the box hiding its text because the press moved focus to this button
            }
        })));

        // The field or one of its ancestors was hidden (a closed sheet, a hidden section), so it is
        // masked again.
        for (Visual? v = field; v is not null; v = v.GetVisualParent())
        {
            _watching.Add(v.GetObservable(Visual.IsVisibleProperty).Subscribe(new Watcher<bool>(visible =>
            {
                if (!visible)
                {
                    field.RevealPassword = false;
                }
            })));
        }
    }

    private void SyncFromField(bool shown)
    {
        _syncing = true;
        try
        {
            IsChecked = shown;
        }
        finally
        {
            _syncing = false;
        }
    }

    private sealed class Watcher<T>(Action<T> onNext) : IObserver<T>
    {
        public void OnNext(T value) => onNext(value);

        public void OnError(Exception error)
        {
        }

        public void OnCompleted()
        {
        }
    }
}
