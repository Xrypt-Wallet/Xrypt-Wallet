using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Media.TextFormatting;

namespace Xrypt.App.Controls;

/// <summary>A short caption with a small round "i" button after its last line. The caption wraps inside the width it is
/// given and is never cut off. The full explanation (<see cref="Detail"/>) stays behind the button: hovering it or
/// reaching it with the keyboard shows the text in a tooltip, and a click, Enter or Space opens it in a flyout that Esc
/// or a click elsewhere closes. A screen reader reads the explanation as the help text of the button. Without a
/// <see cref="Summary"/> the control is only the button.</summary>
public sealed class HelpNote : Control
{
    public static readonly StyledProperty<string?> SummaryProperty =
        AvaloniaProperty.Register<HelpNote, string?>(nameof(Summary));

    public static readonly StyledProperty<string?> DetailProperty =
        AvaloniaProperty.Register<HelpNote, string?>(nameof(Detail));

    public static readonly StyledProperty<string?> TitleProperty =
        AvaloniaProperty.Register<HelpNote, string?>(nameof(Title));

    public static readonly StyledProperty<string?> InfoIdProperty =
        AvaloniaProperty.Register<HelpNote, string?>(nameof(InfoId));

    /// <summary>The space between the end of the caption and the button.</summary>
    private const double Gap = 6;

    private readonly TextBlock _summary = new() { TextWrapping = TextWrapping.Wrap, Classes = { "caption" } };
    private readonly HelpButton _button;
    private readonly TextBlock _tipText = NewDetailText();
    private readonly TextBlock _flyoutText = NewDetailText();
    private readonly Flyout _flyout;
    private readonly List<TopLevel> _keyWatch = [];

    public HelpNote()
    {
        _button = new HelpButton(this) { Content = new Icon { Width = 16, Height = 16 } };
        // Transient, so the focus stays on the button: the text takes none, and any other flyout then puts it on the first control
        // of the window, which may lie behind an open sheet.
        _flyout = new Flyout { Content = _flyoutText, Placement = PlacementMode.BottomEdgeAlignedLeft, ShowMode = FlyoutShowMode.Transient };
        _flyout.FlyoutPresenterClasses.Add("helpNote");
        _flyout.Opened += (_, _) => OnFlyoutOpened();
        _flyout.Closed += (_, _) => StopWatchingKeys();
        _button.Flyout = _flyout;
        ToolTip.SetTip(_button, new ToolTip { Content = _tipText, MaxWidth = 404, Classes = { "helpNote" } });
        ToolTip.SetShowDelay(_button, 150);

        LogicalChildren.Add(_summary);
        VisualChildren.Add(_summary);
        LogicalChildren.Add(_button);
        VisualChildren.Add(_button);
        Apply();
    }

    /// <summary>Gets or sets the short text shown before the button, one line where it fits.</summary>
    public string? Summary
    {
        get => GetValue(SummaryProperty);
        set => SetValue(SummaryProperty, value);
    }

    /// <summary>Gets or sets the full explanation behind the button, with a blank line between paragraphs.</summary>
    public string? Detail
    {
        get => GetValue(DetailProperty);
        set => SetValue(DetailProperty, value);
    }

    /// <summary>Gets or sets what the explanation is about, used in the name of the button ("More about
    /// <c>Title</c>").</summary>
    public string? Title
    {
        get => GetValue(TitleProperty);
        set => SetValue(TitleProperty, value);
    }

    /// <summary>Gets or sets the automation id of the button; by default the automation id of this control followed by
    /// ".Info".</summary>
    public string? InfoId
    {
        get => GetValue(InfoIdProperty);
        set => SetValue(InfoIdProperty, value);
    }

    /// <summary>Gets the button that shows the explanation.</summary>
    public Button InfoButton => _button;

    /// <summary>Gets whether the explanation is open in its flyout.</summary>
    public bool IsDetailOpen => _flyout.IsOpen;

    private static TextBlock NewDetailText() =>
        new() { TextWrapping = TextWrapping.Wrap, MaxWidth = 380, Classes = { "helpDetail" } };

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == SummaryProperty || change.Property == DetailProperty || change.Property == TitleProperty
            || change.Property == InfoIdProperty || change.Property == AutomationProperties.AutomationIdProperty)
        {
            Apply();
        }
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        if (_button.Content is Icon icon && this.TryFindResource("IconInfo", out object? geometry))
        {
            icon.Data = geometry as Geometry;
        }
    }

    // A note that leaves the screen with its explanation open (a lock, another tab) closes it and stops watching the keys of
    // the window, which would otherwise keep this note alive through its handler.
    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        _ = CloseDetail();
        StopWatchingKeys();
    }

    private void Apply()
    {
        string summary = Summary ?? string.Empty;
        string detail = Detail ?? string.Empty;
        _summary.Text = summary;
        _summary.IsVisible = summary.Length > 0;
        _tipText.Text = detail;
        _flyoutText.Text = detail;

        string title = string.IsNullOrWhiteSpace(Title) ? "this setting" : Title;
        AutomationProperties.SetName(_button, "More about " + title);
        AutomationProperties.SetHelpText(_button, detail);
        string? own = AutomationProperties.GetAutomationId(this);
        AutomationProperties.SetAutomationId(_button,
            !string.IsNullOrEmpty(InfoId) ? InfoId : string.IsNullOrEmpty(own) ? null : own + ".Info");
    }

    /// <summary>Closes the explanation when it is open, and returns whether it was.</summary>
    private bool CloseDetail()
    {
        if (!_flyout.IsOpen)
        {
            return false;
        }

        _flyout.Hide();
        return true;
    }

    /// <summary>Watches the keys of the window and of the flyout while the explanation is open, ahead of everything in
    /// them, so Esc closes the explanation wherever the focus is and the screen behind it never sees that key.</summary>
    private void OnFlyoutOpened()
    {
        ToolTip.SetIsOpen(_button, false);
        StopWatchingKeys();
        foreach (TopLevel top in new[] { TopLevel.GetTopLevel(this), TopLevel.GetTopLevel(_flyoutText) }.OfType<TopLevel>().Distinct())
        {
            top.AddHandler(KeyDownEvent, OnKeyWhileOpen, Avalonia.Interactivity.RoutingStrategies.Tunnel, handledEventsToo: true);
            _keyWatch.Add(top);
        }
    }

    private void StopWatchingKeys()
    {
        foreach (TopLevel top in _keyWatch)
        {
            top.RemoveHandler(KeyDownEvent, OnKeyWhileOpen);
        }

        _keyWatch.Clear();
    }

    private void OnKeyWhileOpen(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && e.KeyModifiers == KeyModifiers.None && CloseDetail())
        {
            e.Handled = true;
            _button.Focus();
        }
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        _button.Measure(Size.Infinity);
        Size button = _button.DesiredSize;
        if (!_summary.IsVisible)
        {
            return button;
        }

        // The caption leaves room for the button at its right, so its last line always has space for the button.
        _summary.Measure(new Size(Math.Max(0, availableSize.Width - button.Width - Gap), double.PositiveInfinity));
        (Size size, _, _) = Place(button);
        return size;
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        Size button = _button.DesiredSize;
        if (!_summary.IsVisible)
        {
            _button.Arrange(new Rect(new Point(0, Math.Max(0, (finalSize.Height - button.Height) / 2)), button));
            return finalSize;
        }

        double textWidth = Math.Max(0, finalSize.Width - button.Width - Gap);
        (_, double textTop, _) = Place(button);
        _summary.Arrange(new Rect(0, textTop, textWidth, _summary.DesiredSize.Height));
        (_, _, Point buttonAt) = Place(button); // the lines as arranged
        _button.Arrange(new Rect(buttonAt, button));
        return finalSize;
    }

    /// <summary>Returns the size of the caption with the button after its last line, where the text starts and where
    /// the button goes. The button sits on the middle of the last line.</summary>
    private (Size Size, double TextTop, Point ButtonAt) Place(Size button)
    {
        Size text = _summary.DesiredSize;
        IReadOnlyList<TextLine> lines = _summary.TextLayout.TextLines;
        double lastWidth = 0;
        double lastHeight = text.Height;
        if (lines.Count > 0)
        {
            TextLine last = lines[^1];
            lastWidth = last.Start + last.WidthIncludingTrailingWhitespace;
            lastHeight = Math.Min(last.Height, text.Height);
        }

        double buttonTop = text.Height - (lastHeight / 2) - (button.Height / 2);
        double shift = Math.Max(0, -buttonTop);
        double buttonX = Math.Ceiling(lastWidth) + Gap;
        var size = new Size(Math.Max(text.Width, buttonX + button.Width),
            Math.Max(text.Height + shift, buttonTop + shift + button.Height));
        return (size, shift, new Point(buttonX, buttonTop + shift));
    }

    /// <summary>The "i" button. Reached with the keyboard it shows the explanation as a tooltip, and Esc closes an open
    /// explanation before the screen behind it sees the key.</summary>
    private sealed class HelpButton : Button
    {
        private readonly HelpNote _note;

        public HelpButton(HelpNote note)
        {
            _note = note;
            Classes.Add("helpInfo");
        }

        protected override Type StyleKeyOverride => typeof(Button);

        protected override void OnGotFocus(FocusChangedEventArgs e)
        {
            base.OnGotFocus(e);
            if ((e.NavigationMethod == NavigationMethod.Tab || e.NavigationMethod == NavigationMethod.Directional) && !_note.IsDetailOpen)
            {
                ToolTip.SetIsOpen(this, true);
            }
        }

        protected override void OnLostFocus(FocusChangedEventArgs e)
        {
            base.OnLostFocus(e);
            ToolTip.SetIsOpen(this, false);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.Key == Key.Escape && e.KeyModifiers == KeyModifiers.None)
            {
                bool closed = _note.CloseDetail();
                if (ToolTip.GetIsOpen(this))
                {
                    ToolTip.SetIsOpen(this, false);
                    closed = true;
                }

                if (closed)
                {
                    e.Handled = true;
                    return;
                }
            }

            base.OnKeyDown(e);
        }
    }
}
