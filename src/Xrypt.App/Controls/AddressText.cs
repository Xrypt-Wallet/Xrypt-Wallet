using Avalonia;
using Avalonia.Automation;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Media;

namespace Xrypt.App.Controls;

/// <summary>Shows a whole address as selectable text, with the characters a person checks highlighted.
/// These are the first and last <see cref="Ends"/> characters, or, when <see cref="Against"/> is set, the
/// characters that differ from that address (a lookalike differs in the middle). Highlights are runs of the
/// same text, so copying yields exactly the address, and the accessible name is the plain address because a
/// run-based block has no text of its own.</summary>
public sealed class AddressText : SelectableTextBlock
{
    public static readonly StyledProperty<string?> AddressProperty =
        AvaloniaProperty.Register<AddressText, string?>(nameof(Address));

    public static readonly StyledProperty<string?> AgainstProperty =
        AvaloniaProperty.Register<AddressText, string?>(nameof(Against));

    public static readonly StyledProperty<int> EndsProperty =
        AvaloniaProperty.Register<AddressText, int>(nameof(Ends), 6);

    public static readonly StyledProperty<bool> ShortenProperty =
        AvaloniaProperty.Register<AddressText, bool>(nameof(Shorten));

    public static readonly StyledProperty<IBrush?> EndBrushProperty =
        AvaloniaProperty.Register<AddressText, IBrush?>(nameof(EndBrush));

    public static readonly StyledProperty<IBrush?> DiffBrushProperty =
        AvaloniaProperty.Register<AddressText, IBrush?>(nameof(DiffBrush));

    public static readonly StyledProperty<IBrush?> SameBrushProperty =
        AvaloniaProperty.Register<AddressText, IBrush?>(nameof(SameBrush));

    static AddressText()
    {
        AddressProperty.Changed.AddClassHandler<AddressText>((t, _) => t.Rebuild());
        AgainstProperty.Changed.AddClassHandler<AddressText>((t, _) => t.Rebuild());
        EndsProperty.Changed.AddClassHandler<AddressText>((t, _) => t.Rebuild());
        ShortenProperty.Changed.AddClassHandler<AddressText>((t, _) => t.Rebuild());
        EndBrushProperty.Changed.AddClassHandler<AddressText>((t, _) => t.Rebuild());
        DiffBrushProperty.Changed.AddClassHandler<AddressText>((t, _) => t.Rebuild());
        SameBrushProperty.Changed.AddClassHandler<AddressText>((t, _) => t.Rebuild());
    }

    /// <summary>The horizontal ellipsis (U+2026) placed between the two ends of a shortened
    /// address.</summary>
    private const char Ellipsis = (char)0x2026;

    protected override Type StyleKeyOverride => typeof(SelectableTextBlock);

    protected override AutomationPeer OnCreateAutomationPeer() => new AddressTextPeer(this);

    /// <summary>Gets or sets the address to display.</summary>
    public string? Address
    {
        get => GetValue(AddressProperty);
        set => SetValue(AddressProperty, value);
    }

    /// <summary>Gets or sets an address to compare against. Characters of <see cref="Address"/> that differ are
    /// highlighted and matching ones are dimmed.</summary>
    public string? Against
    {
        get => GetValue(AgainstProperty);
        set => SetValue(AgainstProperty, value);
    }

    /// <summary>Gets or sets how many characters are highlighted at each end.</summary>
    public int Ends
    {
        get => GetValue(EndsProperty);
        set => SetValue(EndsProperty, value);
    }

    /// <summary>Gets or sets whether only the highlighted ends are shown, joined by an ellipsis. Meant for
    /// reading, not copying.</summary>
    public bool Shorten
    {
        get => GetValue(ShortenProperty);
        set => SetValue(ShortenProperty, value);
    }

    public IBrush? EndBrush
    {
        get => GetValue(EndBrushProperty);
        set => SetValue(EndBrushProperty, value);
    }

    public IBrush? DiffBrush
    {
        get => GetValue(DiffBrushProperty);
        set => SetValue(DiffBrushProperty, value);
    }

    public IBrush? SameBrush
    {
        get => GetValue(SameBrushProperty);
        set => SetValue(SameBrushProperty, value);
    }

    private void Rebuild()
    {
        string a = Address ?? string.Empty;
        InlineCollection runs = Inlines ??= new InlineCollection();
        runs.Clear();
        if (a.Length == 0)
        {
            return;
        }

        if (Against is { Length: > 0 } other)
        {
            AddComparison(runs, a, other);
        }
        else if (Ends > 0 && a.Length > 2 * Ends)
        {
            string head = a[..Ends], tail = a[^Ends..];
            runs.Add(Marked(head));
            runs.Add(Shorten ? Colored(Ellipsis.ToString(), SameBrush) : new Run(a[Ends..^Ends]));
            runs.Add(Marked(tail));
        }
        else
        {
            runs.Add(new Run(a));
        }
    }

    /// <summary>Creates a run in <paramref name="brush"/>, or in the inherited text color when no brush is given (a run
    /// with a null brush would not be drawn).</summary>
    private static Run Colored(string text, IBrush? brush)
    {
        var run = new Run(text);
        if (brush is not null)
        {
            run.Foreground = brush;
        }

        return run;
    }

    private Run Marked(string text)
    {
        Run run = Colored(text, EndBrush);
        run.FontWeight = FontWeight.Bold;
        return run;
    }

    /// <summary>Builds runs for characters that match <paramref name="other"/> (dimmed) and for those that do
    /// not (highlighted and underlined, so the difference is not shown by color alone).</summary>
    private void AddComparison(InlineCollection runs, string a, string other)
    {
        int i = 0;
        while (i < a.Length)
        {
            bool same = i < other.Length && a[i] == other[i];
            int start = i;
            while (i < a.Length && (i < other.Length && a[i] == other[i]) == same)
            {
                i++;
            }

            string part = a[start..i];
            Run run = Colored(part, same ? SameBrush : DiffBrush);
            if (!same)
            {
                run.FontWeight = FontWeight.ExtraBold;
                run.TextDecorations = Avalonia.Media.TextDecorations.Underline;
            }

            runs.Add(run);
        }
    }

    private sealed class AddressTextPeer(AddressText owner) : TextBlockAutomationPeer(owner)
    {
        // The plain address, or the name the screen gives it (the review reads "Recipient address:" and the address in groups of
        // four). A shortened block is announced as displayed, so the full address is not read twice.
        protected override string? GetNameCore() =>
            AutomationProperties.GetName(owner) is { Length: > 0 } given ? given
            : string.IsNullOrEmpty(owner.Address) ? base.GetNameCore() : owner.Shorten ? owner.Inlines?.Text : owner.Address;
    }
}
