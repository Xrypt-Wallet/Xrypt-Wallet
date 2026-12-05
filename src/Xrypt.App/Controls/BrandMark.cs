using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Media;

namespace Xrypt.App.Controls;

/// <summary>The app mark, drawn on a 100×100 grid and scaled to the control size. One axis is a
/// straight blade tapering to two sharp points (<see cref="Blade"/>: pale on the dark screens, dark
/// on a bright field). The other is a single cursive stroke in blue fading to cyan (orange in the
/// Monero theme, violet and blue in Dreamland, gold in Regal and Sinister), which curls in at the top,
/// sweeps through the blade and trails off in two wisps.</summary>
public sealed class BrandMark : Control
{
    public static readonly StyledProperty<IBrush?> BladeProperty =
        AvaloniaProperty.Register<BrandMark, IBrush?>(nameof(Blade), new SolidColorBrush(Color.Parse("#EAF4FF")));

    private static readonly Geometry Curl = Geometry.Parse(
        "M22 26 C 13 22, 12 10, 22 9 C 31 8, 35 19, 39 29 C 46 46, 55 62, 66 74 C 75 84, 86 90, 96 82");

    private static readonly Geometry Wisp = Geometry.Parse("M41 33 C 49 50, 59 66, 71 77 C 79 84, 88 87, 97 79");

    private static readonly Geometry Trail = Geometry.Parse("M60 66 C 68 76, 78 84, 92 88");

    private static readonly Geometry BladeShape = Geometry.Parse("M89 5 L53.2 52.4 L11 95 L46.8 47.6 Z");

    /// <summary>Blue into cyan, fading out at the tail of the stroke (relative to the bounds of each
    /// stroke).</summary>
    private static readonly IBrush Ink = new LinearGradientBrush
    {
        StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
        EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
        GradientStops =
        {
            new GradientStop(Color.Parse("#3DA9FF"), 0),
            new GradientStop(Color.Parse("#6EF3FF"), 0.55),
            new GradientStop(Color.Parse("#006EF3FF"), 1),
        },
    };

    /// <summary>The same stroke in Monero orange, for the Monero theme.</summary>
    private static readonly IBrush MoneroInk = new LinearGradientBrush
    {
        StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
        EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
        GradientStops =
        {
            new GradientStop(Color.Parse("#FF6600"), 0),
            new GradientStop(Color.Parse("#FF8F3F"), 0.55),
            new GradientStop(Color.Parse("#00FF8F3F"), 1),
        },
    };

    /// <summary>The stroke for the Dreamland theme: violet into blue, fading out through a trace of sunset
    /// pink.</summary>
    private static readonly IBrush DreamlandInk = Stroke("#8B7CFF", "#7FB2FF", "#00F28CC6");

    /// <summary>The stroke for the Regal theme: antique gold into bright gold, dark enough at its start to
    /// read on white.</summary>
    private static readonly IBrush RegalInk = Stroke("#8A6A12", "#D4AF37", "#00D4AF37");

    /// <summary>The stroke for the Sinister theme: gold into a brighter gold on the black ground.</summary>
    private static readonly IBrush SinisterInk = Stroke("#D4AF37", "#F2D06B", "#00F2D06B");

    private static readonly (IPen Curl, IPen Wisp, IPen Trail) Pens = PensOf(Ink);
    private static readonly (IPen Curl, IPen Wisp, IPen Trail) MoneroPens = PensOf(MoneroInk);
    private static readonly (IPen Curl, IPen Wisp, IPen Trail) DreamlandPens = PensOf(DreamlandInk);
    private static readonly (IPen Curl, IPen Wisp, IPen Trail) RegalPens = PensOf(RegalInk);
    private static readonly (IPen Curl, IPen Wisp, IPen Trail) SinisterPens = PensOf(SinisterInk);

    static BrandMark()
    {
        AffectsRender<BrandMark>(BladeProperty);
        WidthProperty.OverrideDefaultValue<BrandMark>(40);
        HeightProperty.OverrideDefaultValue<BrandMark>(40);
        IsHitTestVisibleProperty.OverrideDefaultValue<BrandMark>(false);

        // Decorative, because the surrounding screen names the app.
        AutomationProperties.AccessibilityViewProperty.OverrideDefaultValue<BrandMark>(AccessibilityView.Raw);
    }

    /// <summary>Gets or sets the fill of the blade.</summary>
    public IBrush? Blade
    {
        get => GetValue(BladeProperty);
        set => SetValue(BladeProperty, value);
    }

    /// <summary>Returns a stroke brush like <see cref="Ink"/>: one color into another at the middle, fading out at
    /// the tail (relative to the bounds of each stroke).</summary>
    private static IBrush Stroke(string start, string middle, string tail) => new LinearGradientBrush
    {
        StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
        EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
        GradientStops =
        {
            new GradientStop(Color.Parse(start), 0),
            new GradientStop(Color.Parse(middle), 0.55),
            new GradientStop(Color.Parse(tail), 1),
        },
    };

    private static (IPen Curl, IPen Wisp, IPen Trail) PensOf(IBrush ink) =>
        (new Pen(ink, 4.2, lineCap: PenLineCap.Round), new Pen(ink, 1.2, lineCap: PenLineCap.Round), new Pen(ink, 0.7, lineCap: PenLineCap.Round));

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == ThemeVariantScope.ActualThemeVariantProperty)
        {
            InvalidateVisual();
        }
    }

    public override void Render(DrawingContext context)
    {
        double scale = Math.Min(Bounds.Width, Bounds.Height) / 100.0;
        if (scale <= 0)
        {
            return;
        }

        Matrix fit = Matrix.CreateScale(scale, scale)
                     * Matrix.CreateTranslation((Bounds.Width - (100 * scale)) / 2, (Bounds.Height - (100 * scale)) / 2);
        (IPen curlPen, IPen wispPen, IPen trailPen) = AppTheme.LookOf(ActualThemeVariant) switch
        {
            AppTheme.Look.Monero => MoneroPens,
            AppTheme.Look.Dreamland => DreamlandPens,
            AppTheme.Look.Regal => RegalPens,
            AppTheme.Look.Sinister => SinisterPens,
            _ => Pens,
        };
        using (context.PushTransform(fit))
        {
            context.DrawGeometry(null, curlPen, Curl);
            using (context.PushOpacity(0.55))
            {
                context.DrawGeometry(null, wispPen, Wisp);
            }

            using (context.PushOpacity(0.4))
            {
                context.DrawGeometry(null, trailPen, Trail);
            }

            context.DrawGeometry(Blade, null, BladeShape);
        }
    }
}
