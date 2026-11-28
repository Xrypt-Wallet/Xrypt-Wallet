using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Media;

namespace Xrypt.App.Controls;

/// <summary>The app mark, drawn on a 100×100 grid and scaled to the control size. One axis is a
/// straight blade tapering to two sharp points (<see cref="Blade"/>: pale on the dark screens, dark
/// on a bright field). The other is a single cursive stroke in blue fading to cyan, which curls in
/// at the top, sweeps through the blade and trails off in two wisps.</summary>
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

    private static readonly IPen CurlPen = new Pen(Ink, 4.2, lineCap: PenLineCap.Round);
    private static readonly IPen WispPen = new Pen(Ink, 1.2, lineCap: PenLineCap.Round);
    private static readonly IPen TrailPen = new Pen(Ink, 0.7, lineCap: PenLineCap.Round);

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

    public override void Render(DrawingContext context)
    {
        double scale = Math.Min(Bounds.Width, Bounds.Height) / 100.0;
        if (scale <= 0)
        {
            return;
        }

        Matrix fit = Matrix.CreateScale(scale, scale)
                     * Matrix.CreateTranslation((Bounds.Width - (100 * scale)) / 2, (Bounds.Height - (100 * scale)) / 2);
        using (context.PushTransform(fit))
        {
            context.DrawGeometry(null, CurlPen, Curl);
            using (context.PushOpacity(0.55))
            {
                context.DrawGeometry(null, WispPen, Wisp);
            }

            using (context.PushOpacity(0.4))
            {
                context.DrawGeometry(null, TrailPen, Trail);
            }

            context.DrawGeometry(Blade, null, BladeShape);
        }
    }
}
