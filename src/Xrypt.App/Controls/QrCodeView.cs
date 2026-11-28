using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Media.Immutable;
using QRCoder;

namespace Xrypt.App.Controls;

/// <summary>Renders <see cref="Text"/> as a QR code: dark modules on white, a 4-module quiet zone,
/// error correction level M. QRCoder does the encoding; the screen checks decode the rendered image
/// and verify that it matches the address on screen, so the QR code can never silently differ from
/// the text.</summary>
public sealed class QrCodeView : Control
{
    public static readonly StyledProperty<string?> TextProperty =
        AvaloniaProperty.Register<QrCodeView, string?>(nameof(Text));

    private const int QuietZone = 4;
    private static readonly IBrush Ink = new ImmutableSolidColorBrush(Color.Parse("#111114"));
    private bool[,]? _modules;

    // The last drawing, rebuilt only when the text or size changes rather than every frame.
    private StreamGeometry? _geometry;
    private double _geometrySide;

    static QrCodeView()
    {
        AffectsRender<QrCodeView>(TextProperty);
    }

    public string? Text
    {
        get => GetValue(TextProperty);
        set => SetValue(TextProperty, value);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == TextProperty)
        {
            _modules = Encode(Text);
            _geometry = null;
        }
    }

    private static bool[,]? Encode(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        using var generator = new QRCodeGenerator();
        using QRCodeData data = generator.CreateQrCode(text, QRCodeGenerator.ECCLevel.M);
        // ModuleMatrix already includes the 4-module quiet zone of QRCoder; it is stripped so this
        // control owns the margin and the white background around it.
        int full = data.ModuleMatrix.Count, n = full - 8;
        var m = new bool[n, n];
        for (int y = 0; y < n; y++)
        {
            for (int x = 0; x < n; x++)
            {
                m[y, x] = data.ModuleMatrix[y + 4][x + 4];
            }
        }

        return m;
    }

    /// <summary>Gets how many times the modules have been laid out as a shape (the checks count
    /// them).</summary>
    internal int GeometryBuilds { get; private set; }

    public override void Render(DrawingContext context)
    {
        double side = Math.Min(Bounds.Width, Bounds.Height);
        context.FillRectangle(Brushes.White, new Rect(0, 0, side, side));
        if (_modules is null)
        {
            return;
        }

        if (_geometry is null || _geometrySide != side)
        {
            _geometry = Layout(_modules, side);
            _geometrySide = side;
            GeometryBuilds++;
        }

        context.DrawGeometry(Ink, null, _geometry);
    }

    /// <summary>Gets the number of modules on one side of the code, or 0 when the text cannot be encoded (for the
    /// checks).</summary>
    internal static int ModulesForCheck(string text) => Encode(text)?.GetLength(0) ?? 0;

    internal static StreamGeometry BuildGeometryForCheck(string text, double side)
    {
        bool[,]? modules = Encode(text);
        return modules is null ? new StreamGeometry() : Layout(modules, side);
    }

    private static StreamGeometry Layout(bool[,] modules, double side)
    {
        int n = modules.GetLength(0);
        if (n == 0 || side <= 0)
        {
            return new StreamGeometry();
        }

        // Whole-pixel modules keep edges crisp, because scanners dislike anti-aliased seams. When a
        // long payment request URI would shrink whole modules to 1 px on a 148 px plate, the code is
        // scaled onto a grid snapped to whole numbers with a quiet zone of at least 6 px on every
        // side.
        double whole = Math.Floor(side / (n + (2 * QuietZone)));
        bool fractional = whole < 2 && side > 16;
        double step = fractional ? Math.Max(1.0, (side - 12.0) / n) : whole;
        double origin = fractional ? (side - (step * n)) / 2.0 : Math.Floor((side - (whole * n)) / 2);

        var geometry = new StreamGeometry();
        using (StreamGeometryContext g = geometry.Open())
        {
            for (int y = 0; y < n; y++)
            {
                double py = fractional ? Math.Round(origin + (y * step), MidpointRounding.AwayFromZero) : origin + (y * whole);
                double py1 = fractional ? Math.Round(origin + ((y + 1) * step), MidpointRounding.AwayFromZero) : py + whole;
                for (int x = 0; x < n; x++)
                {
                    if (!modules[y, x])
                    {
                        continue;
                    }

                    double px = fractional ? Math.Round(origin + (x * step), MidpointRounding.AwayFromZero) : origin + (x * whole);
                    double px1 = fractional ? Math.Round(origin + ((x + 1) * step), MidpointRounding.AwayFromZero) : px + whole;
                    g.BeginFigure(new Point(px, py), true);
                    g.LineTo(new Point(px1, py));
                    g.LineTo(new Point(px1, py1));
                    g.LineTo(new Point(px, py1));
                    g.EndFigure(true);
                }
            }
        }

        return geometry;
    }
}
