using System.Diagnostics;
using System.Runtime.CompilerServices;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Data;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Media.Immutable;
using Avalonia.Styling;
using Avalonia.Threading;

namespace Xrypt.App.Controls;

/// <summary>A decorative field redrawn on a slow clock that follows the pointer anywhere in its
/// window. It is never hit-tested and watches the pointer events of the window instead, redrawing at
/// most about thirty times a second however often the pointer reports. With reduced motion it stays
/// still (while still answering the pointer), and it stops ticking while its window is not active,
/// so a wallet left open in the background costs nothing.</summary>
public abstract class ReactiveField : Control
{
    /// <summary>Frames per second while animating; the shimmer is slow, so this is enough.</summary>
    private const double Fps = 15;

    /// <summary>The minimum time between two frames, whoever requests them: the clock, or a pointer reporting a
    /// thousand moves per second. The field has thousands of dots, and each frame draws all of them.</summary>
    internal static readonly TimeSpan FrameInterval = TimeSpan.FromMilliseconds(33);

    private static readonly Point Away = new(-99_999, -99_999);

    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly FrameGate _gate = new(FrameInterval);
    private DispatcherTimer? _timer;
    private CancellationTokenSource? _later;
    private TopLevel? _host;

    protected ReactiveField()
    {
        IsHitTestVisible = false;
        ClipToBounds = true;
    }

    static ReactiveField()
    {
        AutomationProperties.AccessibilityViewProperty.OverrideDefaultValue<ReactiveField>(AccessibilityView.Raw);
    }

    /// <summary>The pointer position in the coordinates of this control (far away once it leaves the
    /// window).</summary>
    protected Point Pointer { get; private set; } = Away;

    /// <summary>Gets the seconds on the field clock (0 with reduced motion, where everything holds
    /// still).</summary>
    protected double Time => Motion.Reduced ? 0 : _clock.Elapsed.TotalSeconds;

    /// <summary>Seeded, so the field looks the same in every run and in screenshots.</summary>
    protected static Random NewRandom() => new(0x5A17);

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        _host = TopLevel.GetTopLevel(this);
        if (_host is not null)
        {
            _host.AddHandler(PointerMovedEvent, OnPointerAnywhere, RoutingStrategies.Tunnel, handledEventsToo: true);
            _host.AddHandler(PointerExitedEvent, OnPointerLeft, RoutingStrategies.Direct | RoutingStrategies.Bubble, handledEventsToo: true);
        }

        if (!Motion.Reduced)
        {
            _timer = new DispatcherTimer(TimeSpan.FromSeconds(1 / Fps), DispatcherPriority.Background, (_, _) => Tick());
            _timer.Start();
        }
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        _timer?.Stop();
        _timer = null;
        _later?.Cancel();
        _later = null;
        if (_host is not null)
        {
            _host.RemoveHandler(PointerMovedEvent, OnPointerAnywhere);
            _host.RemoveHandler(PointerExitedEvent, OnPointerLeft);
            _host = null;
        }
    }

    private void Tick()
    {
        // Only while visible and while its window is the active one.
        if (IsEffectivelyVisible && (_host is not WindowBase window || window.IsActive))
        {
            RequestFrame();
        }
    }

    private void OnPointerAnywhere(object? sender, PointerEventArgs e)
    {
        Pointer = e.GetPosition(this);
        if (IsEffectivelyVisible)
        {
            RequestFrame();
        }
    }

    private void OnPointerLeft(object? sender, PointerEventArgs e)
    {
        if (ReferenceEquals(e.Source, _host))
        {
            Pointer = Away;
            RequestFrame();
        }
    }

    /// <summary>Requests a redraw. One runs at once when the last was long enough ago; otherwise a single one
    /// is scheduled for the end of the interval, however many requests arrive first, so the dots lag the
    /// pointer by at most a moment. This also works with reduced motion, when no clock ticks.</summary>
    private void RequestFrame()
    {
        TimeSpan wait = _gate.Admit(_clock.Elapsed);
        if (wait <= TimeSpan.Zero)
        {
            InvalidateVisual();
        }
        else if (_later is null)
        {
            _later = new CancellationTokenSource();
            _ = DrawLaterAsync(wait, _later);
        }
    }

    private async Task DrawLaterAsync(TimeSpan wait, CancellationTokenSource source)
    {
        try
        {
            // Never less than a millisecond: a shorter delay completes at once, and a request repeated from
            // here while still a hair short of the interval would call itself until the stack overflowed.
            await Task.Delay(wait + TimeSpan.FromMilliseconds(1), source.Token); // back on the UI thread afterwards
        }
        catch (OperationCanceledException)
        {
            return; // the field left the screen
        }

        if (ReferenceEquals(_later, source))
        {
            _later = null;
            _gate.Admit(_clock.Elapsed); // the interval counts from this frame, which is drawn whatever the result
            InvalidateVisual();
        }
    }

    protected override void OnSizeChanged(SizeChangedEventArgs e)
    {
        base.OnSizeChanged(e);
        Rebuild(e.NewSize);
    }

    /// <summary>Lays the field out for a new size.</summary>
    protected abstract void Rebuild(Size size);

    /// <summary>Gets which theme's look the field draws (Settings, Appearance).</summary>
    protected AppTheme.Look ThemeLook => AppTheme.LookOf(ActualThemeVariant);

    /// <summary>Gets whether the field draws on a light ground (the light and Regal themes), with dark
    /// dots.</summary>
    protected bool IsLight => AppTheme.IsLightGround(ThemeLook);

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == ThemeVariantScope.ActualThemeVariantProperty)
        {
            OnThemeChanged();
            InvalidateVisual();
        }
    }

    /// <summary>Drops anything drawn in the previous theme after a theme change.</summary>
    protected virtual void OnThemeChanged()
    {
    }

    /// <summary>Returns a dot color at an opacity from a small cache, so no brush is created per dot
    /// per frame.</summary>
    protected sealed class DotInk
    {
        private readonly IImmutableSolidColorBrush[] _steps = new IImmutableSolidColorBrush[33];

        public DotInk(byte r, byte g, byte b)
        {
            for (int i = 0; i < _steps.Length; i++)
            {
                _steps[i] = new ImmutableSolidColorBrush(Color.FromArgb((byte)Math.Round(255.0 * i / 32), r, g, b));
            }
        }

        public IBrush At(double alpha) => _steps[(int)Math.Round(Math.Clamp(alpha, 0, 1) * 32)];
    }
}

/// <summary>Admits one frame per interval; <see cref="Admit"/> returns how long to wait (zero means draw
/// now).</summary>
internal sealed class FrameGate(TimeSpan interval)
{
    private TimeSpan _last = TimeSpan.MinValue;

    /// <summary>Gets the number of frames admitted.</summary>
    public long Admitted { get; private set; }

    /// <param name="now">The time on any steady clock.</param> <returns>Zero when a frame may be drawn now (and
    /// counts it); otherwise the time left until one may.</returns>
    public TimeSpan Admit(TimeSpan now)
    {
        if (_last == TimeSpan.MinValue || now - _last >= interval || now < _last)
        {
            _last = now;
            Admitted++;
            return TimeSpan.Zero;
        }

        return _last + interval - now;
    }
}

/// <summary>The wallet backdrop, a pixel field that twinkles at the edges, fades toward the center
/// so content stays clear and brightens near the pointer, with two light wisps drifting slowly
/// across it, all over a dark ground with a blue bloom, a faint flare and a warm counter light, and
/// a vignette that keeps the center clear. The light theme draws the same composition on a light
/// ground, with dark dots that turn blue near the pointer, and the Monero theme on a black ground,
/// with orange dots, an orange bloom and orange wisps.
///
/// The field redraws the whole window every frame, so nothing expensive may be drawn per frame. The
/// ground, blooms and vignette are smooth gradients drawn once per size into a half-resolution
/// bitmap (visually identical) and copied every frame, and the vignette darkening of the dots is
/// folded into each dot opacity. Shading four full-window radial gradients per frame would make a
/// software-rendered frame four times slower.</summary>
public sealed class HudBackdrop : ReactiveField
{
    public static readonly StyledProperty<bool> CalmProperty =
        AvaloniaProperty.Register<HudBackdrop, bool>(nameof(Calm));

    private const double Gap = 18;
    private const double Reach = 160;

    /// <summary>The cells, each with a position, twinkle phase and speed, edge visibility, and what the vignette
    /// leaves of each.</summary>
    private (double X, double Y, double Phase, double Speed, double Edge, double Shade)[] _cells = [];

    private RenderTargetBitmap? _atmosphere;
    private Size _atmosphereSize;
    private Look? _atmosphereLook;

    static HudBackdrop() => AffectsRender<HudBackdrop>(CalmProperty);

    /// <summary>What the backdrop draws with in one theme: the ground and its gradients (drawn once per
    /// size), the dots at rest and near the pointer, their strength, and the wisps.</summary>
    private sealed class Look
    {
        public required IBrush Ground { get; init; }

        /// <summary>The layers over the ground, in order: the blue, flare and warm blooms, then the
        /// vignette.</summary>
        public required IBrush[] Layers { get; init; }

        public required DotInk Dot { get; init; }

        public required DotInk Hot { get; init; }

        public required double Strength { get; init; }

        public required double CalmStrength { get; init; }

        /// <summary>The extra brightness the pointer gives the dots near it.</summary>
        public required double PointerLift { get; init; }

        public required IPen StrandA1 { get; init; }

        public required IPen StrandA2 { get; init; }

        public required IPen StrandB { get; init; }

        public required IPen StrandC { get; init; }
    }

    // ---- ground, blooms (blue top right, flare bottom left, warm low) and vignette ---- The opacity of
    // each layer is part of its gradient alpha, because drawing under PushOpacity made Skia open an
    // offscreen layer per layer and blend it over everything below on every frame, which tripled the cost
    // of a software-rendered frame.

    /// <summary>The dark look, a dark ground with a blue bloom and pale dots that brighten to
    /// cyan.</summary>
    private static readonly Look DarkLook = new()
    {
        Ground = new ImmutableSolidColorBrush(Color.Parse("#03070F")),
        Layers =
        [
            Bloom(0.82, -0.06, 0.62, 0.80, ("#383DA9FF", 0), ("#123DA9FF", 0.55), ("#003DA9FF", 1)),
            Bloom(0.06, 1.08, 0.55, 0.70, ("#1CFF5FA8", 0), ("#00FF5FA8", 1)),
            Bloom(0.34, 1.04, 0.30, 0.40, ("#12FFB36B", 0), ("#00FFB36B", 1)),
            Bloom(0.5, 0.5, 0.75, 0.75, ("#0003070F", 0.5), ("#C703070F", 1)),
        ],
        Dot = new DotInk(0x8F, 0xD3, 0xFF),
        Hot = new DotInk(0x6E, 0xF3, 0xFF),
        Strength = 0.6,
        CalmStrength = 0.35,
        PointerLift = 0.55,
        StrandA1 = Strand("#003DA9FF", "#698FD3FF", "#006EF3FF", 1.4),
        StrandA2 = Strand("#003DA9FF", "#3F8FD3FF", "#006EF3FF", 0.8),
        StrandB = Strand("#00FF5FA8", "#3EFF5FA8", "#003DA9FF", 1.2),
        StrandC = Strand("#003DA9FF", "#388FD3FF", "#006EF3FF", 0.6),
    };

    /// <summary>The light look, with the bright startup field, dark dots that turn blue near the pointer,
    /// the same blooms toned down, and a faint dark vignette.</summary>
    private static readonly Look LightLook = new()
    {
        Ground = new ImmutableSolidColorBrush(Color.Parse("#F5F8FC")),
        Layers =
        [
            Bloom(0.82, -0.06, 0.62, 0.80, ("#2B3DA9FF", 0), ("#0D3DA9FF", 0.55), ("#003DA9FF", 1)),
            Bloom(0.06, 1.08, 0.55, 0.70, ("#14FF5FA8", 0), ("#00FF5FA8", 1)),
            Bloom(0.34, 1.04, 0.30, 0.40, ("#14FFB36B", 0), ("#00FFB36B", 1)),
            Bloom(0.5, 0.5, 0.75, 0.75, ("#000A1A33", 0.5), ("#1A0A1A33", 1)),
        ],
        Dot = new DotInk(0x1C, 0x2C, 0x48),
        Hot = new DotInk(0x3D, 0xA9, 0xFF),
        Strength = 0.42,
        CalmStrength = 0.25,
        PointerLift = 0.45,
        StrandA1 = Strand("#003DA9FF", "#4D3DA9FF", "#002A8FE6", 1.4),
        StrandA2 = Strand("#003DA9FF", "#2E3DA9FF", "#002A8FE6", 0.8),
        StrandB = Strand("#00FF5FA8", "#2EFF5FA8", "#003DA9FF", 1.2),
        StrandC = Strand("#003DA9FF", "#263DA9FF", "#002A8FE6", 0.6),
    };

    /// <summary>The Monero look, the dark composition on a black ground: an orange bloom, a red-orange
    /// flare, the same warm counter light, and orange dots that turn a lighter orange near the
    /// pointer.</summary>
    private static readonly Look MoneroLook = new()
    {
        Ground = new ImmutableSolidColorBrush(Color.Parse("#060504")),
        Layers =
        [
            Bloom(0.82, -0.06, 0.62, 0.80, ("#38FF6600", 0), ("#12FF6600", 0.55), ("#00FF6600", 1)),
            Bloom(0.06, 1.08, 0.55, 0.70, ("#1CFF3D1A", 0), ("#00FF3D1A", 1)),
            Bloom(0.34, 1.04, 0.30, 0.40, ("#12FFB36B", 0), ("#00FFB36B", 1)),
            Bloom(0.5, 0.5, 0.75, 0.75, ("#00060504", 0.5), ("#C7060504", 1)),
        ],
        Dot = new DotInk(0xFF, 0x7A, 0x1F),
        Hot = new DotInk(0xFF, 0xB0, 0x66),
        Strength = 0.6,
        CalmStrength = 0.35,
        PointerLift = 0.55,
        StrandA1 = Strand("#00FF6600", "#69FFB27A", "#00FF8F3F", 1.4),
        StrandA2 = Strand("#00FF6600", "#3FFFB27A", "#00FF8F3F", 0.8),
        StrandB = Strand("#00FF3D1A", "#3EFF3D1A", "#00FF6600", 1.2),
        StrandC = Strand("#00FF6600", "#38FFB27A", "#00FF8F3F", 0.6),
    };

    /// <summary>The Dreamland look, the dark composition on a twilight ground, in the colors of lights on a
    /// white tree: a purple dusk rising from the bottom edge, a violet bloom, a pink flare, a mint glow low on
    /// the horizon and a blue one in the far corner, and pale lavender dots that turn pink near the pointer.
    /// These colors stay in the backdrop.</summary>
    private static readonly Look DreamlandLook = new()
    {
        Ground = new ImmutableSolidColorBrush(Color.Parse("#0C0A22")),
        Layers =
        [
            new LinearGradientBrush
            {
                StartPoint = new RelativePoint(0.5, 0, RelativeUnit.Relative),
                EndPoint = new RelativePoint(0.5, 1, RelativeUnit.Relative),
                GradientStops = { new GradientStop(Color.Parse("#002A1F66"), 0.40), new GradientStop(Color.Parse("#292A1F66"), 1) },
            },
            Bloom(0.82, -0.06, 0.62, 0.80, ("#388B7CFF", 0), ("#128B7CFF", 0.55), ("#008B7CFF", 1)),
            Bloom(0.06, 1.08, 0.55, 0.70, ("#26F28CC6", 0), ("#00F28CC6", 1)),
            Bloom(0.34, 1.04, 0.30, 0.40, ("#1C7FE8D0", 0), ("#007FE8D0", 1)),
            Bloom(0.96, 0.98, 0.45, 0.60, ("#1C6A9CFF", 0), ("#006A9CFF", 1)),
            Bloom(0.5, 0.5, 0.75, 0.75, ("#000C0A22", 0.5), ("#C70C0A22", 1)),
        ],
        Dot = new DotInk(0xDC, 0xD6, 0xFF),
        Hot = new DotInk(0xF5, 0x9E, 0xE8),
        Strength = 0.6,
        CalmStrength = 0.35,
        PointerLift = 0.55,
        StrandA1 = Strand("#008B7CFF", "#69C9A8FF", "#00F28CC6", 1.4),
        StrandA2 = Strand("#008B7CFF", "#3FB4B0FF", "#007FB2FF", 0.8),
        StrandB = Strand("#007FE8D0", "#3E7FE8D0", "#008B7CFF", 1.2),
        StrandC = Strand("#00F28CC6", "#38F28CC6", "#007FB2FF", 0.6),
    };

    /// <summary>The Regal look, the light composition in white and gold: a gold bloom, a champagne
    /// flare and a bright gold glow low down, a faint warm vignette, and dark dots that turn gold near
    /// the pointer.</summary>
    private static readonly Look RegalLook = new()
    {
        Ground = new ImmutableSolidColorBrush(Color.Parse("#FBF9F4")),
        Layers =
        [
            Bloom(0.82, -0.06, 0.62, 0.80, ("#33D9A93B", 0), ("#10D9A93B", 0.55), ("#00D9A93B", 1)),
            Bloom(0.06, 1.08, 0.55, 0.70, ("#18E3BD5A", 0), ("#00E3BD5A", 1)),
            Bloom(0.34, 1.04, 0.30, 0.40, ("#14F3D27A", 0), ("#00F3D27A", 1)),
            Bloom(0.5, 0.5, 0.75, 0.75, ("#001C1810", 0.5), ("#1A1C1810", 1)),
        ],
        Dot = new DotInk(0x3A, 0x30, 0x1E),
        Hot = new DotInk(0xB5, 0x86, 0x1C),
        Strength = 0.42,
        CalmStrength = 0.25,
        PointerLift = 0.45,
        StrandA1 = Strand("#00D9A93B", "#59D9A93B", "#00A8841E", 1.4),
        StrandA2 = Strand("#00D9A93B", "#38D9A93B", "#00A8841E", 0.8),
        StrandB = Strand("#00E3BD5A", "#38E3BD5A", "#00D9A93B", 1.2),
        StrandC = Strand("#00D9A93B", "#2ED9A93B", "#00A8841E", 0.6),
    };

    /// <summary>The Sinister look, the dark composition on a black ground in gold: a gold bloom, a deep
    /// bronze flare, a bright gold glow low down, and gold dots that turn a brighter gold near the
    /// pointer.</summary>
    private static readonly Look SinisterLook = new()
    {
        Ground = new ImmutableSolidColorBrush(Color.Parse("#050403")),
        Layers =
        [
            Bloom(0.82, -0.06, 0.62, 0.80, ("#38D9A93B", 0), ("#12D9A93B", 0.55), ("#00D9A93B", 1)),
            Bloom(0.06, 1.08, 0.55, 0.70, ("#1C8C5A1A", 0), ("#008C5A1A", 1)),
            Bloom(0.34, 1.04, 0.30, 0.40, ("#12F3D27A", 0), ("#00F3D27A", 1)),
            Bloom(0.5, 0.5, 0.75, 0.75, ("#00050403", 0.5), ("#C7050403", 1)),
        ],
        Dot = new DotInk(0xD9, 0xA9, 0x3B),
        Hot = new DotInk(0xFF, 0xE3, 0x8A),
        Strength = 0.6,
        CalmStrength = 0.35,
        PointerLift = 0.55,
        StrandA1 = Strand("#00D9A93B", "#69EBCB7A", "#00F3D27A", 1.4),
        StrandA2 = Strand("#00D9A93B", "#3FEBCB7A", "#00F3D27A", 0.8),
        StrandB = Strand("#008C5A1A", "#3E8C5A1A", "#00D9A93B", 1.2),
        StrandC = Strand("#00D9A93B", "#38EBCB7A", "#00F3D27A", 0.6),
    };

    /// <summary>Returns how much of the vignette covers a point (0 in the clear middle, up to 0.78
    /// in the corners), as the last layer of a look draws it.</summary>
    private static double VignetteAt(double x, double y, Size size)
    {
        double d = Math.Sqrt(Math.Pow((x - (size.Width / 2)) / (size.Width * 0.75), 2) + Math.Pow((y - (size.Height / 2)) / (size.Height * 0.75), 2));
        return 0.78 * Math.Clamp((d - 0.5) / 0.5, 0, 1);
    }

    private static IBrush Bloom(double cx, double cy, double rx, double ry, params (string Color, double Offset)[] stops)
    {
        var center = new RelativePoint(cx, cy, RelativeUnit.Relative);
        var brush = new RadialGradientBrush
        {
            Center = center,
            GradientOrigin = center,
            RadiusX = new RelativeScalar(rx, RelativeUnit.Relative),
            RadiusY = new RelativeScalar(ry, RelativeUnit.Relative),
        };
        foreach ((string color, double offset) in stops)
        {
            brush.GradientStops.Add(new GradientStop(Color.Parse(color), offset));
        }

        return brush;
    }

    private void EnsureAtmosphere(Size size, Look look)
    {
        if (_atmosphere is not null && _atmosphereSize == size && ReferenceEquals(_atmosphereLook, look))
        {
            return;
        }

        _atmosphere?.Dispose();
        // Half the window size in pixels (96 dpi, so pixels and units match), drawn scaled.
        _atmosphere = new RenderTargetBitmap(
            new PixelSize(Math.Max(1, (int)Math.Ceiling(size.Width / 2)), Math.Max(1, (int)Math.Ceiling(size.Height / 2))),
            new Vector(96, 96));
        using (DrawingContext dc = _atmosphere.CreateDrawingContext())
        using (dc.PushTransform(Matrix.CreateScale(0.5, 0.5)))
        {
            var all = new Rect(size);
            dc.FillRectangle(look.Ground, all);
            foreach (IBrush layer in look.Layers)
            {
                dc.FillRectangle(layer, all);
            }
        }

        _atmosphereSize = size;
        _atmosphereLook = look;
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        _atmosphere?.Dispose();
        _atmosphere = null;
    }

    protected override void OnThemeChanged()
    {
        _atmosphere?.Dispose();
        _atmosphere = null;
    }

    /// <summary>Gets or sets whether the pixels are quieter (the unlock screen), so the field
    /// recedes.</summary>
    public bool Calm
    {
        get => GetValue(CalmProperty);
        set => SetValue(CalmProperty, value);
    }

    protected override void Rebuild(Size size)
    {
        Random random = NewRandom();
        var cells = new List<(double, double, double, double, double, double)>();
        for (double y = Gap / 2; y < size.Height; y += Gap)
        {
            for (double x = Gap / 2; x < size.Width; x += Gap)
            {
                double d = Math.Sqrt(Math.Pow((x - (size.Width / 2)) / (size.Width * 0.55), 2)
                                     + Math.Pow((y - (size.Height / 2)) / (size.Height * 0.6), 2));
                cells.Add((x, y, random.NextDouble() * Math.PI * 2, 0.4 + (random.NextDouble() * 1.1), Math.Clamp(d - 0.35, 0, 1),
                           1 - VignetteAt(x, y, size)));
            }
        }

        _cells = [.. cells];
    }

    public override void Render(DrawingContext context)
    {
        if (Bounds.Width <= 0 || Bounds.Height <= 0)
        {
            return;
        }

        Look look = ThemeLook switch
        {
            AppTheme.Look.Light => LightLook,
            AppTheme.Look.Monero => MoneroLook,
            AppTheme.Look.Dreamland => DreamlandLook,
            AppTheme.Look.Regal => RegalLook,
            AppTheme.Look.Sinister => SinisterLook,
            _ => DarkLook,
        };
        EnsureAtmosphere(Bounds.Size, look);
        PixelSize pixels = _atmosphere!.PixelSize;
        context.DrawImage(_atmosphere, new Rect(0, 0, pixels.Width, pixels.Height), new Rect(Bounds.Size));

        double time = Time;
        DrawWisps(context, time, look);

        Point pointer = Pointer;
        double strength = Calm ? look.CalmStrength : look.Strength;
        foreach ((double x, double y, double phase, double speed, double edge, double shade) in _cells)
        {
            double twinkle = Motion.Reduced ? 0.5 : 0.5 + (0.5 * Math.Sin((time * speed) + phase));
            double alpha = edge * twinkle * twinkle * twinkle * strength;
            double dx = x - pointer.X;
            double dy = y - pointer.Y;
            double distance = Math.Sqrt((dx * dx) + (dy * dy));
            double near = distance < Reach ? 1 - (distance / Reach) : 0;
            alpha = (alpha + (near * look.PointerLift)) * shade;
            if (alpha < 0.02)
            {
                continue;
            }

            double size = 1.5 + (near * 1.5);
            context.FillRectangle((near > 0.15 ? look.Hot : look.Dot).At(alpha), new Rect(x - (size / 2), y - (size / 2), size, size));
        }
    }

    // ---- wisps: three strands on a 1280×900 canvas, cropped to fill like a cover image ----

    private static readonly Geometry WispA1 = Geometry.Parse("M-80 640 C 240 520, 420 760, 760 610 S 1220 470, 1380 560");
    private static readonly Geometry WispA2 = Geometry.Parse("M-80 668 C 260 560, 440 790, 780 640 S 1230 500, 1380 600");
    private static readonly Geometry WispB = Geometry.Parse("M-60 220 C 300 120, 520 320, 860 200 S 1260 90, 1360 160");
    private static readonly Geometry WispC = Geometry.Parse("M-40 760 C 380 700, 700 860, 1320 720");

    private static IPen Strand(string from, string middle, string to, double width) => new Pen(
        new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0.5, RelativeUnit.Relative),
            EndPoint = new RelativePoint(1, 0.5, RelativeUnit.Relative),
            GradientStops =
            {
                new GradientStop(Color.Parse(from), 0),
                new GradientStop(Color.Parse(middle), 0.5),
                new GradientStop(Color.Parse(to), 1),
            },
        },
        width,
        lineCap: PenLineCap.Round);

    private void DrawWisps(DrawingContext context, double time, Look look)
    {
        double scale = Math.Max(Bounds.Width / 1280, Bounds.Height / 900);
        if (scale <= 0)
        {
            return;
        }

        Matrix fit = Matrix.CreateScale(scale, scale)
                     * Matrix.CreateTranslation((Bounds.Width - (1280 * scale)) / 2, (Bounds.Height - (900 * scale)) / 2);

        Strands(context, fit, Drift(time, 40, -18, 22), (WispA1, look.StrandA1), (WispA2, look.StrandA2));
        Strands(context, fit, Drift(time, -50, 22, 28), (WispB, look.StrandB));
        Strands(context, fit, Drift(time, 30, 14, 34), (WispC, look.StrandC));
    }

    /// <summary>Returns an offset that moves out and back along (dx, dy) once every <paramref name="seconds"/>,
    /// easing at both ends.</summary>
    private static Vector Drift(double time, double dx, double dy, double seconds)
    {
        double k = (1 - Math.Cos(2 * Math.PI * time / seconds)) / 2;
        return new Vector(dx * k, dy * k);
    }

    private static void Strands(DrawingContext context, Matrix fit, Vector drift, params (Geometry Path, IPen Pen)[] strands)
    {
        using (context.PushTransform(Matrix.CreateTranslation(drift) * fit))
        {
            foreach ((Geometry path, IPen pen) in strands)
            {
                context.DrawGeometry(null, pen, path);
            }
        }
    }
}

/// <summary>A fine dot grid whose density follows slowly drifting noise, so the dots gather into
/// soft clouds that blend into each other, each dot shimmering on its own clock; the pointer
/// thickens the cloud around it. Used behind the startup screen.</summary>
public sealed class DotCloud : ReactiveField
{
    public static readonly StyledProperty<bool> ClearCenterProperty =
        AvaloniaProperty.Register<DotCloud, bool>(nameof(ClearCenter));

    public static readonly StyledProperty<double> StrengthProperty =
        AvaloniaProperty.Register<DotCloud, double>(nameof(Strength), 1.0);

    private const double Gap = 9;
    private const double Reach = 150;

    // The two tones are pale dots that turn cyan on the dark ground, dark dots that turn blue on the light one,
    // and orange dots that turn a lighter orange on the black ground of the Monero theme. Dreamland's are pale
    // lavender turning pink, Regal's dark turning gold, and Sinister's gold turning a brighter gold.
    private static readonly DotInk Frost = new(0x8F, 0xD3, 0xFF);
    private static readonly DotInk Hot = new(0x6E, 0xF3, 0xFF);
    private static readonly DotInk InkDot = new(0x1C, 0x2C, 0x48);
    private static readonly DotInk ArcHot = new(0x3D, 0xA9, 0xFF);
    private static readonly DotInk Ember = new(0xFF, 0x7A, 0x1F);
    private static readonly DotInk EmberHot = new(0xFF, 0xB0, 0x66);
    private static readonly DotInk Dusk = new(0xDC, 0xD6, 0xFF);
    private static readonly DotInk DuskHot = new(0xF5, 0x9E, 0xE8);
    private static readonly DotInk Sepia = new(0x3A, 0x30, 0x1E);
    private static readonly DotInk SepiaHot = new(0xB5, 0x86, 0x1C);
    private static readonly DotInk Gilt = new(0xD9, 0xA9, 0x3B);
    private static readonly DotInk GiltHot = new(0xFF, 0xE3, 0x8A);

    private readonly float[] _lattice;
    private float[] _phases = [];
    private float[] _speeds = [];
    private int _cols;

    public DotCloud()
    {
        Random random = NewRandom();
        _lattice = new float[256 * 256];
        for (int i = 0; i < _lattice.Length; i++)
        {
            _lattice[i] = (float)random.NextDouble();
        }
    }

    static DotCloud() => AffectsRender<DotCloud>(ClearCenterProperty, StrengthProperty);

    /// <summary>Gets or sets whether the middle stays clear, so the content sits on a calm
    /// area.</summary>
    public bool ClearCenter
    {
        get => GetValue(ClearCenterProperty);
        set => SetValue(ClearCenterProperty, value);
    }

    /// <summary>Gets or sets the overall strength of the clouds, from 0 to 1.</summary>
    public double Strength
    {
        get => GetValue(StrengthProperty);
        set => SetValue(StrengthProperty, value);
    }

    protected override void Rebuild(Size size)
    {
        Random random = NewRandom();
        _cols = (int)Math.Ceiling(size.Width / Gap);
        int count = _cols * (int)Math.Ceiling(size.Height / Gap);
        _phases = new float[count];
        _speeds = new float[count];
        for (int i = 0; i < count; i++)
        {
            _phases[i] = (float)(random.NextDouble() * Math.PI * 2);
            _speeds[i] = (float)(1.2 + (random.NextDouble() * 2.2));
        }
    }

    public override void Render(DrawingContext context)
    {
        double w = Bounds.Width;
        double h = Bounds.Height;
        double time = Time;
        Point pointer = Pointer;
        bool light = IsLight;
        (DotInk restInk, DotInk hotInk) = ThemeLook switch
        {
            AppTheme.Look.Light => (InkDot, ArcHot),
            AppTheme.Look.Monero => (Ember, EmberHot),
            AppTheme.Look.Dreamland => (Dusk, DuskHot),
            AppTheme.Look.Regal => (Sepia, SepiaHot),
            AppTheme.Look.Sinister => (Gilt, GiltHot),
            _ => (Frost, Hot),
        };
        double maxAlpha = (light ? 0.7 : 0.55) * Strength;
        bool clear = ClearCenter;

        int row = 0;
        for (double y = Gap / 2; y < h; y += Gap, row++)
        {
            int col = 0;
            for (double x = Gap / 2; x < w; x += Gap, col++)
            {
                double n = (0.65 * Noise((x * 0.0042) + (time * 0.16), (y * 0.0055) - (time * 0.11)))
                           + (0.35 * Noise((x * 0.011) - (time * 0.22), (y * 0.012) + (time * 0.15)));
                double d = Smooth(0.4, 0.76, n);
                int i = (row * _cols) + col;
                if (i < _phases.Length)
                {
                    d *= 0.55 + (0.45 * Math.Sin((time * _speeds[i]) + _phases[i]));
                }

                if (clear)
                {
                    double c = Math.Sqrt(Math.Pow((x - (w / 2)) / (w * 0.32), 2) + Math.Pow((y - (h / 2)) / (h * 0.34), 2));
                    d *= Smooth(0.55, 1.15, c);
                }

                double dx = x - pointer.X;
                double dy = y - pointer.Y;
                double distance = Math.Sqrt((dx * dx) + (dy * dy));
                double near = distance < Reach ? 1 - (distance / Reach) : 0;
                d = Math.Min(1, d + (near * near * 0.8));
                if (d < 0.04)
                {
                    continue;
                }

                double size = 0.8 + (d * 1.1);
                context.FillRectangle((near > 0.2 ? hotInk : restInk).At(d * maxAlpha), new Rect(x - (size / 2), y - (size / 2), size, size));
            }
        }
    }

    private static double Smooth(double a, double b, double v)
    {
        double t = Math.Clamp((v - a) / (b - a), 0, 1);
        return t * t * (3 - (2 * t));
    }

    /// <summary>Returns 2D value noise in [0, 1] on a wrapped 256 lattice.</summary>
    private double Noise(double x, double y)
    {
        int xi = (int)Math.Floor(x);
        int yi = (int)Math.Floor(y);
        double xf = x - xi;
        double yf = y - yi;
        double u = xf * xf * (3 - (2 * xf));
        double v = yf * yf * (3 - (2 * yf));
        double a = At(xi, yi);
        double b = At(xi + 1, yi);
        double c = At(xi, yi + 1);
        double d = At(xi + 1, yi + 1);
        return a + ((b - a) * u) + ((c - a) * v) + ((a - b - c + d) * u * v);
    }

    private float At(int x, int y) => _lattice[(((y % 256) + 256) % 256 * 256) + (((x % 256) + 256) % 256)];
}

/// <summary>Adds interactive glass. While the pointer is over the element, a soft cyan spotlight follows it
/// across the element background. Set it through a style, for example <c>&lt;Setter
/// Property="c:Spotlight.IsEnabled" Value="True"/&gt;</c> on list rows. The glow is applied at
/// animation priority and removed on leave, so the background of the element itself (local or from a
/// style) returns untouched.</summary>
public static class Spotlight
{
    public static readonly AttachedProperty<bool> IsEnabledProperty =
        AvaloniaProperty.RegisterAttached<Border, bool>("IsEnabled", typeof(Spotlight));

    private const double Radius = 220;

    private sealed class State
    {
        public RadialGradientBrush? Brush;
        public IDisposable? Applied;
    }

    private static readonly ConditionalWeakTable<Border, State> States = new();

    static Spotlight()
    {
        IsEnabledProperty.Changed.AddClassHandler<Border>((border, e) =>
        {
            if (e.NewValue is true)
            {
                border.PointerMoved += OnMoved;
                border.PointerExited += OnExited;
            }
            else
            {
                border.PointerMoved -= OnMoved;
                border.PointerExited -= OnExited;
                Release(border);
            }
        });
    }

    public static bool GetIsEnabled(Border element) => element.GetValue(IsEnabledProperty);

    public static void SetIsEnabled(Border element, bool value) => element.SetValue(IsEnabledProperty, value);

    private static void OnMoved(object? sender, PointerEventArgs e)
    {
        if (sender is not Border border)
        {
            return;
        }

        State state = States.GetOrCreateValue(border);
        Point at = e.GetPosition(border);
        var center = new RelativePoint(at, RelativeUnit.Absolute);
        if (state.Brush is null)
        {
            // Over whatever the element showed at rest; the glow fades out into the hover color. Cyan on
            // the dark theme, blue on the light one, where cyan would barely show on white glass, orange
            // on the Monero theme, pink on Dreamland, and 18kt gold on Regal and Sinister.
            (string glow, string fallbackColor) = AppTheme.LookOf(border.ActualThemeVariant) switch
            {
                AppTheme.Look.Light => ("#243DA9FF", "#0D0A1A33"),
                AppTheme.Look.Monero => ("#2EFF8F3F", "#1AFFB27A"),
                AppTheme.Look.Dreamland => ("#2EF28CC6", "#1AA78BFF"),
                AppTheme.Look.Regal => ("#24D9A93B", "#0D1C1810"),
                AppTheme.Look.Sinister => ("#2EF3D27A", "#1AEBCB7A"),
                _ => ("#2E6EF3FF", "#1A8FD3FF"),
            };
            Color fallback = Color.Parse(fallbackColor);
            Color rest = (border.Background as ISolidColorBrush)?.Color ?? fallback;
            state.Brush = new RadialGradientBrush
            {
                RadiusX = new RelativeScalar(Radius, RelativeUnit.Absolute),
                RadiusY = new RelativeScalar(Radius, RelativeUnit.Absolute),
                GradientStops =
                {
                    new GradientStop(Color.Parse(glow), 0),
                    new GradientStop(rest.A > 0 ? rest : fallback, 1),
                },
            };
        }

        state.Brush.Center = center;
        state.Brush.GradientOrigin = center;
        state.Applied ??= border.SetValue(Border.BackgroundProperty, state.Brush, BindingPriority.Animation);
    }

    private static void OnExited(object? sender, PointerEventArgs e)
    {
        if (sender is Border border)
        {
            Release(border);
        }
    }

    private static void Release(Border border)
    {
        if (States.TryGetValue(border, out State? state))
        {
            state.Applied?.Dispose();
            state.Applied = null;
            state.Brush = null;
        }
    }
}
