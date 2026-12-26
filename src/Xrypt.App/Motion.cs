using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Animation;
using Avalonia.Animation.Easings;
using Avalonia.Media;
using Avalonia.Media.Transformation;
using Avalonia.Styling;

namespace Xrypt.App;

/// <summary>All app motion in one place: durations, easing and the reduced motion preference of the user.
/// With motion reduced nothing fades, slides, scales or shakes, and content simply appears. Effects touch
/// only Opacity and RenderTransform, never layout, so they cannot move anything a click or a test targets
/// once they end, and they always end on the resting values of the element.</summary> <remarks>Three
/// properties of the Avalonia animation engine shape this class, each covered by the UI smoke test.
///
/// The first frame of an animation applies on the next clock tick, after a frame may already have rendered,
/// so entrances set their starting values directly first; otherwise the final state would flash for a frame,
/// as with the Avalonia CrossFade, which shows the new screen at full opacity for one frame.
///
/// FillMode.Forward commits the last frame as a local value, and an animation torn down before its first
/// frame commits default(T), leaving opacity at 0 for good. Entrances therefore restore their resting values
/// in a finally block, and none of them is a style animation (see <see cref="Entrance"/>).
///
/// No keyframe animator exists for RenderTransform; <see cref="RegisterAnimators"/> adds one.</remarks>
public static class Motion
{
    private const uint SpiGetClientAreaAnimation = 0x1042;

    /// <summary>Windows: Settings, Accessibility, Visual effects, Animation effects off. Any OS:
    /// XRYPT_REDUCE_MOTION=1 (0 forces motion on).</summary>
    public static bool Reduced { get; } = DetectReduced();

    private static readonly Easing EaseOut = new CubicEaseOut();

    /// <summary>Registers a keyframe animator for RenderTransform once at startup. Avalonia has none
    /// (only transitions), so "translateY(12px)" in a KeyFrame would throw "No animator
    /// registered".</summary>
    public static void RegisterAnimators()
    {
        if (Interlocked.Exchange(ref s_registered, 1) == 0)
        {
            Animation.RegisterCustomAnimator<ITransform, TransformOperationsAnimator>();
        }
    }

    private static int s_registered;

    /// <summary>Interpolates CSS-style transform lists ("translate(…)", "scale(…)", "rotate(…)").</summary>
    private sealed class TransformOperationsAnimator : InterpolatingAnimator<ITransform>
    {
        public override ITransform Interpolate(double progress, ITransform oldValue, ITransform newValue) =>
            TransformOperations.Interpolate(
                oldValue as TransformOperations ?? TransformOperations.Identity,
                newValue as TransformOperations ?? TransformOperations.Identity,
                progress);
    }

    /// <summary>Plays the arrival of content: a fade in while rising a few pixels into place. Meant
    /// for elements that rest at full opacity without a transform of their own.</summary>
    public static Task RiseInAsync(Visual target, double distance = 10, double milliseconds = 280, CancellationToken ct = default, int delayMs = 0) =>
        EnterAsync(target, Translate(0, distance), milliseconds, ct, delayMs);

    /// <summary>Plays the arrival of an overlay (a dialog, a toast): a fade in while settling from 96
    /// %.</summary>
    public static Task PopInAsync(Visual target, double milliseconds = 240, CancellationToken ct = default) =>
        EnterAsync(target, TransformOperations.Parse("scale(0.96)"), milliseconds, ct);

    /// <summary>Fades in without moving (the scrim behind a dialog).</summary>
    public static Task FadeInAsync(Visual target, double milliseconds = 200, CancellationToken ct = default, int delayMs = 0) =>
        EnterAsync(target, TransformOperations.Identity, milliseconds, ct, delayMs);

    /// <summary>Fades out and leaves the element transparent, so hide it next. Its next entrance
    /// sets its own starting values, so the committed 0 never stays on a visible element.</summary>
    public static async Task FadeOutAsync(Visual target, double milliseconds = 200, CancellationToken ct = default)
    {
        if (Reduced)
        {
            return;
        }

        var animation = new Animation
        {
            Duration = TimeSpan.FromMilliseconds(milliseconds),
            Easing = new CubicEaseIn(),
            FillMode = FillMode.Forward,
            Children = { Frame(0, (Visual.OpacityProperty, target.Opacity)), Frame(1, (Visual.OpacityProperty, 0d)) },
        };

        try
        {
            await animation.RunAsync(target, ct);
        }
        catch (OperationCanceledException)
        {
            // a newer entrance took over
        }
    }

    /// <summary>Plays a short horizontal shake to signal a failure (a wrong password).</summary>
    public static Task ShakeAsync(Visual target, CancellationToken ct = default) =>
        PlayAsync(target, 420, new LinearEasing(), ct,
            (0.00, Visual.RenderTransformProperty, Translate(0, 0)),
            (0.15, Visual.RenderTransformProperty, Translate(-9, 0)),
            (0.35, Visual.RenderTransformProperty, Translate(8, 0)),
            (0.55, Visual.RenderTransformProperty, Translate(-5, 0)),
            (0.75, Visual.RenderTransformProperty, Translate(3, 0)),
            (1.00, Visual.RenderTransformProperty, Translate(0, 0)));

    /// <summary>Dims a changed value briefly and brings it back, to draw the eye (the
    /// balance).</summary>
    public static Task PulseAsync(Visual target, CancellationToken ct = default) =>
        PlayAsync(target, 520, new SineEaseInOut(), ct,
            (0.00, Visual.OpacityProperty, 1d),
            (0.35, Visual.OpacityProperty, 0.45d),
            (1.00, Visual.OpacityProperty, 1d));

    internal static TransformOperations Translate(double x, double y) =>
        TransformOperations.Parse(FormattableString.Invariant($"translate({x}px, {y}px)"));

    /// <summary>Plays an entrance from transparent at <paramref name="start"/> to the resting state,
    /// optionally after a delay. The element is hidden from the first frame, so a stagger never flashes
    /// the final state.</summary>
    private static async Task EnterAsync(Visual target, TransformOperations start, double milliseconds, CancellationToken ct, int delayMs = 0)
    {
        if (Reduced)
        {
            return;
        }

        target.Opacity = 0; // the first frame renders before the first animation tick
        target.RenderTransform = start;
        var animation = new Animation
        {
            Duration = TimeSpan.FromMilliseconds(milliseconds),
            Easing = EaseOut,
            FillMode = FillMode.Forward, // the end state is committed in the same tick, so no blank frame appears
            Children =
            {
                Frame(0, (Visual.OpacityProperty, 0d), (Visual.RenderTransformProperty, start)),
                Frame(1, (Visual.OpacityProperty, 1d), (Visual.RenderTransformProperty, TransformOperations.Identity)),
            },
        };

        try
        {
            if (delayMs > 0)
            {
                await Task.Delay(delayMs, ct);
            }

            await animation.RunAsync(target, ct);
        }
        catch (OperationCanceledException)
        {
            // superseded; the resting values are restored below
        }
        finally
        {
            // Runs in every case, even when the animation was torn down early (when the final fill
            // may commit 0), because an entrance must never leave content invisible.
            target.Opacity = 1;
            target.RenderTransform = null;
        }
    }

    /// <summary>Plays an in-place effect that starts and ends on the resting values, without
    /// fill.</summary>
    private static async Task PlayAsync(Visual target, double milliseconds, Easing easing, CancellationToken ct,
        params (double Cue, AvaloniaProperty Property, object Value)[] frames)
    {
        if (Reduced)
        {
            return;
        }

        var animation = new Animation { Duration = TimeSpan.FromMilliseconds(milliseconds), Easing = easing };
        foreach (var cue in frames.GroupBy(f => f.Cue).OrderBy(g => g.Key))
        {
            animation.Children.Add(Frame(cue.Key, cue.Select(f => (f.Property, f.Value)).ToArray()));
        }

        try
        {
            await animation.RunAsync(target, ct);
        }
        catch (OperationCanceledException)
        {
            // stopped early; without fill the element already rests on its values
        }
    }

    private static KeyFrame Frame(double cue, params (AvaloniaProperty Property, object Value)[] setters)
    {
        var frame = new KeyFrame { Cue = new Cue(cue) };
        foreach ((AvaloniaProperty property, object value) in setters)
        {
            frame.Setters.Add(new Setter(property, value));
        }

        return frame;
    }

    private static bool DetectReduced()
    {
        string? forced = Environment.GetEnvironmentVariable("XRYPT_REDUCE_MOTION");
        if (!string.IsNullOrEmpty(forced))
        {
            return forced is not ("0" or "false" or "False");
        }

        if (OperatingSystem.IsWindows())
        {
            try
            {
                return SystemParametersInfo(SpiGetClientAreaAnimation, 0, out int enabled, 0) && enabled == 0;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
            {
                return false;
            }
        }

        return false;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SystemParametersInfo(uint action, uint param, out int value, uint winIni);
}

/// <summary>Entrances declared in XAML and played from code when the element is attached:
/// <c>app:Entrance.Rise="70"</c> raises the element into place after 70 ms, and
/// <c>app:Entrance.Fade="300"</c> fades it in after 300 ms. They are deliberately not style animations,
/// because Avalonia commits default(T) as a local value when a FillMode.Forward style animation is torn
/// down before its first frame, which could leave a whole section at opacity 0.</summary>
public sealed class Entrance
{
    public static readonly AttachedProperty<int> RiseProperty =
        AvaloniaProperty.RegisterAttached<Entrance, Visual, int>("Rise", defaultValue: -1);

    public static readonly AttachedProperty<int> FadeProperty =
        AvaloniaProperty.RegisterAttached<Entrance, Visual, int>("Fade", defaultValue: -1);

    static Entrance()
    {
        RiseProperty.Changed.AddClassHandler<Visual>((v, _) => Watch(v));
        FadeProperty.Changed.AddClassHandler<Visual>((v, _) => Watch(v));
    }

    private Entrance()
    {
    }

    public static int GetRise(Visual element) => element.GetValue(RiseProperty);

    public static void SetRise(Visual element, int delayMs) => element.SetValue(RiseProperty, delayMs);

    public static int GetFade(Visual element) => element.GetValue(FadeProperty);

    public static void SetFade(Visual element, int delayMs) => element.SetValue(FadeProperty, delayMs);

    /// <summary>Returns whether the element has an entrance (the UI smoke test checks that all of them
    /// settle).</summary>
    public static bool HasEntrance(Visual element) => GetRise(element) >= 0 || GetFade(element) >= 0;

    private static void Watch(Visual element)
    {
        element.AttachedToVisualTree -= OnAttached;
        element.AttachedToVisualTree += OnAttached;
    }

    // Attachment happens during layout, before the first render, so the element is hidden from the
    // first frame.
    private static void OnAttached(object? sender, VisualTreeAttachmentEventArgs e)
    {
        if (sender is not Visual element)
        {
            return;
        }

        if (GetRise(element) is var rise and >= 0)
        {
            _ = Motion.RiseInAsync(element, distance: 12, milliseconds: 420, delayMs: rise);
        }
        else if (GetFade(element) is var fade and >= 0)
        {
            _ = Motion.FadeInAsync(element, milliseconds: 450, delayMs: fade);
        }
    }
}

/// <summary>Plays a screen change in which the old screen fades out quickly while the new one fades in and
/// rises into place. As with the Avalonia CrossFade, the old presenter ends hidden.</summary>
public sealed class FadeLiftTransition : IPageTransition
{
    private static readonly Animation FadeOut = new()
    {
        Duration = TimeSpan.FromMilliseconds(170),
        Easing = new CubicEaseIn(),
        // Ends committed at 0 in the same tick, so the old screen cannot flash back for a frame
        // before it is hidden. The presenter is recycled, and the next entrance sets its own
        // starting values.
        FillMode = FillMode.Forward,
        Children =
        {
            new KeyFrame { Cue = new Cue(0), Setters = { new Setter(Visual.OpacityProperty, 1d) } },
            new KeyFrame { Cue = new Cue(1), Setters = { new Setter(Visual.OpacityProperty, 0d) } },
        },
    };

    /// <summary>Gets the screen change under way, or the last one. The old screen, with what it shows, is held until it
    /// ends.</summary>
    internal static Task Change { get; private set; } = Task.CompletedTask;

    public Task Start(Visual? from, Visual? to, bool forward, CancellationToken cancellationToken) => Change = ChangeAsync(from, to, cancellationToken);

    private static async Task ChangeAsync(Visual? from, Visual? to, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return;
        }

        if (Motion.Reduced)
        {
            if (to is not null)
            {
                to.IsVisible = true;
                to.Opacity = 1;
            }

            if (from is not null)
            {
                from.IsVisible = false;
            }

            return;
        }

        var tasks = new List<Task>();
        if (from is not null)
        {
            tasks.Add(FadeOut.RunAsync(from, cancellationToken));
        }

        if (to is not null)
        {
            to.IsVisible = true;
            tasks.Add(Motion.RiseInAsync(to, distance: 14, milliseconds: 340, cancellationToken));
        }

        try
        {
            await Task.WhenAll(tasks);
        }
        catch (OperationCanceledException)
        {
            return; // a newer screen change took over
        }

        if (from is not null && !cancellationToken.IsCancellationRequested)
        {
            from.IsVisible = false;
        }
    }
}
