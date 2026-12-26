using System.Buffers;
using System.Diagnostics;
using Avalonia.Media;
using Avalonia.Media.TextFormatting;
using Avalonia.Rendering.Composition;
using Avalonia.Threading;
using SkiaSharp;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Logging;

namespace Xrypt.App.Controls;

/// <summary>Clears what a text that was drawn leaves in memory the program still holds. To draw a text, Avalonia turns it into
/// glyph numbers, which the font turns back into letters, in arrays it rents from the shared pools of the runtime and returns
/// as they are. The pools keep them, so a seed or a key stays in them after it was hidden, through the lock and into the next
/// profile, and no collection takes them away. Every screen that is left and every secret that is hidden asks for this,
/// whichever profile is open. The drawing library's own copies in native memory, which it frees without clearing, are out of
/// reach.</summary>
internal static class DrawnText
{
    /// <summary>The longest text, in glyphs, whose arrays are looked for. A seed has fewer than 300.</summary>
    internal const int Longest = 4096;

    /// <summary>How long the clearing waits for the screen to be drawn without the text: after a change on the screen, and
    /// before a sleep, which is not held up for long.</summary>
    private static readonly TimeSpan RedrawWait = TimeSpan.FromSeconds(2);

    private static readonly TimeSpan SleepRedrawWait = TimeSpan.FromMilliseconds(250);

    private static bool _dueNow;
    private static bool _due;
    private static bool _collect;

    /// <summary>Gets or sets the renderer to wait for, what draws one frame, and what to tell when <see cref="ClearSoon"/> has
    /// collected (for the checks: a headless platform names no renderer, and its render loop runs on the thread that
    /// waits).</summary>
    internal static (Compositor Renderer, Action DrawFrame, Action Collected)? ForCheck { get; set; }

    private static Compositor? Renderer => ForCheck?.Renderer ?? Compositor.TryGetDefaultCompositor();

    /// <summary>Clears what the hidden texts have returned as soon as the caller is done, before the next layout can take one of
    /// their arrays for a shorter text, which would keep the end of the hidden one for as long as it shows. Clears again once a
    /// screen that was left has faded out and a frame was drawn without them. With <paramref name="collect"/>, a collection
    /// follows, because the frames drawn before held arrays of their own. Call it after the texts were emptied or their screen
    /// was left.</summary>
    public static void ClearSoon(bool collect = false)
    {
        if (!Dispatcher.UIThread.CheckAccess())
        {
            Dispatcher.UIThread.Post(() => ClearSoon(collect));
            return;
        }

        _collect |= collect;
        if (!_dueNow)
        {
            _dueNow = true;
            Dispatcher.UIThread.Post(ClearNow, DispatcherPriority.Send);
        }

        if (!_due)
        {
            _due = true;
            _ = ClearAfterRedrawAsync();
        }
    }

    private static void ClearNow()
    {
        _dueNow = false;
        Clear();
    }

    private static async Task ClearAfterRedrawAsync()
    {
        try
        {
            await TurnAsync(); // the change that hid the text is laid out by then
            _due = false; // a text hidden from here on asks again
            await Task.WhenAny(FadeLiftTransition.Change, Task.Delay(RedrawWait));
            await TurnAsync(); // the old screen is let go of after its change has ended
            if (Renderer is { } renderer)
            {
                await Task.WhenAny(renderer.RequestCompositionBatchCommitAsync().Rendered, Task.Delay(RedrawWait));
            }

            Clear();
            if (_collect)
            {
                _collect = false;
                ProfileViewModel.ReleaseFreedMemory();
                ForCheck?.Collected();
            }
        }
        catch (Exception ex)
        {
            _due = false;
            Log.WarnOnce("drawn-text", "Clearing the memory of drawn text failed: " + ex.GetType().Name);
        }
    }

    private static DispatcherOperation TurnAsync() => Dispatcher.UIThread.InvokeAsync(static () => { }, DispatcherPriority.Background);

    /// <summary>Does all of it before it returns, for a computer about to sleep. The screen is drawn from here, for at most
    /// <see cref="SleepRedrawWait"/>. Call it on the UI thread.</summary>
    public static void ClearBeforeSleep()
    {
        Clear();
        try
        {
            if (Renderer is { } renderer)
            {
                Task drawn = renderer.RequestCompositionBatchCommitAsync().Rendered;
                var waited = Stopwatch.StartNew();
                while (!drawn.IsCompleted && waited.Elapsed < SleepRedrawWait)
                {
                    // Layout and drawing, and with them everything else that waits at their priority or above: what was
                    // posted plainly, and the rest of a method after its await.
                    Dispatcher.UIThread.RunJobs(DispatcherPriority.Render);
                    ForCheck?.DrawFrame();
                    Thread.Sleep(2);
                }
            }
        }
        finally
        {
            Clear();
            ProfileViewModel.ReleaseFreedMemory();
        }
    }

    /// <summary>Overwrites what the shaping and the drawing of texts keep: the pooled arrays, and the working buffers of the
    /// shaper, which every text reuses from the start and which a longer text therefore overwrites.</summary>
    internal static void Clear()
    {
        using (new TextLayout(new string('0', Longest), Typeface.Default, 12, Brushes.Black))
        {
        }

        Clear<ushort>();    // glyph numbers
        Clear<GlyphInfo>(); // glyph numbers with their places
        Clear<SKRect>();    // the outline of each glyph, which tells most letters apart
        Clear<double>();    // widths up to each character, which do in a font of varying width
        Clear<int>();       // where each character starts
        Clear<char>();
    }

    /// <summary>Clears the arrays that the shared pool of <typeparamref name="T"/> would hand out: each is taken, cleared and
    /// returned, so one in use elsewhere is never touched.</summary>
    private static void Clear<T>()
        where T : unmanaged
    {
        var taken = new List<T[]>();
        for (int length = 16; length <= Longest; length *= 2)
        {
            while (true)
            {
                long before = GC.GetAllocatedBytesForCurrentThread();
                T[] array = ArrayPool<T>.Shared.Rent(length);
                if (GC.GetAllocatedBytesForCurrentThread() != before)
                {
                    break; // the pool had none left and made this one, which is not returned
                }

                Array.Clear(array);
                taken.Add(array);
            }
        }

        foreach (T[] array in taken)
        {
            ArrayPool<T>.Shared.Return(array);
        }
    }
}
