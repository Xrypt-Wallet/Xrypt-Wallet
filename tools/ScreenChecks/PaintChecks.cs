using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Media;
using Avalonia.Threading;
using Xrypt.App.Controls;

namespace Xrypt.ScreenChecks;

/// <summary>Checks what drawing costs. The pixel fields redraw at a steady pace however fast the pointer reports, and
/// a QR code is laid out once instead of on every frame.</summary>
internal static partial class Program
{
    /// <summary>Counts how often it is drawn and draws nothing.</summary>
    private sealed class CountingField : ReactiveField
    {
        public int Renders;

        protected override void Rebuild(Size size)
        {
        }

        public override void Render(DrawingContext context)
        {
            Renders++;
            context.FillRectangle(Brushes.Black, new Rect(Bounds.Size));
        }
    }

    private static void CheckPaintCosts()
    {
        // The gate alone lets about thirty frames through for a thousand requests in one second.
        var gate = new FrameGate(ReactiveField.FrameInterval);
        for (int ms = 0; ms < 1000; ms++)
        {
            gate.Admit(TimeSpan.FromMilliseconds(ms));
        }

        Expect(gate.Admitted is >= 25 and <= 31,
            $"Paint ok: a thousand redraw asks in a second let {gate.Admitted} frames through.",
            $"Paint: a thousand redraw asks in a second let {gate.Admitted} frames through (expected 25 to 31)");

        // In a window, a mouse that reports on each pass of the loop does not redraw the field on each pass.
        var field = new CountingField { Width = 200, Height = 120 };
        var window = new Window { Width = 200, Height = 120, Content = field };
        window.Show();
        Settle();
        int before = field.Renders;
        const int Moves = 300;
        int reported = 0;
        window.PointerMoved += (_, _) => reported++;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        for (int i = 0; i < Moves; i++)
        {
            window.MouseMove(new Point(10 + (i % 150), 20 + (i % 80)));
            Dispatcher.UIThread.RunJobs();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        }

        long elapsed = clock.ElapsedMilliseconds;
        int drawn = field.Renders - before;
        // A clock frame may fall between two pointer frames, so the maximum is a little over one per interval.
        int allowed = (int)(elapsed / (ReactiveField.FrameInterval.TotalMilliseconds * 0.6)) + 3;
        window.Close();
        Expect(reported >= Moves - 2 && drawn >= 1 && drawn <= allowed,
            $"Paint ok: {Moves} pointer moves in {elapsed} ms redrew the field {drawn} times (at most {allowed}).",
            $"Paint: {reported} of {Moves} pointer moves arrived (expected all), in {elapsed} ms the field was redrawn {drawn} times (it should be at least 1 and at most {allowed})");

        CheckQrIsLaidOutOnce();
    }

    /// <summary>Checks that the QR shape is built when the text or the size changes, and is otherwise drawn as it is.</summary>
    private static void CheckQrIsLaidOutOnce()
    {
        var qr = new QrCodeView { Text = "monero:" + SampleAddress('4', 3), Width = 188, Height = 188 };
        var window = new Window { Width = 400, Height = 300, Content = qr };
        window.Show();
        Settle();
        for (int i = 0; i < 5; i++)
        {
            qr.InvalidateVisual();
            Pump(60);
        }

        int first = qr.GeometryBuilds;

        qr.Text = "monero:" + SampleAddress('4', 4);
        Pump(120);
        int afterText = qr.GeometryBuilds;
        for (int i = 0; i < 3; i++)
        {
            qr.InvalidateVisual();
            Pump(60);
        }

        int stillText = qr.GeometryBuilds;

        qr.Width = 150;
        qr.Height = 150;
        Pump(120);
        int afterSize = qr.GeometryBuilds;
        window.Close();

        Expect(first == 1 && afterText == 2 && stillText == 2 && afterSize == 3,
            "QR ok: the code is laid out once, again for new text and again for a new size, and never in between.",
            $"QR: builds after five redraws={first} (expected 1), after new text={afterText} (2), after redraws={stillText} (2), after resize={afterSize} (3)");
    }
}
