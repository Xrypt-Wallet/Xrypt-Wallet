using Avalonia.Threading;

namespace Xrypt.App.Controls;

/// <summary>The guard Send now uses (WalletViewModel.ConfirmHoldTime), for any button that appears because of
/// an outside event. For a moment after it appears it ignores clicks, so a click meant for whatever was under
/// the pointer, or one timed by another program that just brought the window forward, cannot land on it. <see
/// cref="Held"/> is true during that moment, by the clock, so a command can rely on it. Bind the IsEnabled of
/// the button to its inverse (refreshed by a timer when the moment ends) and check it in the command as well,
/// because Enter or an access key would bypass the binding.</summary>
internal sealed class ClickHold
{
    private readonly Action _changed;
    private readonly Func<long> _now;
    private DispatcherTimer? _timer;
    private long _until;

    /// <param name="changed">Notified when <see cref="Held"/> starts or ends, to raise the bound
    /// property.</param> <param name="now">Milliseconds from a steady clock (Environment.TickCount64 by
    /// default).</param>
    public ClickHold(Action changed, Func<long>? now = null)
    {
        _changed = changed;
        _now = now ?? (() => Environment.TickCount64);
        _until = long.MinValue;
    }

    public bool Held => _now() < _until;

    /// <summary>Starts holding from now, or again if already holding.</summary>
    public void Start()
    {
        _timer?.Stop();
        _until = _now() + (long)ViewModels.WalletViewModel.ConfirmHoldTime.TotalMilliseconds;
        _changed();
        _timer = new DispatcherTimer { Interval = ViewModels.WalletViewModel.ConfirmHoldTime };
        _timer.Tick += (_, _) => Elapsed();
        _timer.Start();
    }

    /// <summary>Handles the tick of the release timer (internal so a check can drive it with a lagging
    /// clock).</summary>
    internal void Elapsed()
    {
        // The timer keeps its own time while Environment.TickCount64 moves in steps (about 15.6 ms on
        // Windows), so it can fire while Held still reads true. Ending here would leave the button
        // disabled for good, since nothing would read Held again, so the rest of the hold is waited
        // out instead.
        long left = _until - _now();
        if (left > 0)
        {
            if (_timer is not null)
            {
                _timer.Interval = TimeSpan.FromMilliseconds(left + 20);
            }

            return;
        }

        _timer?.Stop();
        _changed();
    }
}
