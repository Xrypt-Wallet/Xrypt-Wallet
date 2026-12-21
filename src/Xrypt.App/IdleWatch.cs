using Xrypt.Engine.Logging;

namespace Xrypt.App;

/// <summary>
/// The decision of the idle lock: since when nothing has been typed or clicked, and whether the idle time is over. The
/// lock of an open wallet asks it, and so does the closing of Settings and of the first-vault screen opened from the
/// lock screen. It holds no clock of its own. The monotonic timestamp (<see cref="SteadyClock.Now"/>) and the wall
/// clock are arguments, so every case can be tested without waiting, and the longer of the two spans counts
/// (<see cref="SteadyClock.ElapsedSince"/>).
/// </summary>
internal sealed class IdleWatch
{
    /// <summary>How long before the idle lock the countdown is shown.</summary>
    internal static readonly TimeSpan Countdown = TimeSpan.FromSeconds(30);

    private long _since;
    private DateTime _sinceUtc;

    public IdleWatch(long now, DateTime nowUtc) => Restart(now, nowUtc);

    /// <summary>Starts the idle time again, whatever it had reached.</summary>
    public void Restart(long now, DateTime nowUtc)
    {
        _since = now;
        _sinceUtc = nowUtc;
    }

    /// <summary>Starts the idle time again on input, unless its <paramref name="minutes"/> are already over. The caller
    /// looks only every few seconds, so without this the first move of the mouse after a sleep would erase the time
    /// asleep before anyone saw that it was too long. While <paramref name="busy"/> nothing closes, so input counts then:
    /// otherwise the screen would close in front of its user as soon as the work ends.</summary>
    public void Input(int minutes, bool busy, long now, DateTime nowUtc)
    {
        if (!IsDue(minutes, busy, now, nowUtc))
        {
            Restart(now, nowUtc);
        }
    }

    /// <summary>Returns the time left before <paramref name="minutes"/> minutes without input are over, zero or less
    /// once they are.</summary>
    public TimeSpan Remaining(int minutes, long now, DateTime nowUtc) =>
        TimeSpan.FromMinutes(minutes) - SteadyClock.ElapsedSince(_since, _sinceUtc, now, nowUtc);

    /// <summary>Returns whether to lock or close now: the idle lock is on (0 minutes is off), nothing on screen is
    /// busy, and the minutes are over.</summary>
    public bool IsDue(int minutes, bool busy, long now, DateTime nowUtc) =>
        minutes > 0 && !busy && Remaining(minutes, now, nowUtc) <= TimeSpan.Zero;

    /// <summary>Returns whether the countdown shows: the idle lock is on and no more than <see cref="Countdown"/> is
    /// left.</summary>
    public bool IsCountingDown(int minutes, long now, DateTime nowUtc) =>
        minutes > 0 && Remaining(minutes, now, nowUtc) <= Countdown;
}
