using System.Diagnostics;

namespace Xrypt.Engine.Logging;

/// <summary>
/// Supplies timestamps for waits (the refresh schedule, the idle lock) that changing the system clock cannot
/// stretch. It reads <see cref="Stopwatch"/>, which is QPC on Windows, CLOCK_MONOTONIC on Linux and
/// mach_absolute_time on macOS. The last two stop while the computer sleeps, so the idle lock also consults the
/// wall clock through <see cref="ElapsedSince"/>.
/// </summary>
public static class SteadyClock
{
    /// <summary>Returns the current timestamp.</summary>
    public static long Now() => Stopwatch.GetTimestamp();

    /// <summary>Returns the time between two timestamps taken with <see cref="Now"/>.</summary>
    public static TimeSpan Elapsed(long start, long end) => Stopwatch.GetElapsedTime(start, end);

    /// <summary>Converts <paramref name="milliseconds"/> to timestamp units that can be added to a timestamp.</summary>
    public static long DelayTicks(int milliseconds) => milliseconds * Stopwatch.Frequency / 1000;

    /// <summary>Returns true when <paramref name="now"/> is at or past <paramref name="deadline"/>.</summary>
    public static bool IsDue(long deadline, long now) => now >= deadline;

    /// <summary>
    /// Returns the longer of the monotonic and the wall-clock time since a start point. The monotonic reading
    /// cannot be shortened by setting the clock back; the wall-clock reading (floored at zero by the comparison)
    /// keeps counting through sleep on Linux and macOS. A wait timed this way never runs past its length.
    /// </summary>
    public static TimeSpan ElapsedSince(long start, DateTime startUtc, long now, DateTime nowUtc)
    {
        TimeSpan monotonic = Elapsed(start, now);
        TimeSpan wall = nowUtc - startUtc;
        return wall > monotonic ? wall : monotonic;
    }
}
