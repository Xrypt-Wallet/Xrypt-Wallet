using Xrypt.Engine.Logging;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that refresh deadlines and the idle lock run on a clock that changing the system time cannot move, and
/// that the idle lock also counts wall-clock time, which keeps running through sleep where the monotonic clock of
/// Linux and macOS stops.
/// </summary>
public sealed class MonotonicScheduleTests
{
    private const long Start = 1_000_000;

    /// <summary>Asserts equality within a microsecond, since timestamps convert to time through the timer frequency.</summary>
    private static void AssertAbout(TimeSpan expected, TimeSpan actual) =>
        Assert.True(Math.Abs((expected - actual).Ticks) <= 10, $"expected {expected}, got {actual}");

    [Fact]
    public void DeadlineBecomesDueOnlyWhenReached()
    {
        long deadline = Start + SteadyClock.DelayTicks(5_000);

        Assert.False(SteadyClock.IsDue(deadline, Start));
        Assert.False(SteadyClock.IsDue(deadline, deadline - 1));
        Assert.True(SteadyClock.IsDue(deadline, deadline));
        AssertAbout(TimeSpan.FromSeconds(5), SteadyClock.Elapsed(Start, deadline));
    }

    [Fact]
    public void TenMinuteWaitHasNineLeftAfterOne()
    {
        long minuteLater = Start + SteadyClock.DelayTicks(60_000);

        AssertAbout(TimeSpan.FromMinutes(9), TimeSpan.FromMinutes(10) - SteadyClock.Elapsed(Start, minuteLater));
    }

    [Fact]
    public void ClockSetBackKeepsElapsedTime()
    {
        var noon = new DateTime(2030, 3, 14, 12, 0, 0, DateTimeKind.Utc);
        long minuteLater = Start + SteadyClock.DelayTicks(60_000);

        // One minute passes while the system clock is moved back an hour.
        AssertAbout(TimeSpan.FromMinutes(1), SteadyClock.ElapsedSince(Start, noon, minuteLater, noon.AddHours(-1).AddMinutes(1)));
    }

    [Fact]
    public void SleepUnseenByMonotonicClockStillCounts()
    {
        var noon = new DateTime(2030, 3, 14, 12, 0, 0, DateTimeKind.Utc);
        long tenSecondsLater = Start + SteadyClock.DelayTicks(10_000);

        // The computer sleeps for an hour, of which the monotonic clock records ten seconds.
        Assert.Equal(TimeSpan.FromHours(1), SteadyClock.ElapsedSince(Start, noon, tenSecondsLater, noon.AddHours(1)));
    }

    [Fact]
    public void TimestampsNeverGoBackward()
    {
        long a = SteadyClock.Now();
        long b = SteadyClock.Now();

        Assert.True(b >= a);
        Assert.True(SteadyClock.Elapsed(a, b) >= TimeSpan.Zero);
    }
}
