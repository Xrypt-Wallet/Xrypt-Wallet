using System.Diagnostics;
using Xunit;

namespace Xrypt.App.Tests;

/// <summary>Covers the decision of the idle lock: off, the limit, a busy screen, a wall clock set back or forwards, and
/// a sleep the monotonic clock did not count. Every time is given to it, so nothing here waits.</summary>
public sealed class IdleWatchTests
{
    private const long Start = 1_000_000;
    private static readonly DateTime Noon = new(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly TimeSpan FiveMinutes = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan OneMillisecond = TimeSpan.FromMilliseconds(1);
    private static readonly TimeSpan OneTick = TimeSpan.FromTicks(1);

    private static IdleWatch Watch() => new(Start, Noon);

    /// <summary>The monotonic timestamp <paramref name="after"/> the start.</summary>
    private static long Mono(TimeSpan after) => Start + (long)(after.TotalSeconds * Stopwatch.Frequency);

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void ZeroMinutesIsOff(int minutes)
    {
        TimeSpan day = TimeSpan.FromDays(1);
        Assert.False(Watch().IsDue(minutes, busy: false, Mono(day), Noon + day));
        Assert.False(Watch().IsCountingDown(minutes, Mono(day), Noon + day));
    }

    [Fact]
    public void DueExactlyAtTheLimitAndNotBefore()
    {
        IdleWatch idle = Watch();
        TimeSpan before = FiveMinutes - OneMillisecond;
        Assert.False(idle.IsDue(5, busy: false, Mono(before), Noon + before));
        Assert.True(idle.IsDue(5, busy: false, Mono(FiveMinutes), Noon + FiveMinutes));
        Assert.Equal(TimeSpan.Zero, idle.Remaining(5, Mono(FiveMinutes), Noon + FiveMinutes));
        Assert.True(idle.IsDue(5, busy: false, Mono(FiveMinutes + OneMillisecond), Noon + FiveMinutes + OneMillisecond));
    }

    [Fact]
    public void EitherClockAloneReachesTheLimit()
    {
        IdleWatch idle = Watch();
        Assert.True(idle.IsDue(5, busy: false, Mono(FiveMinutes), Noon));
        Assert.False(idle.IsDue(5, busy: false, Mono(FiveMinutes - OneMillisecond), Noon));
        Assert.True(idle.IsDue(5, busy: false, Start, Noon + FiveMinutes));
        Assert.False(idle.IsDue(5, busy: false, Start, Noon + FiveMinutes - OneTick));
    }

    [Fact]
    public void ABusyScreenWaitsAndTheIdleTimeKeepsRunning()
    {
        IdleWatch idle = Watch();
        TimeSpan ten = TimeSpan.FromMinutes(10);
        Assert.False(idle.IsDue(5, busy: true, Mono(ten), Noon + ten));
        Assert.True(idle.IsDue(5, busy: false, Mono(ten), Noon + ten)); // due as soon as the work is over
    }

    [Fact]
    public void InputStartsTheIdleTimeAgain()
    {
        IdleWatch idle = Watch();
        TimeSpan four = TimeSpan.FromMinutes(4);
        idle.Input(5, busy: false, Mono(four), Noon + four);
        TimeSpan eight = TimeSpan.FromMinutes(8);
        Assert.False(idle.IsDue(5, busy: false, Mono(eight), Noon + eight));
        TimeSpan nine = TimeSpan.FromMinutes(9);
        Assert.True(idle.IsDue(5, busy: false, Mono(nine), Noon + nine));
    }

    /// <summary>The first input after a sleep comes before the next look at the clock, and must not hide that the time was
    /// over.</summary>
    [Fact]
    public void InputAfterTheTimeIsOverDoesNotPostponeTheLock()
    {
        IdleWatch idle = Watch();
        long awake = Mono(TimeSpan.FromSeconds(2)); // the monotonic clock stood still during the sleep
        idle.Input(5, busy: false, awake, Noon.AddHours(1));
        Assert.True(idle.IsDue(5, busy: false, awake, Noon.AddHours(1)));

        idle = Watch();
        idle.Input(5, busy: false, Mono(FiveMinutes), Noon + FiveMinutes);
        Assert.True(idle.IsDue(5, busy: false, Mono(FiveMinutes), Noon + FiveMinutes));
    }

    /// <summary>A download may outlast the idle time. Someone who came back during it is not idle when it ends.</summary>
    [Fact]
    public void InputWhileBusyCountsAfterTheTimeIsOver()
    {
        IdleWatch idle = Watch();
        TimeSpan ten = TimeSpan.FromMinutes(10);
        idle.Input(5, busy: true, Mono(ten), Noon + ten);
        Assert.False(idle.IsDue(5, busy: false, Mono(ten), Noon + ten));
    }

    [Fact]
    public void InputWhileTheLockIsOffCountsWhenItIsTurnedOn()
    {
        IdleWatch idle = Watch();
        TimeSpan hour = TimeSpan.FromHours(1);
        idle.Input(0, busy: false, Mono(hour), Noon + hour);
        Assert.False(idle.IsDue(5, busy: false, Mono(hour), Noon + hour));
    }

    [Fact]
    public void AClockSetBackDoesNotPostponeTheLock()
    {
        IdleWatch idle = Watch();
        DateTime setBack = Noon.AddHours(-1);
        TimeSpan four = TimeSpan.FromMinutes(4);
        Assert.Equal(TimeSpan.FromMinutes(1), idle.Remaining(5, Mono(four), setBack));
        Assert.True(idle.IsDue(5, busy: false, Mono(FiveMinutes), setBack));
    }

    /// <summary>A clock set forwards cannot be told from a sleep, so it counts as time passed: the lock comes early,
    /// never late.</summary>
    [Fact]
    public void AClockSetForwardsBringsTheLockSooner()
    {
        IdleWatch idle = Watch();
        TimeSpan second = TimeSpan.FromSeconds(1);
        Assert.Equal(TimeSpan.FromMinutes(3), idle.Remaining(5, Mono(second), Noon.AddMinutes(2)));
        Assert.True(idle.IsDue(5, busy: false, Mono(second), Noon.AddHours(2)));
    }

    [Fact]
    public void ASleepTheMonotonicClockMissedStillCounts()
    {
        // Linux and macOS stop the monotonic clock while the computer sleeps: three minutes awake, then asleep.
        IdleWatch idle = Watch();
        long asleep = Mono(TimeSpan.FromMinutes(3));
        Assert.Equal(TimeSpan.FromMinutes(1), idle.Remaining(5, asleep, Noon.AddMinutes(4)));
        Assert.False(idle.IsDue(5, busy: false, asleep, Noon.AddMinutes(4)));
        Assert.True(idle.IsDue(5, busy: false, asleep, Noon.AddMinutes(6)));
    }

    [Fact]
    public void TheCountdownShowsInTheLastThirtySeconds()
    {
        IdleWatch idle = Watch();
        TimeSpan start = FiveMinutes - IdleWatch.Countdown;
        Assert.Equal(TimeSpan.FromSeconds(30), IdleWatch.Countdown);
        Assert.False(idle.IsCountingDown(5, Start, Noon + start - OneTick));
        Assert.True(idle.IsCountingDown(5, Start, Noon + start));
        Assert.True(idle.IsCountingDown(5, Start, Noon + FiveMinutes));
    }
}
