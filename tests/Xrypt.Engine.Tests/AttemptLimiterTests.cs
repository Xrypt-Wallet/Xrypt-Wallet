using System.Text.Json.Nodes;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks the attempt limiter. Wrong passwords are counted before the check, slowed down and refused at once when
/// repeated, and a destroy becomes due only from a failed attempt. A fake clock replaces the wall clock throughout.</summary>
public class AttemptLimiterTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrtguard_").FullName;
    private readonly FakeClock _clock = new();

    private string StatePath => Path.Combine(_dir, "attempts.json");

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    private sealed class FakeClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2030, 3, 14, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;

        private long _ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _ticks;

        public void Advance(TimeSpan by)
        {
            Now += by;
            _ticks += Math.Max(0, by.Ticks);
        }
    }

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private AttemptLimiter CreateLimiter() => new(StatePath, _clock);

    private static JsonObject ReadState(string path) => JsonNode.Parse(File.ReadAllText(path))!.AsObject();

    /// <summary>Makes one wrong attempt through the limiter and returns false when it was refused before any check.</summary>
    private static bool TryWrongOnce(AttemptLimiter guard, string password)
    {
        using PinnedSecret pw = Pw(password);
        GuardResult begun = guard.Begin(pw);
        if (begun.Attempt is null)
        {
            return false;
        }

        begun.Attempt.Failed();
        return true;
    }

    [Theory]
    [InlineData(Slowdown.Standard, new[] { 0, 0, 0, 5, 10, 20, 40, 80, 160, 320, 640, 900, 900, 900 })]
    [InlineData(Slowdown.Strict, new[] { 0, 0, 30, 60, 120, 240, 480, 960, 1920, 3600, 3600, 3600 })]
    [InlineData(Slowdown.Off, new[] { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 })]
    public void WaitAfterEachFailureFollowsPreset(Slowdown slowdown, int[] secondsAfter)
    {
        for (int failures = 0; failures < secondsAfter.Length; failures++)
        {
            Assert.Equal(TimeSpan.FromSeconds(secondsAfter[failures]), AttemptLimiter.Delay(slowdown, failures));
        }

        Assert.Equal(slowdown == Slowdown.Off ? TimeSpan.Zero : slowdown == Slowdown.Standard ? TimeSpan.FromMinutes(15) : TimeSpan.FromHours(1),
            AttemptLimiter.Delay(slowdown, 10_000));

        // The same table step by step: each wrong password, then the wait the limiter demands, then the next.
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(slowdown, 0);
        for (int failures = 1; failures < secondsAfter.Length && AttemptLimiter.Delay(slowdown, failures - 1) < AttemptLimiter.DecayStep; failures++)
        {
            Assert.True(TryWrongOnce(guard, "wrong-" + failures));
            TimeSpan wait = TimeSpan.FromSeconds(secondsAfter[failures]);
            Assert.Equal(wait, guard.WaitRemaining());
            if (wait > TimeSpan.Zero)
            {
                using PinnedSecret early = Pw("too-soon");
                GuardResult refused = guard.Begin(early);
                Assert.Equal(GuardKind.Wait, refused.Kind);
                Assert.Equal(wait, refused.Wait);
                Assert.Equal(failures, guard.Failures); // a refusal during the wait is not counted
                _clock.Advance(wait - TimeSpan.FromSeconds(1));
                Assert.Equal(TimeSpan.FromSeconds(1), guard.WaitRemaining());
                _clock.Advance(TimeSpan.FromSeconds(1));
            }

            Assert.Equal(TimeSpan.Zero, guard.WaitRemaining());
        }
    }

    [Fact]
    public void DefaultsAreStandardWithNoFailuresAndNoFile()
    {
        var guard = CreateLimiter();
        Assert.Equal(Slowdown.Standard, guard.Slowdown);
        Assert.Equal(0, guard.DestroyAfter);
        Assert.False(guard.DestroyPending);
        Assert.Equal(0, guard.Failures);
        Assert.Null(guard.TriesLeft());
        Assert.Equal(TimeSpan.Zero, guard.WaitRemaining());
        Assert.False(File.Exists(StatePath)); // nothing is written until something happens
    }

    [Fact]
    public void CountIsWrittenBeforeCheckAndSurvivesKill()
    {
        var guard = CreateLimiter();
        using PinnedSecret pw = Pw("typed-then-killed");
        GuardResult begun = guard.Begin(pw);
        Assert.Equal(GuardKind.Proceed, begun.Kind);

        // A kill here, between Begin and the outcome (during the Argon2 work), finds the try already on disk.
        JsonObject state = ReadState(StatePath);
        Assert.Equal(1, (int)state["failures"]!);
        Assert.NotNull(state["lastFailureUtc"]);

        var afterRestart = CreateLimiter();
        Assert.Equal(1, afterRestart.Failures);

        // Three killed attempts use up the free tries, so the first wait applies.
        for (int i = 0; i < 2; i++)
        {
            using PinnedSecret again = Pw("killed-" + i);
            Assert.Equal(GuardKind.Proceed, afterRestart.Begin(again).Kind);
        }

        Assert.Equal(TimeSpan.FromSeconds(5), CreateLimiter().WaitRemaining());
    }

    [Fact]
    public void RightPasswordNeitherResetsNorRaisesCount()
    {
        var guard = CreateLimiter();
        for (int i = 0; i < 4; i++)
        {
            Assert.True(TryWrongOnce(guard, "wrong-" + i));
            _clock.Advance(TimeSpan.FromSeconds(5));
        }

        _clock.Advance(TimeSpan.FromSeconds(5)); // the wait after the fourth has passed
        string lastBefore = (string)ReadState(StatePath)["lastFailureUtc"]!;
        using PinnedSecret right = Pw("right-password");
        PasswordCheck check = guard.Check(right, _ => true);
        Assert.Equal(CheckVerdict.Right, check.Verdict);
        Assert.Equal(4, guard.Failures); // a decoy password cannot clear the count
        Assert.Equal(TimeSpan.Zero, guard.WaitRemaining()); // and a success starts no wait
        JsonObject state = ReadState(StatePath);
        Assert.Equal(4, (int)state["failures"]!);
        Assert.Equal(lastBefore, (string)state["lastFailureUtc"]!);
        Assert.Equal(4, CreateLimiter().Failures);
    }

    [Fact]
    public void ClockSetBackRestartsWaitFromNow()
    {
        var guard = CreateLimiter();
        for (int i = 0; i < 4; i++)
        {
            Assert.True(TryWrongOnce(guard, "wrong-" + i));
            _clock.Advance(TimeSpan.FromSeconds(10));
        }

        _clock.Advance(TimeSpan.FromSeconds(-10)); // returns to the moment of the fourth failure
        Assert.Equal(TimeSpan.FromSeconds(10), guard.WaitRemaining());

        _clock.Advance(TimeSpan.FromHours(-3)); // the system clock is set back
        Assert.Equal(TimeSpan.FromSeconds(10), guard.WaitRemaining()); // the full wait, starting now
        _clock.Advance(TimeSpan.FromSeconds(4));
        Assert.Equal(TimeSpan.FromSeconds(6), guard.WaitRemaining());
        Assert.Equal(TimeSpan.FromSeconds(6), CreateLimiter().WaitRemaining()); // the restart was also written
        _clock.Advance(TimeSpan.FromSeconds(6));
        Assert.Equal(TimeSpan.Zero, guard.WaitRemaining());
    }

    /// <summary>A pending change that cannot be read is dropped, and the rest of the file counts.</summary>
    [Theory]
    [InlineData("{\"slowdown\":\"off\",\"slowdown\":\"off\"}")]
    [InlineData("{\"\\ud800\":1}")]
    public void AnUnreadablePendingChangeIsDropped(string pending)
    {
        File.WriteAllText(StatePath, "{\"v\":1,\"failures\":1,\"lastFailureUtc\":null,\"slowdown\":\"standard\",\"destroyAfter\":0,\"destroyPending\":false,\"pending\":" + pending + "}");
        var guard = CreateLimiter();
        Assert.Equal(1, guard.Failures);
        Assert.Equal(Slowdown.Standard, guard.Slowdown);
    }

    [Theory]
    [InlineData("not json at all")]
    [InlineData("")]
    [InlineData("{\"v\":1,\"v\":1,\"failures\":0}")] // a name twice
    [InlineData("{\"v\":1,\"failures\":0,\"lastFailureUtc\":null,\"slowdown\":\"\\ud800\",\"destroyAfter\":0,\"destroyPending\":false}")] // no valid text
    [InlineData("{\"v\":1,\"failures\":0,\"lastFailureUtc\":\"\\ud800\",\"slowdown\":\"standard\",\"destroyAfter\":0,\"showTriesLeft\":true,\"destroyPending\":false}")]
    [InlineData("{\"v\":2,\"failures\":0,\"lastFailureUtc\":null,\"slowdown\":\"standard\",\"destroyAfter\":0,\"showTriesLeft\":true,\"destroyPending\":false}")]
    [InlineData("{\"v\":1,\"failures\":-4,\"lastFailureUtc\":null,\"slowdown\":\"standard\",\"destroyAfter\":0,\"showTriesLeft\":true,\"destroyPending\":false}")]
    [InlineData("{\"v\":1,\"failures\":0,\"lastFailureUtc\":\"yesterday\",\"slowdown\":\"standard\",\"destroyAfter\":0,\"showTriesLeft\":true,\"destroyPending\":false}")]
    [InlineData("{\"v\":1,\"failures\":0,\"lastFailureUtc\":null,\"slowdown\":\"none\",\"destroyAfter\":0,\"showTriesLeft\":true,\"destroyPending\":false}")]
    [InlineData("{\"v\":1,\"failures\":0,\"lastFailureUtc\":null,\"slowdown\":\"off\",\"destroyAfter\":3,\"showTriesLeft\":true,\"destroyPending\":false}")]
    [InlineData("{\"v\":1,\"failures\":0,\"slowdown\":\"off\",\"destroyAfter\":0,\"showTriesLeft\":true,\"destroyPending\":false}")]
    public void DamagedFileCountsFreeTriesAsUsed(string content)
    {
        File.WriteAllText(StatePath, content);
        var guard = CreateLimiter();
        Assert.Equal(Slowdown.Standard, guard.Slowdown);
        Assert.Equal(AttemptLimiter.FreeTries(Slowdown.Standard), guard.Failures);
        Assert.Equal(TimeSpan.FromSeconds(5), guard.WaitRemaining()); // the first wait is in force
        Assert.Equal(0, guard.DestroyAfter);

        JsonObject rewritten = ReadState(StatePath);
        Assert.Equal(1, (int)rewritten["v"]!);
        Assert.Equal(3, (int)rewritten["failures"]!);
        Assert.Equal("standard", (string)rewritten["slowdown"]!);
    }

    [Fact]
    public void FileWithExtraTriesLeftKeyStillReads()
    {
        File.WriteAllText(StatePath, "{\"v\":1,\"failures\":2,\"lastFailureUtc\":null,\"slowdown\":\"strict\",\"destroyAfter\":15,\"showTriesLeft\":false,\"destroyPending\":false}");
        var guard = CreateLimiter();
        Assert.Equal((Slowdown.Strict, 15, 2), (guard.Slowdown, guard.DestroyAfter, guard.Failures));
        Assert.Null(guard.Pending);
    }

    [Fact]
    public void DamagedFileKeepsReadableDestroySettingAndPendingDestroy()
    {
        File.WriteAllText(StatePath, "{\"v\":1,\"failures\":\"many\",\"destroyAfter\":20,\"destroyPending\":true}");
        var guard = CreateLimiter();
        Assert.Equal(20, guard.DestroyAfter);
        Assert.True(guard.DestroyPending);
        Assert.Equal(3, guard.Failures);
    }

    [Fact]
    public void ValidFileReadsBackAsWritten()
    {
        var guard = CreateLimiter();
        guard.Configure(Slowdown.Strict, 25);
        Assert.True(TryWrongOnce(guard, "wrong"));

        var again = CreateLimiter();
        Assert.Equal(Slowdown.Strict, again.Slowdown);
        Assert.Equal(25, again.DestroyAfter);
        Assert.Equal(1, again.Failures);
        Assert.Equal(24, again.TriesLeft());

        JsonObject state = ReadState(StatePath);
        Assert.Equal(new[] { "v", "failures", "lastFailureUtc", "slowdown", "destroyAfter", "destroyPending", "pending" }, state.Select(kv => kv.Key));
        Assert.Null(state["pending"]);
    }

    [Fact]
    public void RepeatedWrongPasswordCountsOnceAndSkipsCheck()
    {
        // Only a session guard remembers refused passwords; the lock screen's guard keeps nothing of them (M1-01).
        var guard = CreateLimiter().CreateSessionGuard();
        int checks = 0;
        bool Verify(PinnedSecret _)
        {
            checks++; // represents the Argon2 work
            return false;
        }

        using (PinnedSecret first = Pw("the-old-password"))
        {
            Assert.Equal(CheckVerdict.Wrong, guard.Check(first, Verify).Verdict);
        }

        for (int i = 0; i < 5; i++)
        {
            using PinnedSecret same = Pw("the-old-password");
            Assert.Equal(GuardKind.KnownWrong, guard.Begin(same).Kind);
            Assert.Equal(CheckVerdict.Wrong, guard.Check(same, Verify).Verdict);
        }

        Assert.Equal(1, checks);
        Assert.Equal(1, guard.Failures);

        // The refusal is forgotten when the vault may have changed (a restore, a lock) and after a right password.
        guard.ForgetRefused();
        using (PinnedSecret same = Pw("the-old-password"))
        {
            Assert.Equal(CheckVerdict.Wrong, guard.Check(same, Verify).Verdict);
        }

        Assert.Equal(2, checks);
        using (PinnedSecret right = Pw("right"))
        {
            Assert.True(guard.Check(right, _ => true).IsRight);
        }

        using (PinnedSecret same = Pw("the-old-password"))
        {
            Assert.Equal(GuardKind.Proceed, guard.Begin(same).Kind);
        }
    }

    [Fact]
    public void RefusedPasswordListIsCapped()
    {
        var app = CreateLimiter();
        app.ConfigureNowForTesting(Slowdown.Off, 0);
        AttemptLimiter guard = app.CreateSessionGuard(); // only a session guard remembers refused passwords (M1-01)
        for (int i = 0; i <= AttemptLimiter.RefusedCap; i++)
        {
            Assert.True(TryWrongOnce(guard, "wrong-" + i));
        }

        Assert.True(TryWrongOnce(guard, "wrong-0"));  // the oldest was dropped to make room
        Assert.False(TryWrongOnce(guard, "wrong-" + AttemptLimiter.RefusedCap)); // the newest is still remembered
    }

    [Fact]
    public async Task VerificationFailuresAreCountedOnceDerivationStarts()
    {
        var guard = CreateLimiter();
        using PinnedSecret pw = Pw("test-password");
        Assert.Throws<InvalidDataException>(() => guard.Check(pw, _ => throw new InvalidDataException()));
        Assert.Equal(0, guard.Failures);

        static bool Derive(PinnedSecret password, Exception error)
        {
            using var key = VaultCipher.DeriveKey(password, new byte[VaultCipher.SaltSizeBytes], new(19_456, 2, 1));
            throw error;
        }

        Assert.Throws<InvalidDataException>(() => guard.Check(pw, secret => Derive(secret, new InvalidDataException())));
        await Assert.ThrowsAsync<IOException>(() => guard.CheckAsync(pw, secret => Task.Run(() => Derive(secret, new IOException()))));
        Assert.Equal(2, guard.Failures);
        Assert.Throws<IOException>(() => guard.Check(pw, _ => throw new IOException()));
        Assert.Equal(2, CreateLimiter().Failures);
        Assert.Throws<InsufficientMemoryException>(() => guard.Check(pw, _ => throw new InsufficientMemoryException()));
        Assert.Equal(3, guard.Failures);
    }

    [Fact]
    public void PreReadFailureNeitherCountsNorDelays()
    {
        var guard = CreateLimiter();
        Assert.True(TryWrongOnce(guard, "wrong-1"));
        Assert.True(TryWrongOnce(guard, "wrong-2"));
        string before = File.ReadAllText(StatePath);

        for (int i = 0; i < 5; i++)
        {
            using PinnedSecret pw = Pw("locked-file-" + i);
            Assert.Throws<IOException>(() => guard.Check(pw, _ => throw new IOException("The vault file is locked by another program.")));
        }

        Assert.Equal(2, guard.Failures);
        Assert.Equal(TimeSpan.Zero, guard.WaitRemaining());
        Assert.Equal(before, File.ReadAllText(StatePath));

        // The password is not remembered as wrong either, since it may be the right one.
        using PinnedSecret retry = Pw("locked-file-0");
        Assert.True(guard.Check(retry, _ => true).IsRight);
    }

    [Fact]
    public void UnwritableCountRefusesTheCheck()
    {
        var guard = new AttemptLimiter(Path.Combine(_dir, "no-such-folder", "attempts.json"), _clock);
        using PinnedSecret pw = Pw("anything");
        bool checkedIt = false;
        Assert.ThrowsAny<IOException>(() => guard.Check(pw, _ => checkedIt = true));
        Assert.False(checkedIt);
        Assert.Equal(0, guard.Failures);
    }

    [Fact]
    public void ParallelAttemptsAreAllCounted()
    {
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(Slowdown.Off, 0);
        Parallel.For(0, 48, i => Assert.True(TryWrongOnce(guard, "parallel-" + i)));
        Assert.Equal(48, guard.Failures);
        Assert.Equal(48, (int)ReadState(StatePath)["failures"]!);
    }

    [Fact]
    public void ParallelAttemptsGetOnlyFreeTries()
    {
        var guard = CreateLimiter(); // Standard allows 3 free tries
        int proceeded = 0;
        var attempts = new System.Collections.Concurrent.ConcurrentBag<UnlockAttempt>();
        Parallel.For(0, 32, i =>
        {
            using PinnedSecret pw = Pw("racing-" + i);
            GuardResult begun = guard.Begin(pw);
            if (begun.Attempt is { } attempt)
            {
                Interlocked.Increment(ref proceeded);
                attempts.Add(attempt);
            }
            else
            {
                Assert.Equal(GuardKind.Wait, begun.Kind);
            }
        });

        Assert.Equal(3, proceeded);
        foreach (UnlockAttempt attempt in attempts)
        {
            Assert.Equal(FailOutcome.Wrong, attempt.Failed());
        }

        Assert.Equal(3, guard.Failures);
    }

    [Fact]
    public void DestroyIsDueOnlyFromFailedAttemptAtCount()
    {
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(Slowdown.Off, 5);
        for (int i = 1; i <= 4; i++)
        {
            using PinnedSecret pw = Pw("wrong-" + i);
            Assert.Equal(CheckVerdict.Wrong, guard.Check(pw, _ => false).Verdict);
            Assert.Equal(5 - i, guard.TriesLeft());
        }

        // A kill during the check brings the count to 5, and a count alone triggers nothing, at startup or later.
        using (PinnedSecret killed = Pw("killed"))
        {
            Assert.Equal(GuardKind.Proceed, guard.Begin(killed).Kind);
        }

        var restarted = CreateLimiter();
        Assert.Equal(5, restarted.Failures);
        Assert.False(restarted.DestroyPending);
        Assert.Equal(1, restarted.TriesLeft()); // the next wrong password destroys

        // Neither an error nor a right password is a failure.
        using (PinnedSecret error = Pw("error"))
        {
            Assert.Throws<IOException>(() => restarted.Check(error, _ => throw new IOException()));
        }

        using (PinnedSecret wrong = Pw("wrong-at-the-count"))
        {
            Assert.Equal(CheckVerdict.DestroyDue, restarted.Check(wrong, _ => false).Verdict);
        }

        var thirdRun = CreateLimiter();
        using (PinnedSecret right = Pw("right"))
        {
            Assert.Equal(CheckVerdict.Right, thirdRun.Check(right, _ => true).Verdict);
        }

        Assert.Equal(6, thirdRun.Failures); // a right password undoes only its own try
    }

    /// <summary>The wrong passwords from before stay counted for the waits, and none of them counts toward a destroy that was
    /// turned on after them. The next typo would otherwise destroy the vault.</summary>
    [Fact]
    public void DestroyCountsFromTheMomentItIsTurnedOn()
    {
        var guard = CreateLimiter();
        for (int i = 1; i <= 4; i++)
        {
            Assert.True(WrongAfterTheWait(guard) == CheckVerdict.Wrong);
        }

        guard.Configure(Slowdown.Standard, 5);
        Assert.Equal((4, 5), (guard.Failures, guard.TriesLeft()));
        for (int i = 1; i <= 4; i++)
        {
            Assert.Equal(CheckVerdict.Wrong, WrongAfterTheWait(guard));
            Assert.Equal((4 + i, 5 - i), (guard.Failures, guard.TriesLeft()));
            Assert.Equal(AttemptLimiter.Delay(Slowdown.Standard, 4 + i), guard.WaitRemaining()); // the wait uses the whole count
            guard = CreateLimiter(); // a restart keeps both counts
            Assert.Equal((4 + i, 5 - i), (guard.Failures, guard.TriesLeft()));
        }

        Assert.Equal(CheckVerdict.DestroyDue, WrongAfterTheWait(guard));
    }

    /// <summary>A lower number leaves as many tries as it says, and never more than were left before it, or the holder of the
    /// duress password could buy guesses at the other one by lowering the number again and again.</summary>
    [Theory]
    [InlineData(20, 4, 5, 5)]
    [InlineData(20, 15, 5, 5)]
    [InlineData(20, 17, 5, 3)]
    [InlineData(20, 19, 19, 1)]
    [InlineData(100, 99, 5, 1)]
    public void ALowerNumberGivesNoFreeTries(int number, int wrong, int lower, int left)
    {
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(Slowdown.Off, number);
        for (int i = 0; i < wrong; i++)
        {
            Assert.Equal(CheckVerdict.Wrong, WrongAfterTheWait(guard));
        }

        guard.Configure(Slowdown.Off, lower);
        Assert.Equal((wrong, left), (guard.Failures, guard.TriesLeft()));
        for (int next = lower - 1; next >= 5; next--)
        {
            guard.Configure(Slowdown.Off, next);
            left = Math.Min(left, next);
            Assert.Equal(left, guard.TriesLeft());
        }

        for (int i = 1; i < left; i++)
        {
            Assert.Equal(CheckVerdict.Wrong, WrongAfterTheWait(guard));
        }

        Assert.Equal(CheckVerdict.DestroyDue, WrongAfterTheWait(guard));
    }

    [Fact]
    public void TheCountTowardADestroyFadesAsTheWholeCountDoes()
    {
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(Slowdown.Off, 0);
        for (int i = 0; i < 6; i++)
        {
            Assert.Equal(CheckVerdict.Wrong, WrongAfterTheWait(guard));
        }

        guard.Configure(Slowdown.Off, 5);
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(CheckVerdict.Wrong, WrongAfterTheWait(guard));
        }

        _clock.Advance(AttemptLimiter.DecayStep * 2);
        Assert.Equal((7, 4), (guard.Failures, guard.TriesLeft()));
        Assert.Equal(CheckVerdict.Wrong, WrongAfterTheWait(guard));
        Assert.Equal((8, 3), (guard.Failures, guard.TriesLeft()));
        _clock.Advance(AttemptLimiter.DecayStep * 4);
        Assert.Equal((4, 5), (guard.Failures, guard.TriesLeft()));
        _clock.Advance(AttemptLimiter.DecayStep * -4); // a clock set back brings back no more than was counted
        Assert.Equal((8, 3), (guard.Failures, guard.TriesLeft()));
    }

    /// <summary>A right password takes back its own try and nothing else, also when the number was set while it was checked.</summary>
    [Fact]
    public void ATryOpenWhileDestroyIsTurnedOnTakesNothingBackFromIt()
    {
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(Slowdown.Off, 0);
        Assert.Equal(CheckVerdict.Wrong, WrongAfterTheWait(guard));
        using PinnedSecret right = Pw("right");
        UnlockAttempt open = guard.Begin(right).Attempt!;
        guard.Configure(Slowdown.Off, 5);
        Assert.Equal(CheckVerdict.Wrong, WrongAfterTheWait(guard));
        Assert.Equal((3, 4), (guard.Failures, guard.TriesLeft()));
        open.Succeeded();
        Assert.Equal((2, 4), (guard.Failures, guard.TriesLeft()));

        open = guard.Begin(right).Attempt!;
        Assert.Equal(3, guard.TriesLeft());
        open.Succeeded();
        Assert.Equal((2, 4), (guard.Failures, guard.TriesLeft()));
    }

    /// <summary>1.1.1 and before count every wrong password toward the destroy and skip a name they do not know. A file of theirs,
    /// and one whose number cannot be, is read as they read it.</summary>
    [Theory]
    [InlineData("", 1)]
    [InlineData("\"destroyFailures\":1,", 4)]
    [InlineData("\"destroyFailures\":5,", 1)]
    [InlineData("\"destroyFailures\":-1,", 1)]
    [InlineData("\"destroyFailures\":\"none\",", 1)]
    public void AFileOfAnEarlierVersionCountsEveryWrongPassword(string counted, int left)
    {
        File.WriteAllText(StatePath, "{\"v\":1,\"failures\":4,\"lastFailureUtc\":null,\"slowdown\":\"off\",\"destroyAfter\":5," + counted + "\"destroyPending\":false,\"pending\":null}");
        var guard = CreateLimiter();
        Assert.Equal((4, left), (guard.Failures, guard.TriesLeft()));
        Assert.Equal(left == 1 ? CheckVerdict.DestroyDue : CheckVerdict.Wrong, WrongAfterTheWait(guard));
    }

    private int _typed;

    /// <summary>Waits as long as the limiter asks and types one more wrong password.</summary>
    private CheckVerdict WrongAfterTheWait(AttemptLimiter guard)
    {
        _clock.Advance(guard.WaitRemaining());
        using PinnedSecret pw = Pw("typed-wrong-" + _typed++);
        return guard.Check(pw, _ => false).Verdict;
    }

    [Fact]
    public void DestroyMarkAndCompletionAreWritten()
    {
        var guard = CreateLimiter();
        guard.Configure(Slowdown.Strict, 5);
        for (int i = 0; i < 2; i++)
        {
            Assert.True(TryWrongOnce(guard, "wrong-" + i));
        }

        guard.MarkDestroyPending();
        Assert.True(CreateLimiter().DestroyPending);

        guard.CompleteDestroy();
        var after = CreateLimiter();
        Assert.False(after.DestroyPending);
        Assert.Equal(0, after.DestroyAfter);
        Assert.Equal(0, after.Failures);
        Assert.Equal(Slowdown.Strict, after.Slowdown); // the slowdown stays as the user chose
        Assert.Equal(TimeSpan.Zero, after.WaitRemaining());
        Assert.True(TryWrongOnce(guard, "wrong-0")); // the refused passwords were cleared as well
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(101)]
    public void DestroyAfterAcceptsZeroOrFiveToHundred(int value)
    {
        var guard = CreateLimiter();
        Assert.Throws<ArgumentOutOfRangeException>(() => guard.Configure(Slowdown.Standard, value));
        guard.Configure(Slowdown.Standard, 0);
        guard.Configure(Slowdown.Standard, 5);
        guard.Configure(Slowdown.Standard, 100); // a higher count lowers protection, so it waits
        var again = CreateLimiter();
        Assert.Equal(5, again.DestroyAfter);
        Assert.Equal(100, again.Pending?.DestroyAfter);
    }

    [Fact]
    public void SessionGuardSlowsButNeverDestroysOrWrites()
    {
        var app = CreateLimiter();
        app.Configure(Slowdown.Standard, 5);
        string before = File.ReadAllText(StatePath);
        int written = 0;
        app.WrittenForTesting = _ => written++;

        AttemptLimiter session = app.CreateSessionGuard();
        Assert.Null(session.TriesLeft());
        for (int i = 0; i < 12; i++)
        {
            _clock.Advance(session.WaitRemaining());
            using PinnedSecret pw = Pw("wrong-" + i);
            Assert.Equal(CheckVerdict.Wrong, session.Check(pw, _ => false).Verdict);
        }

        Assert.Equal(12, session.Failures); // none decays while each wait runs, because decay starts after it
        Assert.Equal(TimeSpan.FromMinutes(15), session.WaitRemaining()); // the slowdown of the app applies
        Assert.Equal(0, app.Failures);
        Assert.Equal(0, written);
        Assert.Equal(before, File.ReadAllText(StatePath));
        Assert.Throws<InvalidOperationException>(() => session.Configure(Slowdown.Off, 0));
        Assert.Throws<InvalidOperationException>(session.MarkDestroyPending);

        app.ConfigureNowForTesting(Slowdown.Off, 5);
        Assert.Equal(TimeSpan.Zero, session.WaitRemaining());

        // Dropped at lock, so a new session starts from zero.
        Assert.Equal(0, app.CreateSessionGuard().Failures);
    }

    [Fact]
    public void PasswordNeverReachesTheFile()
    {
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(Slowdown.Off, 0);
        var texts = new List<string>();
        guard.WrittenForTesting = texts.Add;
        Assert.True(TryWrongOnce(guard, "correct-horse-battery"));
        using (PinnedSecret right = Pw("staple-right"))
        {
            guard.Check(right, _ => true);
        }

        Assert.Equal(4, texts.Count);
        foreach (string text in texts)
        {
            Assert.DoesNotContain("horse", text, StringComparison.Ordinal);
            Assert.DoesNotContain("staple", text, StringComparison.Ordinal);
            Assert.True(text.Length < 200, text); // seven short fields and no digest
        }

        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(RestrictedFiles.OwnerFile, File.GetUnixFileMode(StatePath));
        }

        Assert.False(File.Exists(StatePath + ".tmp"));
    }

    [Fact]
    public void DecoyAndRealUnlockWriteIdenticalSequence()
    {
        string vault = Path.Combine(_dir, "wallets.dat");
        using (PinnedSecret mp = Pw("main-password-123"))
        using (PinnedSecret dp = Pw("duress-password-456"))
        {
            VaultStore.Create(vault, mp, Secrets("real seed words"), dp, Secrets("decoy seed words"), new VaultCipher.Argon2Parameters(19_456, 2, 1));
        }

        List<string> Unlock(string password, string folder)
        {
            Directory.CreateDirectory(folder);
            var guard = new AttemptLimiter(Path.Combine(folder, "attempts.json"), _clock);
            var texts = new List<string>();
            guard.WrittenForTesting = texts.Add;

            // A wrong password first and then the right one, as at the lock screen.
            using (PinnedSecret wrong = Pw("not-this-one"))
            {
                Assert.Equal(CheckVerdict.Wrong, guard.Check(wrong, p => VaultStore.Load(vault).OpenSession(p) is { } s && DisposeAndReportOpened(s)).Verdict);
            }

            using PinnedSecret pw = Pw(password);
            Assert.True(guard.Check(pw, p => VaultStore.Load(vault).OpenSession(p) is { } s && DisposeAndReportOpened(s)).IsRight);
            return texts;
        }

        List<string> real = Unlock("main-password-123", Path.Combine(_dir, "real"));
        List<string> decoy = Unlock("duress-password-456", Path.Combine(_dir, "decoy"));
        Assert.Equal(4, real.Count);
        Assert.Equal(real, decoy);
    }

    [Fact]
    public void FailuresDecayOnePerTenMinutes()
    {
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(Slowdown.Off, 20);
        for (int i = 0; i < 5; i++)
        {
            Assert.True(TryWrongOnce(guard, "wrong-" + i));
        }

        Assert.Equal(15, guard.TriesLeft());
        _clock.Advance(TimeSpan.FromMinutes(10) - TimeSpan.FromSeconds(1));
        Assert.Equal(5, guard.Failures);
        _clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(4, guard.Failures);
        _clock.Advance(TimeSpan.FromMinutes(15));
        Assert.Equal(3, guard.Failures);
        Assert.Equal(17, guard.TriesLeft());
        Assert.Equal(5, (int)ReadState(StatePath)["failures"]!); // the decay is computed on read
        Assert.Equal(3, CreateLimiter().Failures);

        // The next count writes the decayed value of 3 plus this failure.
        Assert.True(TryWrongOnce(guard, "wrong-after-a-while"));
        Assert.Equal(4, (int)ReadState(StatePath)["failures"]!);
        Assert.Equal(4, guard.Failures);

        _clock.Advance(TimeSpan.FromDays(1));
        Assert.Equal(0, guard.Failures);

        // A clock set back decays nothing.
        Assert.True(TryWrongOnce(guard, "wrong-then-clock-back"));
        _clock.Advance(TimeSpan.FromHours(-2));
        Assert.Equal(1, guard.Failures);
    }

    /// <summary>Wrong passwords decay from the end of the wait they caused, not from the failure. Counted from the failure,
    /// a guesser who sits out each wait would level off near 10 (Standard) or 7 (Strict), and a higher destroy count would
    /// never be reached.</summary>
    [Theory]
    [InlineData(Slowdown.Standard, 20)]
    [InlineData(Slowdown.Strict, 100)]
    public void PatientGuesserStillReachesDestroyCount(Slowdown slowdown, int destroyAfter)
    {
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(slowdown, destroyAfter);
        CheckVerdict last = CheckVerdict.Wrong;
        int guesses = 0;
        while (last != CheckVerdict.DestroyDue && guesses < destroyAfter * 2)
        {
            _clock.Advance(guard.WaitRemaining() + AttemptLimiter.DecayStep - TimeSpan.FromSeconds(1)); // the wait plus nearly one decay step
            using PinnedSecret pw = Pw("guess-" + guesses++);
            last = guard.Check(pw, _ => false).Verdict;
        }

        Assert.Equal(CheckVerdict.DestroyDue, last);
        Assert.Equal(destroyAfter, guesses);
    }

    [Fact]
    public void IsolatedTypoIsForgottenAfterWaitAndDecayStep()
    {
        var guard = CreateLimiter(); // Standard
        Assert.True(TryWrongOnce(guard, "typo"));
        Assert.Equal(TimeSpan.Zero, guard.WaitRemaining()); // a free try causes no wait
        _clock.Advance(AttemptLimiter.DecayStep - TimeSpan.FromSeconds(1));
        Assert.Equal(1, guard.Failures);
        _clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(0, guard.Failures);

        // Three in a row cause a 5 s wait, after which they decay one per 10 minutes.
        Assert.True(TryWrongOnce(guard, "typo-1"));
        Assert.True(TryWrongOnce(guard, "typo-2"));
        Assert.True(TryWrongOnce(guard, "typo-3"));
        Assert.Equal(TimeSpan.FromSeconds(5), guard.WaitRemaining());
        _clock.Advance(TimeSpan.FromSeconds(5) + TimeSpan.FromMinutes(30) - TimeSpan.FromSeconds(1));
        Assert.Equal(1, guard.Failures);
        _clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(0, guard.Failures);
    }

    [Fact]
    public void MovingTheClockCannotShortenAPendingChange()
    {
        var guard = CreateLimiter();
        guard.Configure(Slowdown.Strict, 10);
        guard.Configure(Slowdown.Off, 0);
        _clock.Advance(TimeSpan.FromHours(4));
        guard = CreateLimiter();
        _clock.Now += TimeSpan.FromDays(3);
        guard.Configure(Slowdown.Off, 0);
        Assert.Equal(Slowdown.Strict, guard.Slowdown);
        _clock.Advance(TimeSpan.FromHours(19));
        Assert.Equal(10, guard.DestroyAfter);
        _clock.Advance(TimeSpan.FromHours(1));
        Assert.Equal(0, guard.DestroyAfter);
        Assert.Equal(Slowdown.Off, guard.Slowdown);
    }

    [Fact]
    public void LoweringProtectionWaitsADayThenApplies()
    {
        var guard = CreateLimiter();
        guard.Configure(Slowdown.Strict, 10);
        Assert.Equal((Slowdown.Strict, 10), (guard.Slowdown, guard.DestroyAfter)); // raising applies at once
        Assert.Null(guard.Pending);

        DateTimeOffset asked = _clock.GetUtcNow();
        guard.Configure(Slowdown.Off, 0);
        Assert.Equal((Slowdown.Strict, 10), (guard.Slowdown, guard.DestroyAfter));
        Assert.Equal(new PendingWeakening(Slowdown.Off, 0, asked + AttemptLimiter.WeakeningDelay), guard.Pending);

        JsonObject pending = ReadState(StatePath)["pending"]!.AsObject();
        Assert.Equal("off", (string)pending["slowdown"]!);
        Assert.Equal(0, (int)pending["destroyAfter"]!);
        Assert.Equal(asked + AttemptLimiter.WeakeningDelay, CreateLimiter().Pending?.EffectiveUtc);

        // Requesting the same change again (another Save) keeps its time.
        _clock.Advance(TimeSpan.FromHours(5));
        guard.Configure(Slowdown.Off, 0);
        Assert.Equal(asked + AttemptLimiter.WeakeningDelay, guard.Pending?.EffectiveUtc);

        _clock.Advance(TimeSpan.FromHours(19) - TimeSpan.FromSeconds(1));
        Assert.Equal(Slowdown.Strict, guard.Slowdown);
        _clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal((Slowdown.Off, 0), (guard.Slowdown, guard.DestroyAfter));
        Assert.Null(guard.Pending);
        Assert.Equal("off", (string)ReadState(StatePath)["slowdown"]!);
        Assert.Null(ReadState(StatePath)["pending"]);

        // A higher count also lowers protection, and a lower count raises it.
        guard.Configure(Slowdown.Off, 10);
        Assert.Equal(10, guard.DestroyAfter);
        guard.Configure(Slowdown.Off, 30);
        Assert.Equal(10, guard.DestroyAfter);
        Assert.Equal(30, guard.Pending?.DestroyAfter);
    }

    [Fact]
    public void RaisingProtectionAppliesAtOnceAndDropsPendingChange()
    {
        var guard = CreateLimiter();
        guard.Configure(Slowdown.Strict, 0);
        guard.Configure(Slowdown.Off, 0);
        Assert.NotNull(guard.Pending);

        guard.Configure(Slowdown.Off, 20); // turning auto-destroy on raises protection and drops the pending change, then the slowdown request waits again
        Assert.Equal(20, guard.DestroyAfter);
        Assert.Equal(new PendingWeakening(Slowdown.Off, 20, _clock.GetUtcNow() + AttemptLimiter.WeakeningDelay), guard.Pending);

        guard.Configure(Slowdown.Strict, 20); // equal to the values in force, so nothing waits
        Assert.Null(guard.Pending);
        Assert.Null(CreateLimiter().Pending);

        guard.Configure(Slowdown.Standard, 0);
        _clock.Advance(TimeSpan.FromHours(3));
        guard.Configure(Slowdown.Strict, 10); // the current slowdown with a lower count applies at once and nothing waits
        Assert.Equal((Slowdown.Strict, 10), (guard.Slowdown, guard.DestroyAfter));
        Assert.Null(guard.Pending);
    }

    [Fact]
    public void CancelingPendingChangeKeepsProtection()
    {
        var guard = CreateLimiter();
        guard.Configure(Slowdown.Strict, 8);
        guard.Configure(Slowdown.Standard, 0);
        Assert.NotNull(guard.Pending);

        guard.CancelPending();
        Assert.Null(guard.Pending);
        _clock.Advance(TimeSpan.FromDays(3));
        Assert.Equal((Slowdown.Strict, 8), (guard.Slowdown, guard.DestroyAfter));
        var again = CreateLimiter();
        Assert.Null(again.Pending);
        Assert.Equal(Slowdown.Strict, again.Slowdown);
        guard.CancelPending(); // nothing is pending, so nothing happens
        Assert.Throws<InvalidOperationException>(guard.CreateSessionGuard().CancelPending);

        guard.Configure(Slowdown.Off, 8);
        guard.MarkDestroyPending();
        guard.CompleteDestroy();
        Assert.Null(guard.Pending); // a destroy drops it as well
    }

    [Theory]
    [InlineData("\"soon\"")]
    [InlineData("{\"slowdown\":\"off\",\"destroyAfter\":0}")]
    [InlineData("{\"slowdown\":\"none\",\"destroyAfter\":0,\"effectiveUtc\":\"2030-03-14T12:00:00.0000000Z\"}")]
    [InlineData("{\"slowdown\":\"off\",\"destroyAfter\":2,\"effectiveUtc\":\"2030-03-14T12:00:00.0000000Z\"}")]
    [InlineData("{\"slowdown\":\"off\",\"destroyAfter\":0,\"effectiveUtc\":\"tomorrow\"}")]
    public void DamagedPendingChangeIsDroppedAndStrongerValuesStay(string pending)
    {
        File.WriteAllText(StatePath, "{\"v\":1,\"failures\":2,\"lastFailureUtc\":null,\"slowdown\":\"strict\",\"destroyAfter\":12,"
                                     + "\"showTriesLeft\":true,\"destroyPending\":false,\"pending\":" + pending + "}");
        var guard = CreateLimiter();
        Assert.Null(guard.Pending);
        _clock.Advance(TimeSpan.FromDays(30));
        Assert.Equal((Slowdown.Strict, 12, 2), (guard.Slowdown, guard.DestroyAfter, guard.Failures));
    }

    [Fact]
    public void CountIsOnDiskDuringTheCheck()
    {
        var guard = CreateLimiter();
        Assert.True(TryWrongOnce(guard, "wrong-1"));
        int onDisk = -1;
        using PinnedSecret pw = Pw("checked-now");
        guard.Check(pw, _ =>
        {
            onDisk = (int)ReadState(StatePath)["failures"]!;
            return false;
        });

        Assert.Equal(2, onDisk);
    }

    [Fact]
    public void AbandonedAttemptRestoresLastFailureTime()
    {
        var guard = CreateLimiter();
        Assert.True(TryWrongOnce(guard, "wrong-1"));
        string before = (string)ReadState(StatePath)["lastFailureUtc"]!;
        _clock.Advance(TimeSpan.FromMinutes(3));

        using PinnedSecret pw = Pw("errored");
        UnlockAttempt attempt = guard.Begin(pw).Attempt!;
        Assert.NotEqual(before, (string)ReadState(StatePath)["lastFailureUtc"]!);
        attempt.Abandoned();

        Assert.Equal(1, guard.Failures);
        Assert.Equal(before, (string)ReadState(StatePath)["lastFailureUtc"]!);
        Assert.Throws<InvalidOperationException>(() => attempt.Failed()); // only one outcome may be reported
    }

    [Fact]
    public void OverlappingAttemptsLeaveOnlyWrongOnesCounted()
    {
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(Slowdown.Off, 0);
        using PinnedSecret a = Pw("right");
        using PinnedSecret b = Pw("errors-later");
        using PinnedSecret c = Pw("wrong");
        UnlockAttempt right = guard.Begin(a).Attempt!;
        UnlockAttempt errors = guard.Begin(b).Attempt!;
        UnlockAttempt wrong = guard.Begin(c).Attempt!;
        Assert.Equal(3, guard.Failures);
        wrong.Failed();
        right.Succeeded();
        errors.Abandoned();
        Assert.Equal(1, guard.Failures);
        Assert.Equal(1, (int)ReadState(StatePath)["failures"]!);

        // Undone in reverse order of their start with nothing after them, so the count is exactly as before.
        UnlockAttempt first = guard.Begin(a).Attempt!;
        UnlockAttempt second = guard.Begin(b).Attempt!;
        second.Abandoned();
        first.Succeeded();
        Assert.Equal(1, guard.Failures);
    }

    [Fact]
    public void AttemptAbandonedAfterDestroyUndoesNothing()
    {
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(Slowdown.Off, 5);
        using PinnedSecret b = Pw("errors-later");
        using PinnedSecret c = Pw("wrong-after");
        UnlockAttempt errors = guard.Begin(b).Attempt!;
        guard.MarkDestroyPending();
        guard.CompleteDestroy();
        UnlockAttempt wrong = guard.Begin(c).Attempt!;
        wrong.Failed();
        errors.Abandoned(); // begun before the destroy, so the count since then is not its to undo
        Assert.Equal(1, guard.Failures);
    }

    [Fact]
    public void ClockSetForwardEndsWaitEarly()
    {
        var guard = CreateLimiter();
        for (int i = 0; i < 4; i++)
        {
            Assert.True(TryWrongOnce(guard, "wrong-" + i));
            _clock.Advance(TimeSpan.FromSeconds(i < 3 ? 5 : 0));
        }

        Assert.Equal(TimeSpan.FromSeconds(10), guard.WaitRemaining());
        _clock.Advance(TimeSpan.FromDays(2));
        Assert.Equal(TimeSpan.Zero, guard.WaitRemaining());
        using PinnedSecret pw = Pw("after-the-jump");
        Assert.Equal(GuardKind.Proceed, guard.Begin(pw).Kind);
    }

    [Fact]
    public void FailedWriteReportsPlainlyAndLeavesNoTrace()
    {
        var guard = CreateLimiter();
        guard.Configure(Slowdown.Standard, 10);
        Assert.True(TryWrongOnce(guard, "wrong-1"));
        string before = File.ReadAllText(StatePath);

        // A folder occupies the temporary name, so the write itself is refused (access denied on some systems).
        string tmp = StatePath + ".tmp";
        Directory.CreateDirectory(tmp);
        using (PinnedSecret pw = Pw("blocked"))
        {
            bool checkedIt = false;
            IOException ex = Assert.Throws<IOException>(() => guard.Check(pw, _ => checkedIt = true));
            Assert.Equal(AttemptLimiter.CannotSave, ex.Message);
            Assert.False(checkedIt);
        }

        Assert.Equal(AttemptLimiter.CannotSave, Assert.Throws<IOException>(() => guard.Configure(Slowdown.Off, 0)).Message);
        Assert.Equal(AttemptLimiter.CannotSave, Assert.Throws<IOException>(guard.MarkDestroyPending).Message);
        Assert.Equal(1, guard.Failures);
        Assert.Equal((Slowdown.Standard, 10), (guard.Slowdown, guard.DestroyAfter));
        Assert.False(guard.DestroyPending);
        Assert.Null(guard.Pending);
        Assert.Equal(before, File.ReadAllText(StatePath));
        Directory.Delete(tmp);

        // A folder occupies the final name, so the temporary file is written and then removed when it cannot be moved into place.
        string other = Path.Combine(_dir, "other");
        Directory.CreateDirectory(Path.Combine(other, "attempts.json"));
        var blocked = new AttemptLimiter(Path.Combine(other, "attempts.json"), _clock);
        using (PinnedSecret pw = Pw("blocked-too"))
        {
            Assert.Equal(AttemptLimiter.CannotSave, Assert.Throws<IOException>(() => blocked.Begin(pw)).Message);
        }

        Assert.Equal(0, blocked.Failures);
        Assert.False(File.Exists(Path.Combine(other, "attempts.json.tmp")));
    }

    [Fact]
    public void UnwrittenSuccessIsWrittenAtNextCallAndAtLock()
    {
        var guard = CreateLimiter();
        Assert.True(TryWrongOnce(guard, "wrong-1"));
        string tmp = StatePath + ".tmp";

        using (PinnedSecret right = Pw("right"))
        {
            UnlockAttempt attempt = guard.Begin(right).Attempt!;
            Directory.CreateDirectory(tmp);
            attempt.Succeeded(); // a right password undoes its try, for now only in memory
        }

        Assert.Equal(1, guard.Failures);
        Assert.Equal(2, (int)ReadState(StatePath)["failures"]!);
        Assert.Equal(TimeSpan.Zero, guard.WaitRemaining()); // still blocked, with nothing lost and nothing thrown
        Assert.Equal(2, (int)ReadState(StatePath)["failures"]!);

        Directory.Delete(tmp);
        Assert.Equal(TimeSpan.Zero, guard.WaitRemaining());
        Assert.Equal(1, (int)ReadState(StatePath)["failures"]!);
        Assert.Equal(1, CreateLimiter().Failures);

        // The same happens at lock.
        using (PinnedSecret right = Pw("right-again"))
        {
            UnlockAttempt attempt = guard.Begin(right).Attempt!;
            Directory.CreateDirectory(tmp);
            attempt.Succeeded();
        }

        Assert.Equal(2, (int)ReadState(StatePath)["failures"]!);
        Directory.Delete(tmp);
        guard.ForgetRefused();
        Assert.Equal(1, (int)ReadState(StatePath)["failures"]!);
    }

    [Theory]
    [InlineData("{\"v\":1,\"failures\":\"many\",\"lastFailureUtc\":null,\"slowdown\":\"strict\",\"destroyAfter\":0,\"destroyPending\":false}", Slowdown.Strict, 2)]
    [InlineData("{\"v\":2,\"failures\":9,\"lastFailureUtc\":null,\"slowdown\":\"strict\",\"destroyAfter\":0,\"destroyPending\":false}", Slowdown.Strict, 9)]
    [InlineData("{\"v\":1,\"failures\":7,\"lastFailureUtc\":\"yesterday\",\"slowdown\":\"off\",\"destroyAfter\":0,\"destroyPending\":false}", Slowdown.Standard, 7)]
    [InlineData("{\"v\":1,\"failures\":1,\"lastFailureUtc\":\"yesterday\",\"slowdown\":\"standard\",\"destroyAfter\":0,\"destroyPending\":false}", Slowdown.Standard, 3)]
    public void DamagedFileKeepsReadableValuesThatAreStronger(string content, Slowdown slowdown, int failures)
    {
        File.WriteAllText(StatePath, content);
        var guard = CreateLimiter();
        Assert.Equal(slowdown, guard.Slowdown);
        Assert.Equal(failures, guard.Failures);
        Assert.Equal(AttemptLimiter.Delay(slowdown, failures), guard.WaitRemaining()); // the wait restarts now
        Assert.Null(guard.Pending);

        var again = CreateLimiter(); // the file was rewritten and reads back as the limiter holds it
        Assert.Equal((slowdown, failures), (again.Slowdown, again.Failures));
    }

    [Fact]
    public void DamagedFileDropsPendingWeakening()
    {
        File.WriteAllText(StatePath, "{\"v\":1,\"failures\":\"x\",\"slowdown\":\"strict\",\"destroyAfter\":10,\"destroyPending\":false," +
                                     "\"pending\":{\"slowdown\":\"off\",\"destroyAfter\":0,\"effectiveUtc\":\"2030-03-14T12:00:00.0000000Z\"}}");
        var guard = CreateLimiter();
        Assert.Null(guard.Pending);
        Assert.Equal((Slowdown.Strict, 10), (guard.Slowdown, guard.DestroyAfter));
    }

    [Fact]
    public void BrieflyHeldWriteIsRetriedBeforeCheckIsRefused()
    {
        var guard = CreateLimiter();
        string tmp = StatePath + ".tmp";
        var tries = new List<int>();
        bool checkedFirst = false;
        guard.BeforeWriteForTesting = attempt =>
        {
            tries.Add(attempt);
            if (tries.Count == 1)
            {
                Directory.CreateDirectory(tmp); // the temporary name is held, so the first try fails
            }
            else if (Directory.Exists(tmp))
            {
                Directory.Delete(tmp); // released before the next try
            }
        };

        using (PinnedSecret pw = Pw("held-for-a-moment"))
        {
            Assert.Equal(CheckVerdict.Wrong, guard.Check(pw, _ =>
            {
                checkedFirst = File.Exists(StatePath); // the count reached the disk before the check
                return false;
            }).Verdict);
        }

        Assert.True(checkedFirst);
        Assert.Equal(new[] { 1, 2 }, tries.Take(2));
        Assert.Equal(1, (int)ReadState(StatePath)["failures"]!);

        // Held permanently, every try fails and the check is refused without running, so the guard fails closed.
        tries.Clear();
        guard.BeforeWriteForTesting = attempt =>
        {
            tries.Add(attempt);
            Directory.CreateDirectory(tmp);
        };
        using (PinnedSecret pw = Pw("held-for-good"))
        {
            bool checkedIt = false;
            Assert.Equal(AttemptLimiter.CannotSave, Assert.Throws<IOException>(() => guard.Check(pw, _ => checkedIt = true)).Message);
            Assert.False(checkedIt);
        }

        Assert.Equal(Enumerable.Range(1, AttemptLimiter.WriteAttempts), tries);
        guard.BeforeWriteForTesting = null;
        Directory.Delete(tmp);
    }

    [Fact]
    public void NewVaultResetsCountAndKeepsSettings()
    {
        var guard = CreateLimiter();
        guard.Configure(Slowdown.Strict, 10);
        for (int i = 0; i < 4; i++)
        {
            _clock.Advance(TimeSpan.FromHours(2)); // past each wait, while the count decays by less in the meantime
            Assert.True(TryWrongOnce(guard, "old-vault-" + i));
        }

        Assert.True(guard.Failures > 0);
        guard.VaultCreated();
        Assert.Equal(0, guard.Failures);
        Assert.Equal(TimeSpan.Zero, guard.WaitRemaining());
        Assert.Equal((Slowdown.Strict, 10), (guard.Slowdown, guard.DestroyAfter));

        // A password refused for the earlier vault is checked again, since it may belong to the new one.
        using (PinnedSecret pw = Pw("old-vault-3"))
        {
            Assert.Equal(GuardKind.Proceed, guard.Begin(pw).Kind);
        }

        var again = CreateLimiter();
        Assert.Equal((1, Slowdown.Strict, 10), (again.Failures, again.Slowdown, again.DestroyAfter));
        Assert.Throws<InvalidOperationException>(() => guard.CreateSessionGuard().VaultCreated());
    }

    [Fact]
    public void PasswordChangeInterruptedByLockIsNotAFailure()
    {
        AttemptLimiter sessionGuard = CreateLimiter().CreateSessionGuard();
        using OpenVault s = OpenTestSession();
        s.AfterSnapshotForTest = () => s.SaveThenDispose(TimeSpan.FromSeconds(5));
        using PinnedSecret current = Pw("main-password-123");
        using PinnedSecret next = Pw("next-password-789");

        Assert.Throws<ObjectDisposedException>(() => sessionGuard.Check(current, c => s.ChangePassword(c, next)));
        Assert.Equal(0, sessionGuard.Failures);
        Assert.Equal(GuardKind.Proceed, sessionGuard.Begin(current).Kind); // it is not remembered as wrong
    }

    [Fact]
    public void PasswordChangeLosingRaceRepeatedlyIsNotAFailure()
    {
        AttemptLimiter sessionGuard = CreateLimiter().CreateSessionGuard();
        using OpenVault s = OpenTestSession();
        using PinnedSecret current = Pw("main-password-123");
        using PinnedSecret next = Pw("next-password-789");
        bool inner = false;
        s.AfterSnapshotForTest = () =>
        {
            if (inner)
            {
                return;
            }

            inner = true;
            Assert.True(s.ChangePassword(current, current)); // a new salt with the same password, each time the outer change derives
            inner = false;
        };

        Assert.Throws<InvalidOperationException>(() => sessionGuard.Check(current, c => s.ChangePassword(c, next)));
        Assert.Equal(0, sessionGuard.Failures);
        Assert.Equal(GuardKind.Proceed, sessionGuard.Begin(current).Kind);
        s.AfterSnapshotForTest = null;
        Assert.True(s.CheckPassword(current)); // the password is unchanged
    }

    /// <summary>Two checks open at once on one guard (the lock screen still checking while the Settings gate checks
    /// another password): the older one ends first, then the younger one. Each right password is taken back and each
    /// wrong one stays, whatever the order, so nothing extra is left counted.</summary>
    [Theory]
    [InlineData(true, true, 1)]
    [InlineData(true, false, 2)]
    [InlineData(false, true, 2)]
    [InlineData(false, false, 3)]
    public void OverlappingAttemptsEndingOldestFirstCountOnlyTheWrongOnes(bool olderRight, bool youngerRight, int expected)
    {
        var guard = CreateLimiter();
        Assert.True(TryWrongOnce(guard, "overlap-wrong-before")); // a wrong password before them stays counted
        using PinnedSecret first = Pw("overlap-first");
        using PinnedSecret second = Pw("overlap-second");
        UnlockAttempt older = guard.Begin(first).Attempt!;
        UnlockAttempt younger = guard.Begin(second).Attempt!;
        Assert.Equal(3, guard.Failures);

        if (olderRight)
        {
            older.Succeeded();
        }
        else
        {
            older.Failed();
        }

        if (youngerRight)
        {
            younger.Succeeded();
        }
        else
        {
            younger.Failed();
        }

        Assert.Equal(expected, guard.Failures);
        Assert.Equal(expected, CreateLimiter().Failures); // as written
    }

    /// <summary>The same with three open checks, the middle one ending first and the newest last.</summary>
    [Fact]
    public void ThreeOverlappingRightPasswordsLeaveNothingCounted()
    {
        var guard = CreateLimiter();
        using PinnedSecret a = Pw("overlap-a");
        using PinnedSecret b = Pw("overlap-b");
        using PinnedSecret c = Pw("overlap-c");
        UnlockAttempt first = guard.Begin(a).Attempt!;
        UnlockAttempt middle = guard.Begin(b).Attempt!;
        UnlockAttempt last = guard.Begin(c).Attempt!;

        middle.Succeeded();
        first.Succeeded();
        last.Succeeded();

        Assert.Equal(0, guard.Failures);
    }

    [Fact]
    public void RightPasswordWithAnUnreadablePayloadIsNotCounted()
    {
        // The tag verifies, so the password is proven; a payload from a newer version must not count as wrong.
        string vault = Path.Combine(_dir, "newer.dat");
        var image = VaultImage.CreateEmpty(new VaultCipher.Argon2Parameters(19_456, 2, 1));
        using (PinnedSecret seal = Pw("main-password-123"))
        {
            image.WriteSlot(1, seal, """{"v":99}"""u8);
        }

        File.WriteAllBytes(vault, image.Serialize());
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(Slowdown.Off, 5);
        for (int i = 0; i < 4; i++)
        {
            Assert.True(TryWrongOnce(guard, "wrong-" + i));
        }

        using PinnedSecret right = Pw("main-password-123");
        Assert.Throws<InvalidDataException>(() => guard.Check(right, p => VaultStore.Load(vault).OpenSession(p) is { } s && DisposeAndReportOpened(s)));
        using PinnedSecret next = Pw("next-password-789");
        Assert.Throws<InvalidDataException>(() => VaultStore.Load(vault).ChangePassword(right, next, guard));
        Assert.Equal(4, guard.Failures);
        Assert.False(guard.DestroyPending);
    }

    [Fact]
    public void ChangePasswordCountsWaitsAndDestroysLikeUnlock()
    {
        string vault = CreateTestVault();
        List<string> Run(string folder, Func<AttemptLimiter, PinnedSecret, PasswordCheck> attempt)
        {
            Directory.CreateDirectory(folder);
            var guard = new AttemptLimiter(Path.Combine(folder, "attempts.json"), _clock);
            guard.ConfigureNowForTesting(Slowdown.Standard, 5);
            var seen = new List<string>();
            for (int i = 0; i < 12 && !seen.Contains(nameof(CheckVerdict.DestroyDue)); i++)
            {
                using PinnedSecret wrong = Pw("wrong-" + i);
                PasswordCheck check = attempt(guard, wrong);
                seen.Add(check.Verdict == CheckVerdict.DestroyDue ? nameof(CheckVerdict.DestroyDue) : $"{check.Verdict} {check.Wait} {guard.Failures}");
                if (check.Verdict == CheckVerdict.Waiting)
                {
                    _clock.Advance(check.Wait); // the refused try is not counted; the next one runs after the wait
                }
            }

            return seen;
        }

        List<string> unlock = Run(Path.Combine(_dir, "unlock"), (g, pw) => g.Check(pw, p => VaultStore.Load(vault).OpenSession(p) is { } s && DisposeAndReportOpened(s)));
        List<string> change = Run(Path.Combine(_dir, "change"), (g, pw) =>
        {
            using PinnedSecret next = Pw("next-password-789");
            return VaultStore.Load(vault).ChangePassword(pw, next, g);
        });

        Assert.Equal(nameof(CheckVerdict.DestroyDue), unlock[^1]);
        Assert.Contains(unlock, s => s.StartsWith(nameof(CheckVerdict.Waiting), StringComparison.Ordinal));
        Assert.Equal(unlock, change);
    }

    [Fact]
    public void ChangePasswordAnswersRealAndDuressAlike()
    {
        string vault = CreateTestVault();
        var guard = CreateLimiter();
        guard.ConfigureNowForTesting(Slowdown.Off, 0);

        string Refused(string current, string other)
        {
            using PinnedSecret cur = Pw(current);
            using PinnedSecret next = Pw(other);
            return Assert.Throws<ArgumentException>(() => VaultStore.Load(vault).ChangePassword(cur, next, guard)).Message;
        }

        // A new password that opens the other slot is refused with one message, whichever slot asks.
        Assert.Equal(Refused("main-password-123", "duress-password-456"), Refused("duress-password-456", "main-password-123"));
        Assert.Equal(0, guard.Failures);

        PasswordCheck Change(string current, string other)
        {
            using PinnedSecret cur = Pw(current);
            using PinnedSecret next = Pw(other);
            return VaultStore.Load(vault).ChangePassword(cur, next, guard);
        }

        Assert.Equal(Change("not-the-main-one", "x-new-main-pass"), Change("not-the-duress-one", "x-new-duress-pass"));
        Assert.Equal(CheckVerdict.Right, Change("main-password-123", "new-main-password").Verdict);
        Assert.Equal(CheckVerdict.Right, Change("duress-password-456", "new-duress-password").Verdict);
        Assert.Equal(2, guard.Failures);
    }

    /// <summary>
    /// C5: every public method that tests a vault password is listed here, so a new one fails until it is placed.
    /// The engine limits the ones that take an <see cref="AttemptLimiter"/>; the others are the primitives the app
    /// runs inside <see cref="AttemptLimiter.Check"/> (lock screen, Settings gate, open profile).
    /// </summary>
    [Fact]
    public void EveryPublicVaultPasswordMethodIsKnown()
    {
        string[] limitedInEngine = ["VaultStore.ChangePassword", "VaultStore.RecoverSession"];
        string[] runInsideTheAppGuard =
        [
            "OpenVault.ChangePassword", "OpenVault.ChangePasswordAsync", "OpenVault.CheckPassword",
            "VaultStore.CheckPassword", "VaultStore.OpenSession", "VaultStore.Unlock",
        ];
        string[] notAStoredVaultPasswordTest =
        [
            "AttemptLimiter.Begin", "AttemptLimiter.Check", "AttemptLimiter.CheckAsync", // the limiter itself
            "EncryptedSeedBackup.Seal", "EncryptedSeedBackup.TryOpen", // a backup file's own password
            "VaultCipher.DeriveKey", "VaultImage.TryOpen", "VaultImage.TryUnlock", "VaultImage.WriteSlot", // format primitives
            "VaultCipher.Encrypt", "VaultCipher.TryDecrypt", // take a derived key, never a password
            "PinnedSecret.FromPassword", // only converts typed characters
            "VaultStore.Create", // sets passwords
            // The random per-session password of monero-wallet-rpc and of its wallet files, not the vault password.
            "MoneroRpcClient..ctor", "MoneroRpcClient.CreateWalletAsync", "MoneroRpcClient.GenerateFromKeysAsync",
            "MoneroRpcClient.OpenWalletAsync", "MoneroRpcClient.RestoreDeterministicWalletAsync",
        ];

        var found = typeof(VaultStore).Assembly.GetExportedTypes()
            .SelectMany(t => t.GetMethods(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance
                | System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.DeclaredOnly)
                .Cast<System.Reflection.MethodBase>().Concat(t.GetConstructors()))
            .Where(m => m.GetParameters().Any(TakesAPasswordOrKey))
            .ToList();

        Assert.Equal(
            limitedInEngine.Concat(runInsideTheAppGuard).Concat(notAStoredVaultPasswordTest).Order(StringComparer.Ordinal),
            found.Select(m => $"{m.DeclaringType!.Name}.{m.Name}").Distinct().Order(StringComparer.Ordinal));
        foreach (var m in found.Where(m => limitedInEngine.Contains($"{m.DeclaringType!.Name}.{m.Name}")))
        {
            Assert.Contains(m.GetParameters(), p => p.ParameterType == typeof(AttemptLimiter));
        }
    }

    /// <summary>A password in any form the engine could take one (a pinned secret, a string, a char array or a span of
    /// characters, by reference or not), or a pinned key derived from one.</summary>
    private static bool TakesAPasswordOrKey(System.Reflection.ParameterInfo p)
    {
        Type type = p.ParameterType.IsByRef ? p.ParameterType.GetElementType()! : p.ParameterType;
        string name = p.Name ?? string.Empty;
        bool textual = type == typeof(PinnedSecret) || type == typeof(string) || type == typeof(char[])
            || type == typeof(ReadOnlySpan<char>) || type == typeof(Span<char>) || type == typeof(ReadOnlyMemory<char>);
        return (textual && name.Contains("password", StringComparison.OrdinalIgnoreCase))
            || (type == typeof(PinnedSecret) && name.Contains("key", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ThePasswordMethodFilterSeesEveryForm()
    {
        var method = typeof(AttemptLimiterTests).GetMethod(nameof(FilterSample), System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        Assert.All(method.GetParameters().Where(p => p.Name != "other"), p => Assert.True(TakesAPasswordOrKey(p), p.Name));
        Assert.False(TakesAPasswordOrKey(method.GetParameters().Single(p => p.Name == "other")));
    }

    private static void FilterSample(PinnedSecret password, string newPassword, char[] passwordChars, ReadOnlySpan<char> typedPassword,
        PinnedSecret key, PinnedSecret sessionKey, string other)
    {
    }

    private string CreateTestVault()
    {
        string vault = Path.Combine(_dir, "wallets.dat");
        using PinnedSecret mp = Pw("main-password-123");
        using PinnedSecret dp = Pw("duress-password-456");
        VaultStore.Create(vault, mp, Secrets("real seed words"), dp, Secrets("decoy seed words"), new VaultCipher.Argon2Parameters(19_456, 2, 1));
        return vault;
    }

    private OpenVault OpenTestSession()
    {
        string vault = Path.Combine(_dir, "wallets.dat");
        using (PinnedSecret mp = Pw("main-password-123"))
        using (PinnedSecret dp = Pw("duress-password-456"))
        {
            VaultStore.Create(vault, mp, Secrets("real seed words"), dp, Secrets("decoy seed words"), new VaultCipher.Argon2Parameters(19_456, 2, 1));
        }

        using PinnedSecret open = Pw("main-password-123");
        return VaultStore.Load(vault).OpenSession(open)!;
    }

    private static bool DisposeAndReportOpened(OpenVault session)
    {
        session.Dispose();
        return true;
    }

    private static WalletCredentials Secrets(string mnemonic) => new()
    {
        Network = MoneroNetwork.Stagenet,
        Mnemonic = mnemonic,
        RestoreHeight = 1234,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
    };
}
