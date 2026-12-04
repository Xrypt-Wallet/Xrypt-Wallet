using System.Reflection;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>M1-01, OH1-04 and OH1-08: the guard of the lock screen keeps no digest of a refused password, because a
/// digest beside its key is a verifier at the cost of one HMAC in the one state where memory holds no other secret.
/// A session guard still refuses a repeat at once, over the bytes a check tries first, and zeroes its digests when
/// told to forget them at lock.</summary>
public class M101LockScreenDigestTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-m101-").FullName;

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

    private AttemptLimiter CreateLimiter()
    {
        var guard = new AttemptLimiter(Path.Combine(_dir, "attempts.json"));
        guard.ConfigureNowForTesting(Slowdown.Off, 0);
        return guard;
    }

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private static T Field<T>(AttemptLimiter guard, string name) =>
        (T)typeof(AttemptLimiter).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(guard)!;

    [Fact]
    public void LockScreenGuardHoldsNoDigestOrKeyAfterAWrongPassword()
    {
        AttemptLimiter guard = CreateLimiter();
        for (int i = 0; i < 2; i++)
        {
            using PinnedSecret typo = Pw("main-password-12");
            GuardResult begun = guard.Begin(typo);
            Assert.Equal(GuardKind.Proceed, begun.Kind); // the repeat is checked and counted again
            Assert.Equal(FailOutcome.Wrong, begun.Attempt!.Failed());
        }

        Assert.Equal(2, guard.Failures);
        Assert.Null(typeof(AttemptLimiter).GetField("_digestKey", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(guard));
        Assert.Empty(Field<List<byte[]>>(guard, "_refusedDigests"));
    }

    [Fact]
    public void LockScreenGuardChecksAgainAPasswordRefusedEarlier()
    {
        // OH1-08: a vault replaced or repaired outside the program may open with a password refused before.
        AttemptLimiter guard = CreateLimiter();
        using (PinnedSecret pw = Pw("right-after-repair"))
        {
            Assert.Equal(CheckVerdict.Wrong, guard.Check(pw, _ => false).Verdict);
        }

        using (PinnedSecret pw = Pw("right-after-repair"))
        {
            Assert.Equal(CheckVerdict.Right, guard.Check(pw, _ => true).Verdict);
        }
    }

    [Fact]
    public void SessionGuardRefusesARepeatAndZeroesItsDigestsWhenForgetting()
    {
        AttemptLimiter session = CreateLimiter().CreateSessionGuard();
        using (PinnedSecret pw = Pw("in-session-typo"))
        {
            Assert.Equal(CheckVerdict.Wrong, session.Check(pw, _ => false).Verdict);
        }

        using (PinnedSecret pw = Pw("in-session-typo"))
        {
            Assert.Equal(GuardKind.KnownWrong, session.Begin(pw).Kind);
        }

        List<byte[]> digests = Field<List<byte[]>>(session, "_refusedDigests");
        byte[] kept = Assert.Single(digests);
        Assert.Contains(kept, b => b != 0);

        session.ForgetRefused(); // what the profile does at lock
        Assert.Empty(digests);
        Assert.All(kept, b => Assert.Equal(0, b));
    }

    [Fact]
    public void SessionGuardTellsTypedFormsApart()
    {
        // OH1-04: the digest covers the bytes a check tries first, so a decomposed typing, which can open a vault
        // keyed from it, is checked even after the composed typing of the same visible password was refused.
        AttemptLimiter session = CreateLimiter().CreateSessionGuard();
        using (PinnedSecret composed = Pw("caf\u00E9-secret-77"))
        {
            Assert.Equal(CheckVerdict.Wrong, session.Check(composed, _ => false).Verdict);
        }

        using (PinnedSecret decomposed = Pw("cafe\u0301-secret-77"))
        {
            Assert.Equal(CheckVerdict.Right, session.Check(decomposed, _ => true).Verdict);
        }

        // The exact same typing refused twice is still refused at once.
        using (PinnedSecret decomposed = Pw("cafe\u0301-secret-77"))
        {
            Assert.Equal(CheckVerdict.Wrong, session.Check(decomposed, _ => false).Verdict);
        }

        using (PinnedSecret decomposed = Pw("cafe\u0301-secret-77"))
        {
            Assert.Equal(GuardKind.KnownWrong, session.Begin(decomposed).Kind);
        }
    }
}
