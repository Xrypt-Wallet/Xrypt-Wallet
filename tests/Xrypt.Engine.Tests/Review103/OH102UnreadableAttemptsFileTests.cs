using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>OH1-02: an attempts.json that exists but cannot be read at start is left as it is, and nothing is checked
/// until it reads again, instead of being replaced with Standard and auto-destroy off.</summary>
public class OH102UnreadableAttemptsFileTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-oh102-").FullName;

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

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    /// <summary>Opens the file without sharing, as a backup or scanner may (an exclusive flock on Unix).</summary>
    private FileStream Hold() => new(StatePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

    private static byte[] ReadThrough(FileStream held)
    {
        held.Position = 0;
        byte[] bytes = new byte[held.Length];
        held.ReadExactly(bytes);
        return bytes;
    }

    [Fact]
    public void HeldFileAtStartKeepsStrictAndAutoDestroyAndRefusesChecks()
    {
        new AttemptLimiter(StatePath).Configure(Slowdown.Strict, 20);

        AttemptLimiter guard;
        using (FileStream held = Hold())
        {
            byte[] before = ReadThrough(held);
            guard = new AttemptLimiter(StatePath);

            using (PinnedSecret pw = Pw("typed-while-held"))
            {
                IOException refused = Assert.Throws<IOException>(() => guard.Begin(pw));
                Assert.Equal(AttemptLimiter.CannotSave, refused.Message);
            }

            Assert.Throws<IOException>(() => guard.Configure(Slowdown.Off, 0));
            Assert.Equal(before, ReadThrough(held)); // nothing was written over it
        }

        Assert.True(File.Exists(StatePath));
        using (PinnedSecret pw = Pw("typed-after"))
        {
            GuardResult begun = guard.Begin(pw);
            Assert.Equal(GuardKind.Proceed, begun.Kind);
            Assert.Equal(FailOutcome.Wrong, begun.Attempt!.Failed());
        }

        Assert.Equal((Slowdown.Strict, 20, 1), (guard.Slowdown, guard.DestroyAfter, guard.Failures));
        var restarted = new AttemptLimiter(StatePath);
        Assert.Equal((Slowdown.Strict, 20, 1), (restarted.Slowdown, restarted.DestroyAfter, restarted.Failures));
    }

    [Fact]
    public void UnfinishedDestroyReadLateHoldsChecksUntilTheNextStart()
    {
        var first = new AttemptLimiter(StatePath);
        first.Configure(Slowdown.Standard, 5);
        first.MarkDestroyPending();

        AttemptLimiter guard;
        using (Hold())
        {
            guard = new AttemptLimiter(StatePath);
            Assert.False(guard.DestroyPending); // unknown at start, so the app does not resume the destroy now
        }

        using (PinnedSecret pw = Pw("main-password-123"))
        {
            Assert.Throws<IOException>(() => guard.Begin(pw));
        }

        Assert.True(guard.DestroyPending);
        Assert.True(new AttemptLimiter(StatePath).DestroyPending); // the next start completes it
    }

    [Fact]
    public void DamagedContentStillCountsTheFreeTriesAsUsed()
    {
        File.WriteAllText(StatePath, "{\"v\":1,\"failures\":2}}");
        var guard = new AttemptLimiter(StatePath);
        Assert.Equal(AttemptLimiter.FreeTries(Slowdown.Standard), guard.Failures);
        using PinnedSecret pw = Pw("first-try");
        Assert.Equal(GuardKind.Wait, guard.Begin(pw).Kind);
    }
}
