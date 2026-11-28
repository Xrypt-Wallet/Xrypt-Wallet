using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks how the files of a secure wallet are held between their take from the backend and their write to the
/// picked folder: kept after a failed write, written by a second close, zeroed afterwards, and never zeroed while a
/// write that overlaps a lock is still reading them.
/// </summary>
public class HeldWalletFilesTests
{
    private static WalletFiles NewFiles() => new([1, 2, 3], [4, 5, 6, 7], "5abc");

    private static bool IsZero(WalletFiles files) => files.Keys.All(b => b == 0) && files.Cache.All(b => b == 0);

    [Fact]
    public async Task FailedWriteKeepsFilesAndSecondCloseWritesThenZeroes()
    {
        var held = new HeldWalletFiles();
        WalletFiles files = NewFiles();
        int takes = 0;
        var written = new List<byte[]>();
        int writes = 0;

        Task<WalletFiles?> Take()
        {
            takes++;
            return Task.FromResult<WalletFiles?>(files);
        }

        void Write(WalletFiles f)
        {
            if (++writes == 1)
            {
                throw new IOException("unplugged");
            }

            written.Add(f.Keys.ToArray());
        }

        (KeepOutcome first, Exception? failure) = await held.KeepAsync(Take, Write);
        Assert.Equal(KeepOutcome.WriteFailed, first);
        Assert.IsType<IOException>(failure);
        Assert.True(held.IsHolding);
        Assert.False(IsZero(files)); // held for the next attempt, since the backend no longer has the wallet open

        (KeepOutcome second, _) = await held.KeepAsync(Take, Write);
        Assert.Equal(KeepOutcome.Done, second);
        Assert.Equal(1, takes); // taken once, written from the held copy
        Assert.Equal(new byte[] { 1, 2, 3 }, Assert.Single(written));
        Assert.True(held.IsKept);
        Assert.False(held.IsHolding);
        Assert.True(IsZero(files));

        (KeepOutcome third, _) = await held.KeepAsync(Take, Write);
        Assert.Equal(KeepOutcome.Done, third);
        Assert.Equal(2, writes); // kept once, not again when the screen goes away
    }

    [Fact]
    public async Task FailedTakeIsTriedAgainOnNextClose()
    {
        var held = new HeldWalletFiles();
        WalletFiles files = NewFiles();
        int takes = 0;
        Task<WalletFiles?> Take() => ++takes == 1 ? throw new TimeoutException() : Task.FromResult<WalletFiles?>(files);

        (KeepOutcome first, Exception? failure) = await held.KeepAsync(Take, _ => { });
        Assert.Equal(KeepOutcome.TakeFailed, first);
        Assert.IsType<TimeoutException>(failure);

        (KeepOutcome second, _) = await held.KeepAsync(Take, _ => { });
        Assert.Equal(KeepOutcome.Done, second);
        Assert.Equal(2, takes);
        Assert.True(IsZero(files));
    }

    [Fact]
    public async Task DiscardZeroesHeldFilesAndStopsLaterWrites()
    {
        var held = new HeldWalletFiles();
        WalletFiles files = NewFiles();
        int writes = 0;
        void Write(WalletFiles f)
        {
            writes++;
            throw new IOException("unplugged");
        }

        await held.KeepAsync(() => Task.FromResult<WalletFiles?>(files), Write);
        Assert.False(IsZero(files));

        await held.DropAsync();
        Assert.True(IsZero(files));
        Assert.False(held.IsHolding);

        (KeepOutcome after, _) = await held.KeepAsync(() => Task.FromResult<WalletFiles?>(NewFiles()), Write);
        Assert.Equal(KeepOutcome.Done, after);
        Assert.Equal(1, writes);
    }

    [Fact]
    public async Task LockDuringCloseWaitsForTheWriteAndNeverZeroesItEarly()
    {
        var held = new HeldWalletFiles();
        WalletFiles files = NewFiles();
        var writing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new ManualResetEventSlim();
        int writes = 0;
        bool sawZeroes = false;

        void Write(WalletFiles f)
        {
            Interlocked.Increment(ref writes);
            writing.TrySetResult();
            release.Wait(TimeSpan.FromSeconds(10));
            sawZeroes |= IsZero(f);
        }

        Task<(KeepOutcome, Exception?)> close = held.KeepAsync(() => Task.FromResult<WalletFiles?>(files), Write);
        await writing.Task.WaitAsync(TimeSpan.FromSeconds(10));

        // A lock arrives while the close is writing: it tries to keep the files and then gives them up.
        Task<(KeepOutcome, Exception?)> lockKeep = held.KeepAsync(() => Task.FromResult<WalletFiles?>(files), Write);
        Task lockDrop = held.DropAsync();
        await Task.Delay(100);
        Assert.False(lockKeep.IsCompleted);
        Assert.False(lockDrop.IsCompleted);
        Assert.False(IsZero(files));
        Assert.Equal(1, writes);

        release.Set();
        Assert.Equal(KeepOutcome.Done, (await close).Item1);
        Assert.Equal(KeepOutcome.Done, (await lockKeep).Item1);
        await lockDrop;

        Assert.False(sawZeroes);
        Assert.Equal(1, writes); // the second caller saw the files kept and wrote nothing
        Assert.True(held.IsKept);
        Assert.True(IsZero(files));
    }

    [Fact]
    public async Task CheckFilesAreTakenEveryTimeAndZeroedEachTime()
    {
        var held = new HeldWalletFiles();
        var taken = new List<WalletFiles>();
        Task<WalletFiles?> Take()
        {
            WalletFiles f = NewFiles();
            taken.Add(f);
            return Task.FromResult<WalletFiles?>(f);
        }

        (KeepOutcome first, _) = await held.KeepAsync(Take, _ => throw new IOException("x"), isHeld: false);
        (KeepOutcome second, _) = await held.KeepAsync(Take, _ => { }, isHeld: false);

        Assert.Equal(KeepOutcome.WriteFailed, first);
        Assert.Equal(KeepOutcome.Done, second);
        Assert.Equal(2, taken.Count);
        Assert.All(taken, f => Assert.True(IsZero(f)));
        Assert.False(held.IsHolding);
    }
}
