namespace Xrypt.Engine.Money;

/// <summary>The outcome of <see cref="HeldWalletFiles.KeepAsync"/>.</summary>
public enum KeepOutcome
{
    /// <summary>The files were written, or there was nothing to write (already kept, given up, or no files).</summary>
    Done,

    /// <summary>The files could not be taken from the backend.</summary>
    TakeFailed,

    /// <summary>The files were taken but could not be written; they stay held for the next attempt.</summary>
    WriteFailed,
}

/// <summary>
/// Holds the files of a secure wallet between their take from the backend and a successful write to the picked folder.
/// Taking them closes the wallet in its backend, so after a failed write they are kept here for the next attempt.
/// One call runs at a time: a close, a retry, a lock and giving up wait for each other, so a write never reads
/// buffers that another caller has zeroed. The buffers are zeroed after the write succeeds and when the files are given up.
/// </summary>
public sealed class HeldWalletFiles
{
    private readonly object _sync = new();
    private Task _tail = Task.CompletedTask;
    private WalletFiles? _held;
    private volatile bool _isDropped;

    /// <summary>Gets whether the files reached the folder.</summary>
    public bool IsKept { get; private set; }

    /// <summary>Gets whether a call with a time limit gave up on a write that has not ended. The files are zeroed when it
    /// does.</summary>
    public bool IsLate { get; private set; }

    /// <summary>Gets whether files are held after a failed write (for the tests).</summary>
    internal bool IsHolding => _held is not null;

    /// <summary>Marks the files as given up without waiting, so no later call writes them. <see cref="DropAsync"/>
    /// still zeroes what is held.</summary>
    public void Forgo() => _isDropped = true;

    /// <summary>
    /// Writes the files with <paramref name="write"/>, once. When <paramref name="isHeld"/> is true, they are taken with
    /// <paramref name="take"/> only if none are held yet, and are kept after a failed write; otherwise they are taken on
    /// every call and zeroed after it. The result carries the exception of a failed take or write.
    /// The calls run on the caller's context, so <paramref name="take"/> may touch the screen.
    /// <para>
    /// With a <paramref name="limit"/>, for a lock, the call waits no longer than that for an earlier call to end, and no
    /// longer than that for its own write, because a drive that stops answering never ends one. It then returns
    /// <see cref="KeepOutcome.WriteFailed"/> with a <see cref="TimeoutException"/>, the write ends by itself if it ever
    /// does, nothing is written after it, and the files are zeroed then (<see cref="IsLate"/>).
    /// </para>
    /// </summary>
    public async Task<(KeepOutcome Outcome, Exception? Failure)> KeepAsync(
        Func<Task<WalletFiles?>> take, Action<WalletFiles> write, bool isHeld = true, TimeSpan? limit = null)
    {
        ArgumentNullException.ThrowIfNull(take);
        ArgumentNullException.ThrowIfNull(write);
        var begun = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var taken = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<(KeepOutcome, Exception?)> keep = OneAtATimeAsync<(KeepOutcome, Exception?)>(async () =>
        {
            begun.SetResult();
            if (IsKept || _isDropped)
            {
                return (KeepOutcome.Done, null);
            }

            WalletFiles? files;
            if (isHeld)
            {
                try
                {
                    _held ??= await take();
                }
                catch (Exception ex)
                {
                    return (KeepOutcome.TakeFailed, ex);
                }

                files = _held;
            }
            else
            {
                files = await take();
            }

            if (files is null)
            {
                return (KeepOutcome.Done, null);
            }

            taken.SetResult();
            try
            {
                await Task.Run(() => write(files));
                IsKept = true;
                return (KeepOutcome.Done, null);
            }
            catch (Exception ex)
            {
                return (KeepOutcome.WriteFailed, ex);
            }
            finally
            {
                if (!isHeld || IsKept)
                {
                    files.Dispose();
                    if (isHeld)
                    {
                        _held = null;
                    }
                }
            }
        });

        if (limit is { } most)
        {
            // The take between the two has a limit of its own.
            bool isInTime = await Task.WhenAny(begun.Task, keep, Task.Delay(most)) is var first && (first == begun.Task || first == keep);
            if (isInTime)
            {
                await Task.WhenAny(taken.Task, keep);
                isInTime = await Task.WhenAny(keep, Task.Delay(most)) == keep;
            }

            if (!isInTime)
            {
                IsLate = true;
                _ = DropAsync(); // waits for the write, then zeroes what is still held
                return (KeepOutcome.WriteFailed, new TimeoutException("The drive did not answer in time."));
            }
        }

        return await keep;
    }

    /// <summary>Gives the files up and zeroes those held, after any call in progress has finished.</summary>
    public async Task DropAsync()
    {
        _isDropped = true;
        await OneAtATimeAsync(() =>
        {
            _held?.Dispose();
            _held = null;
            return Task.FromResult(true);
        });
    }

    /// <summary>Runs <paramref name="work"/> after every call that started before it has finished. Each call waits on the
    /// one before it, so nothing here needs disposing.</summary>
    private async Task<T> OneAtATimeAsync<T>(Func<Task<T>> work)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task previous;
        lock (_sync)
        {
            previous = _tail;
            _tail = done.Task;
        }

        try
        {
            await previous;
            return await work();
        }
        finally
        {
            done.SetResult();
        }
    }
}
