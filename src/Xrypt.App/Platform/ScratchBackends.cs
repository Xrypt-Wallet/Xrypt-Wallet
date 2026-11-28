namespace Xrypt.App;

/// <summary>Work that briefly starts its own monero-wallet-rpc outside any open wallet: a seed
/// being generated or an import being checked. Each runs under a token that the app exit cancels
/// and that its owner (the open vault, for the add wallet screen) cancels when it locks; both then
/// wait for the work to end, which stops its backend and shreds its folder. Without this, a
/// generation or check started just before a lock or exit would keep running with its backend after
/// its screen was gone.</summary>
public sealed class ScratchBackends
{
    private readonly CancellationTokenSource _exit = new();
    private readonly object _gate = new();
    private readonly List<(Task Work, CancellationToken Owner)> _running = new();

    /// <summary>Runs <paramref name="work"/> under a token canceled by the app exit or by <paramref
    /// name="owner"/>. Throws <see cref="OperationCanceledException"/> when either is already
    /// canceled.</summary>
    public async Task<T> RunAsync<T>(Func<CancellationToken, Task<T>> work, CancellationToken owner = default)
    {
        ArgumentNullException.ThrowIfNull(work);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(owner, _exit.Token);
        linked.Token.ThrowIfCancellationRequested();
        Task<T> task = work(linked.Token);
        (Task, CancellationToken) entry = (task, owner);
        lock (_gate)
        {
            _running.Add(entry);
        }

        try
        {
            return await task;
        }
        finally
        {
            lock (_gate)
            {
                _running.Remove(entry);
            }
        }
    }

    /// <summary>Waits for the work started for <paramref name="owner"/> to end (its owner cancels it
    /// first).</summary>
    public Task WhenEndedAsync(CancellationToken owner) => WhenEndedAsync(r => r.Owner == owner);

    /// <summary>Cancels all of it and waits for it to end because the app is exiting.</summary>
    public Task StopAllAsync()
    {
        _exit.Cancel();
        return WhenEndedAsync(_ => true);
    }

    private async Task WhenEndedAsync(Func<(Task Work, CancellationToken Owner), bool> which)
    {
        Task[] work;
        lock (_gate)
        {
            work = _running.Where(which).Select(r => r.Work).ToArray();
        }

        foreach (Task t in work)
        {
            try
            {
                await t.ConfigureAwait(false);
            }
            catch
            {
                // Its outcome is reported to whoever started it; here it only needs to have ended.
            }
        }
    }
}
