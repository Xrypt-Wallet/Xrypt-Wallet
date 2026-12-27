using Xrypt.Engine.Logging;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

public sealed partial class ProfileViewModel
{
    /// <summary>How long the sleep path waits for the last vault write. Windows allows a power message about
    /// two seconds, and the backends have been ended by then.</summary>
    internal static readonly TimeSpan SleepSaveBudget = TimeSpan.FromMilliseconds(1000);

    // Saves requested so far, how many of them the last save that reached the disk covered (under _saveGate), and
    // how many had been requested when the sleep write began (-1 until then). A save still waiting for its turn when
    // the key went is covered by such a write, which carried everything the profile held.
    private long _saveTickets;
    private long _savedTickets;
    private long _ticketsAtSleep = -1;

    /// <summary>Runs from the first sleep message on. Windows sends two for one sleep, which share the budget.</summary>
    private System.Diagnostics.Stopwatch? _sleepWait;

    /// <summary>The wallets that a lock is closing, which can be waiting for a payment being broadcast.</summary>
    private WalletViewModel[] _closing = [];

    /// <summary>Returns what is left of <see cref="SleepSaveBudget"/> for the message of a sleep, never less than nothing (a
    /// negative wait would last for ever).</summary>
    private TimeSpan SleepWaitLeft()
    {
        TimeSpan left = SleepSaveBudget - (_sleepWait?.Elapsed ?? TimeSpan.Zero);
        return left > TimeSpan.Zero ? left : TimeSpan.Zero;
    }

    /// <summary>Performs the part of a lock that must complete before the computer sleeps or hibernates, on the
    /// calling thread. Every backend this program runs is ended without waiting (wallets open or still opening, and
    /// the checks of add wallet, create and restore), the work waiting on them is canceled, the profile is written
    /// once more so nothing queued is lost, the vault key is zeroed and the seeds, keys and file passwords of its wallets
    /// are overwritten. Windows does not wait for the rest of the lock (shredding, saving sync progress) once the power
    /// message is answered, so this is what must be done by then. Call it on the UI thread, then call
    /// <see cref="LockAsync"/>; it can be called again, and while a lock is finishing. When the last write has not ended
    /// within <see cref="SleepSaveBudget"/>, the message is answered anyway: the key is zeroed as soon as the write ends,
    /// and the write is complete or absent (the vault file is replaced atomically), so a change that missed it is lost but
    /// never half written. Sync progress is not stored for this kind of lock, because the backends and the key are gone, so
    /// those wallets scan again from their restore height at the next unlock.</summary>
    internal void StopForSleep()
    {
        try { _cts.Cancel(); } catch (ObjectDisposedException) { } // no wallet or check starts another backend

        foreach (WalletViewModel vm in _open.Values.Concat(_closing).ToArray())
        {
            vm.KillBackendNow();
        }

        MoneroWalletService.KillAllBackendsNow();
        WipeWalletsOutsideTheVault();

        if (_session is null)
        {
            return;
        }

        bool isFirst = _sleepWait is null;
        _sleepWait ??= System.Diagnostics.Stopwatch.StartNew();
        Interlocked.CompareExchange(ref _ticketsAtSleep, Interlocked.Read(ref _saveTickets), -1); // the first time only
        FinalSave result = _session.SaveThenDispose(SleepWaitLeft());
        if (isFirst && result == FinalSave.NotInTime)
        {
            Log.Warn("The last vault save before sleep did not finish in time.");
        }
        else if (isFirst && result == FinalSave.Failed)
        {
            Log.Warn("The last vault save before sleep failed.");
        }
    }

    /// <summary>Returns whether a write that reached the disk carried the change of the save numbered
    /// <paramref name="ticket"/>, whose own turn came after the session closed. The write before sleep may still be running,
    /// and is waited for.</summary>
    private async Task<bool> IsSavedByAnotherAsync(OpenVault session, long ticket) =>
        ticket <= _savedTickets
        || (ticket <= Interlocked.Read(ref _ticketsAtSleep)
            && await Task.Run(() => session.SaveThenDispose(Timeout.InfiniteTimeSpan)) == FinalSave.Saved);
}
