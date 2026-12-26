using Xrypt.Engine.Logging;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

public sealed partial class ProfileViewModel
{
    /// <summary>How long the sleep path waits for the last vault write. Windows allows a power message about
    /// two seconds, and the backends have been ended by then.</summary>
    internal static readonly TimeSpan SleepSaveBudget = TimeSpan.FromMilliseconds(1000);

    // Saves requested so far, and the number the sleep write covered (-1 until it has run). A save still
    // waiting for its turn when the key went is covered by that write, which carried everything the profile
    // held.
    private long _saveTickets;
    private long _savedForSleep = -1;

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

        foreach (WalletViewModel vm in _open.Values.ToArray())
        {
            vm.KillBackendNow();
        }

        MoneroWalletService.KillAllBackendsNow();
        WipeWalletsOutsideTheVault();

        if (_session is null)
        {
            return;
        }

        long asked = Interlocked.Read(ref _saveTickets);
        FinalSave result = _session.SaveThenDispose(SleepSaveBudget);
        switch (result)
        {
            case FinalSave.Saved:
                Interlocked.CompareExchange(ref _savedForSleep, asked, -1); // the first time only
                break;
            case FinalSave.NotInTime:
                Log.Warn("The last vault save before sleep did not finish in time.");
                break;
            default:
                Log.Warn("The last vault save before sleep failed.");
                break;
        }
    }
}
