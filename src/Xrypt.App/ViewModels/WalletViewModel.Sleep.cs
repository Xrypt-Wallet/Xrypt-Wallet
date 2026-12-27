namespace Xrypt.App.ViewModels;

public sealed partial class WalletViewModel
{
    /// <summary>Stops the work of this wallet and ends its backend process at once, without waiting, because
    /// the computer is about to sleep. The lock that follows stops it properly and shreds its files.</summary>
    internal void KillBackendNow()
    {
        HideForLock();
        try { _cts.Cancel(); } catch (ObjectDisposedException) { } // a wallet still opening starts no backend after this
        ForgetPartsNotHandedOver(); // the save before the sleep is the last one, and nothing more is handed over
        _secure?.Dispose(); // a secure wallet not started yet (waiting for Tor, for example) holds its typed keys, which are zeroed before the sleep
        _wallet.KillBackendNow();
    }

    /// <summary>Takes the seed, the keys and the typed passwords off the screen of this wallet, as a lock begins.</summary>
    internal void HideForLock()
    {
        WipeRevealedSecrets();
        RevealPassword.Clear();
        RemovePassword.Clear();
    }
}
