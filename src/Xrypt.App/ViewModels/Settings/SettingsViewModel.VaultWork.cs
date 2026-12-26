namespace Xrypt.App.ViewModels;

/// <summary>What Settings have under way at the vault: a password check for Save, a password change, a restore, or the
/// deletion of kept copies. Each reads the vault first and may write it seconds later, so Settings are not left meanwhile, and
/// an unlock after a system lock that took them away waits for the end (it would otherwise write back the file it read before,
/// an old password with it).</summary>
public sealed partial class SettingsViewModel
{
    private const string WaitToClose = "Wait for the task under way to finish, then close Settings.";

    private TaskCompletionSource? _vaultWork;

    /// <summary>Gets the task that ends with what is under way at the vault; a completed one while nothing is. It never
    /// fails.</summary>
    internal Task VaultWork => _vaultWork?.Task ?? Task.CompletedTask;

    private void BeginVaultWork()
    {
        Busy = true;
        _vaultWork = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private void EndVaultWork()
    {
        TaskCompletionSource? work = _vaultWork;
        _vaultWork = null;
        Busy = false;
        if (SavedMessage == WaitToClose)
        {
            SavedMessage = string.Empty;
        }

        work?.TrySetResult();
    }

    /// <summary>Whether these Settings were left. What waits for a file dialog or a question then does nothing more: another
    /// wallet, or none, can be open by the time the answer comes.</summary>
    private bool _left;

    /// <summary>Discards the typed passwords when Settings leave the screen, by Close or a lock (they are never shown
    /// again).</summary>
    internal void Leave()
    {
        _left = true;
        if (AppServices.Instance.BridgePanelHoldsTor == _holdsTor)
        {
            AppServices.Instance.BridgePanelHoldsTor = null;
        }

        ClearTypedPasswords();
    }

    /// <summary>The reason this screen holds Tor back, if any (<see cref="AppServices.BridgePanelHoldsTor"/>).</summary>
    private readonly Func<string?> _holdsTor;
}
