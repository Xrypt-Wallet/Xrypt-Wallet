using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.App.Controls;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>Guards Settings while the vault is locked. Settings decide what the next unlock does (which
/// program receives the seeds, how it reaches its node, when the wallet locks), so with a vault on this
/// computer they open only after one of its passwords. Either password opens them in the same way, and the
/// check writes nothing to the vault, so a duress password typed here does not wipe anything. A wrong
/// password counts together with those of the lock screen, because the gate is another place to
/// guess.</summary>
public sealed partial class SettingsGateViewModel : ViewModelBase
{
    private readonly string _vaultPath;
    private readonly Task _closing;
    private readonly AttemptLimiter _guard;
    private readonly WaitCountdown _countdown;

    /// <param name="closing">The remainder of the last lock; the vault is read only after it completes.</param> <param
    /// name="guard">The wrong password counter shared with the lock screen (the app's own unless a check supplies
    /// one).</param>
    public SettingsGateViewModel(string vaultPath, Task? closing = null, AttemptLimiter? guard = null)
    {
        _vaultPath = vaultPath;
        _closing = closing ?? Task.CompletedTask;
        _guard = guard ?? AppServices.Instance.AttemptLimiter;
        _countdown = new WaitCountdown(_guard, waiting => IsWaiting = waiting);
        RefreshGuard();
    }

    /// <summary>Gets the characters of the password field, in memory the app zeroes and never as a
    /// string.</summary>
    public SecretText Password { get; } = new();

    [ObservableProperty] private string _error = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanType))]
    [NotifyPropertyChangedFor(nameof(CanGoBack))]
    [NotifyCanExecuteChangedFor(nameof(BackCommand))]
    private bool _busy;

    /// <summary>Gets whether wrong passwords imposed a wait. The field and the button are disabled and no reason is
    /// shown.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanType))]
    private bool _isWaiting;

    /// <summary>Gets whether a destroy is due or running. Like a wait it is silent, and no password is accepted until
    /// the app moves on.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanType))]
    [NotifyPropertyChangedFor(nameof(CanGoBack))]
    [NotifyCanExecuteChangedFor(nameof(BackCommand))]
    private bool _held;

    public bool CanType => !Busy && !IsWaiting && !Held;

    /// <summary>Gets whether Back is available. It is disabled while a password is being checked (the result, including
    /// a destroy, belongs to this screen) and while a destroy is due or running, so no exit from the gate can drop one
    /// or lead to another password screen.</summary>
    public bool CanGoBack => !Busy && !Held;

    /// <summary>Raised when the password opened the vault and Settings may open.</summary>
    public event Action? Opened;

    /// <summary>Raised when this wrong password reached the automatic destroy count (the gate is a second place to
    /// guess); the shell destroys the vault with this guard.</summary>
    public event Action<AttemptLimiter>? DestroyDue;

    /// <summary>Raised when the user went back without opening Settings.</summary>
    public event Action? Canceled;

    [RelayCommand]
    private async Task OpenAsync()
    {
        if (IsWaiting || Busy || Held)
        {
            return; // the field and the button stay disabled meanwhile (Enter still arrives here), and the current message stays
        }

        Error = string.Empty;

        if (Password.IsEmpty)
        {
            Error = "Type your password.";
            return;
        }

        char[] chars = Password.ToPinnedArray(); // pinned, because it waits for the save of the last lock
        Password.Clear(); // clear the field immediately
        Busy = true;
        try
        {
            await _closing;
            PasswordCheck check = await Task.Run(() =>
            {
                using PinnedSecret pw = PinnedSecret.FromPassword(chars); // takes ownership of the characters and zeroes them
                VaultStore vault = VaultStore.LoadForPasswordCheck(_vaultPath); // an unreadable vault is not a wrong password
                return _guard.Check(pw, vault.CheckPassword);
            });
            if (check.IsRight)
            {
                Opened?.Invoke();
            }
            else
            {
                Error = "Wrong password.";
                if (check.Verdict == CheckVerdict.DestroyDue && DestroyDue is { } destroy)
                {
                    Held = true; // the vault is destroyed now, silently, and no further password is accepted here
                    destroy(_guard);
                }
            }
        }
        catch (Exception ex)
        {
            Log.Error("Checking the password for Settings failed", ex);
            // A counter that cannot be written reveals nothing about counting here, because the gate
            // shows no count.
            Error = ex is IOException { Message: AttemptLimiter.CannotSave } ? "The vault could not be opened." : "The password could not be checked: " + ex.Message;
        }
        finally
        {
            Array.Clear(chars);
            Busy = false;
            RefreshGuard();
        }
    }

    /// <summary>Discards the input and stops the countdown when the screen is left (it is never shown
    /// again).</summary>
    internal void Leave()
    {
        Password.Clear();
        _countdown.Leave();
    }

    /// <summary>Refreshes the wait from the guard (a check calls this after moving its
    /// clock).</summary>
    internal void RefreshGuard() => _countdown.Refresh();

    [RelayCommand(CanExecute = nameof(CanGoBack))]
    private void Back()
    {
        if (!CanGoBack)
        {
            return; // Esc, or a direct call while the button is disabled
        }

        Password.Clear(); // the input is not used, so zero it now instead of at the next lock
        Canceled?.Invoke();
    }
}
