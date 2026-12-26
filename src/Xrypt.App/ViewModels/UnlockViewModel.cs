using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.App.Controls;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

public sealed partial class UnlockViewModel : ViewModelBase
{
    private readonly Task _closing;
    private readonly AttemptLimiter _guard;
    private readonly WaitCountdown _countdown;

    /// <param name="closing">The remainder of the last lock; the vault opens again only after it
    /// completes.</param> <param name="guard">The wrong password counter (the app's own unless a check
    /// supplies one).</param>
    public UnlockViewModel(Task? closing = null, AttemptLimiter? guard = null)
    {
        _closing = closing ?? Task.CompletedTask;
        _guard = guard ?? AppServices.Instance.AttemptLimiter;
        _countdown = new WaitCountdown(_guard, waiting => IsWaiting = waiting);
        IsMissing = !_guard.DestroyPending && VaultStore.IsMissingWithRecovery(AppServices.Instance.VaultPath);
        RefreshGuard();
    }

    /// <summary>Gets the characters of the password field, in memory the app zeroes and never as a
    /// string.</summary>
    public SecretText Password { get; } = new();

    [ObservableProperty]
    private string _error = string.Empty;

    [ObservableProperty] private bool _canRecover;

    /// <summary>Gets whether the vault file is gone while a copy of it is still there. The password then restores that
    /// copy, since there is no file it could replace.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RecoverText))]
    private bool _isMissing;

    /// <summary>Gets the sentence above the restore button.</summary>
    public string RecoverText => IsMissing
        ? "Your vault file is missing, but a copy of it is still here. Enter your password to restore and open it."
        : "Enter your password to restore the copy. Recent changes may be missing.";

    partial void OnIsMissingChanged(bool value) => CanRecover = value;

    /// <summary>Raised when the user sets up a new vault in place of the missing one, whose copy is kept.</summary>
    public event Action? NewVaultRequested;

    [RelayCommand]
    private void SetUpNewVault()
    {
        if (IsMissing && CanType)
        {
            NewVaultRequested?.Invoke();
        }
    }

    [RelayCommand]
    private Task RecoverAsync() => CanRecover ? TryUnlockAsync(recover: true) : Task.CompletedTask;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanType))]
    private bool _busy;

    /// <summary>Gets whether wrong passwords imposed a wait. The field and the button are disabled and no reason is
    /// shown, because the lock screen reveals nothing.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanType))]
    private bool _isWaiting;

    /// <summary>Gets whether a destroy is due or running. Like a wait it is silent, and no password is accepted until
    /// the app moves on.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanType))]
    [NotifyPropertyChangedFor(nameof(HasPendingRequest))]
    private bool _held;

    // The files go one after another during a destroy, so a missing vault says nothing then, and offering its copy would
    // show what is going on.
    partial void OnHeldChanged(bool value)
    {
        if (value)
        {
            IsMissing = false;
            CanRecover = false;
        }
    }

    /// <summary>Gets whether the field and the button accept a password: not during a check, a wait or a
    /// destroy.</summary>
    public bool CanType => !Busy && !IsWaiting && !Held;

    /// <summary>Gets the footer line about locking, from Settings (0 minutes means the idle lock is
    /// off).</summary>
    public static string AutoLockNote => AppServices.Instance.Settings.AutoLockMinutes is int minutes and > 0
        ? $"Locks itself after {minutes} min without use"
        : "Automatic locking is off";

    /// <summary>Gets the footer line about the lock shortcut.</summary>
    public static string LockShortcutNote => $"{Shortcuts.Command}+L locks";

    /// <summary>Raised on a correct password with the opened profile. It carries no real or decoy
    /// signal, because the vault has none.</summary>
    public event Action<OpenVault>? Unlocked;

    /// <summary>Raised when this wrong password reached the automatic destroy count; the shell destroys the vault with
    /// this guard.</summary>
    public event Action<AttemptLimiter>? DestroyDue;

    /// <summary>Gets the payment request (from a monero: link or the browser) waiting for the
    /// unlock.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPendingRequest))]
    private string _pendingRequestNote = string.Empty;

    /// <summary>Hidden while held, because no unlock is coming for the request to wait
    /// for.</summary>
    public bool HasPendingRequest => PendingRequestNote.Length > 0 && !Held;

    /// <summary>Raised when the user discarded the waiting request.</summary>
    public event Action? PendingRequestDismissed;

    [RelayCommand]
    private void DismissPendingRequest()
    {
        PendingRequestNote = string.Empty;
        PendingRequestDismissed?.Invoke();
    }

    [RelayCommand]
    private Task UnlockAsync() => TryUnlockAsync(recover: IsMissing);

    private async Task TryUnlockAsync(bool recover)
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

        Busy = true;
        char[]? chars = null;
        try
        {
            // Pinned, because the copy may wait for the save of the last lock below, and a copy moved
            // by the GC in the meantime would leave the password where nothing zeroes it.
            chars = Password.ToPinnedArray();
            Password.Clear(); // clear the field immediately

            // The last lock may still be writing its final save, so the file is opened only after
            // that.
            await _closing;

            OpenVault? session = null;
            PasswordCheck check = await Task.Run(() =>
            {
                // Ownership of the password characters is taken first (FromPassword zeroes them), so a Load that
                // throws on a missing or damaged vault cannot leave the password on the heap. An unreadable vault
                // is detected before a password attempt. See AttemptLimiter.Check for errors during verification.
                using var pw = PinnedSecret.FromPassword(chars);
                if (recover)
                {
                    var result = VaultStore.RecoverSession(AppServices.Instance.VaultPath, pw, _guard);
                    session = result.Session;
                    return result.Check;
                }

                var mgr = VaultStore.Load(AppServices.Instance.VaultPath);
                return _guard.Check(pw, p => (session = mgr.OpenSession(p)) is not null);
            });

            if (check.IsRight && session is not null)
            {
                if (_left)
                {
                    // Settings (or another screen) opened while the password was checked. The wallet does not open
                    // behind it; the next lock screen asks for the password again.
                    session.Dispose();
                    return;
                }

                Unlocked?.Invoke(session);
                return;
            }

            // Generic on purpose. Nothing may hint at a duress password, a wait, a count or a destroy.
            Error = "Wrong password.";
            if (check.Verdict == CheckVerdict.DestroyDue && DestroyDue is { } destroy)
            {
                Held = true; // the vault is destroyed now, silently, and no further password is accepted here
                destroy(_guard);
            }
        }
        catch (Exception ex)
        {
            Xrypt.Engine.Logging.Log.Error("Unlock failed", ex);
            // A counter that cannot be written reveals nothing about counting here, because the lock screen
            // shows no count.
            IsMissing = VaultStore.IsMissingWithRecovery(AppServices.Instance.VaultPath);
            CanRecover = (recover || ex is InvalidDataException or FileNotFoundException) && VaultStore.CanRecover(AppServices.Instance.VaultPath);
            Error = ex is InvalidDataException or FileNotFoundException or IOException and not IOException { Message: AttemptLimiter.CannotSave }
                ? ex.Message + (IsDamagedForGood(ex) ? NoCopyText : string.Empty)
                : "The vault could not be opened.";
        }
        finally
        {
            // FromPassword zeroes the copy once it owns it. This clear covers a throw before that point, as the
            // Settings gate does, so the vault password is never left in pinned memory.
            if (chars is not null)
            {
                Array.Clear(chars);
            }

            Busy = false;
            RefreshGuard();
        }
    }

    /// <summary>What to do when the file is damaged and has no usable copy: Settings asks for the password, which cannot be
    /// checked against that file, so its Restore from backup is out of reach until the file is moved.</summary>
    private const string NoCopyText = " Close Xrypt, move wallets.dat to another folder and start Xrypt again. " +
        "Then restore a backup (Settings, Vault & backup) or import your seed.";

    /// <summary>Returns whether the file itself cannot be read and nothing here can replace it. A file of a newer version is
    /// whole, and needs an update instead.</summary>
    private bool IsDamagedForGood(Exception ex) => !CanRecover && ex is InvalidDataException
        && (ex.Message.StartsWith("The vault file is damaged", StringComparison.Ordinal)
            || ex.Message.StartsWith("The vault header is damaged", StringComparison.Ordinal)
            || ex.Message.StartsWith("This is not a Xrypt file", StringComparison.Ordinal));

    /// <summary>Gets the password check under way, or a completed task.</summary>
    internal Task UnderWay => Task.WhenAll(UnlockCommand.ExecutionTask ?? Task.CompletedTask, RecoverCommand.ExecutionTask ?? Task.CompletedTask);

    private bool _left;

    /// <summary>Discards the input and stops the countdown when the screen is left (it is never shown
    /// again). A password still being checked then opens nothing.</summary>
    internal void Leave()
    {
        _left = true;
        Password.Clear();
        _countdown.Leave();
    }

    /// <summary>Refreshes the wait from the guard (a check calls this after moving its
    /// clock).</summary>
    internal void RefreshGuard() => _countdown.Refresh();
}
