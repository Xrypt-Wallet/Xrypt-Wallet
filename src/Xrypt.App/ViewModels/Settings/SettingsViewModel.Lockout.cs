using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>Settings, Wrong passwords. The guard stores these choices in attempts.json rather than settings.json, so a
/// damaged settings file can neither lose nor reset them. They wait for Save changes like the other choices. A choice
/// that lowers protection waits 24 hours inside the guard; the card shows it as chosen, with the time it applies and a
/// Cancel button.</summary>
public sealed partial class SettingsViewModel
{
    /// <summary>Gets or sets the slowdown: 0 Off, 1 Standard, 2 Strict (the order of <see
    /// cref="Slowdown"/>).</summary>
    [ObservableProperty] private int _lockoutSlowdown = (int)ChosenSlowdown(AppServices.Instance.AttemptLimiter);

    /// <summary>Gets a line such as "Slow down Off applies from 26 Nov 2026, 15:04 ..." while a change that lowers
    /// protection is pending, otherwise an empty string.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasLockoutPending))]
    private string _lockoutPendingText = PendingLine(AppServices.Instance.AttemptLimiter);

    /// <summary>Gets or sets whether the vault is destroyed after wrong passwords. Switching it on asks first (<see
    /// cref="DestroyConfirm"/>), and Cancel there switches it back off.</summary>
    [ObservableProperty] private bool _lockoutDestroyOn = ChosenDestroyAfter(AppServices.Instance.AttemptLimiter) > 0;

    /// <summary>Gets or sets the number of wrong passwords that triggers the destroy (5 to 100; 20
    /// until chosen).</summary>
    [ObservableProperty]
    private int _lockoutDestroyCount = ChosenDestroyAfter(AppServices.Instance.AttemptLimiter) is > 0 and var n ? n : DestroyConfirmViewModel.SuggestedCount;

    /// <summary>Gets the confirmation shown over this screen before automatic destroy is switched
    /// on.</summary>
    public DestroyConfirmViewModel DestroyConfirm { get; } = new();

    public bool HasLockoutPending => LockoutPendingText.Length > 0;

    /// <summary>Returns what the guard will hold once a pending change applies (the chosen values), otherwise what it
    /// holds now.</summary>
    private static Slowdown ChosenSlowdown(AttemptLimiter guard) => guard.Pending?.Slowdown ?? guard.Slowdown;

    private static int ChosenDestroyAfter(AttemptLimiter guard) => guard.Pending?.DestroyAfter ?? guard.DestroyAfter;

    /// <summary>Gets the count Save gives the guard: 0 while the switch is off.</summary>
    public int LockoutDestroyAfter =>
        LockoutDestroyOn ? Math.Clamp(LockoutDestroyCount, DestroyConfirmViewModel.MinCount, DestroyConfirmViewModel.MaxCount) : 0;

    /// <summary>Gets whether the destroy setting differs from the chosen one.</summary>
    public bool LockoutDestroyChanged => LockoutDestroyAfter != ChosenDestroyAfter(AppServices.Instance.AttemptLimiter);

    /// <summary>Gets whether changing automatic destroy (on, off, or a different count) needs a vault password, like
    /// other changes that outlive the session.</summary>
    public bool DestroyChangeNeedsPassword => VaultExists && !_passwordChecked && LockoutDestroyChanged;

    /// <summary>Gets whether the slowdown or the destroy setting differs from the chosen
    /// one.</summary>
    public bool LockoutDirty
    {
        get
        {
            AttemptLimiter guard = AppServices.Instance.AttemptLimiter;
            return LockoutSlowdown != (int)ChosenSlowdown(guard) || LockoutDestroyChanged;
        }
    }

    partial void OnLockoutDestroyOnChanged(bool value)
    {
        if (value)
        {
            if (LockoutDestroyCount is < DestroyConfirmViewModel.MinCount or > DestroyConfirmViewModel.MaxCount)
            {
                LockoutDestroyCount = DestroyConfirmViewModel.SuggestedCount;
            }

            // Asked when it is off as chosen; a choice already on was confirmed when it was switched
            // on.
            if (ChosenDestroyAfter(AppServices.Instance.AttemptLimiter) == 0)
            {
                _ = ConfirmDestroyOnAsync();
            }
        }

        RefreshPasswordAsk();
    }

    partial void OnLockoutDestroyCountChanged(int value) => RefreshPasswordAsk();

    /// <summary>The count named by the confirmation when it was answered with Turn on (0 when not asked, or answered
    /// with Cancel).</summary>
    private int _destroyAskedFor;

    private async Task ConfirmDestroyOnAsync()
    {
        int asked = LockoutDestroyAfter;
        if (await DestroyConfirm.AskAsync(asked))
        {
            _destroyAskedFor = asked;
        }
        else
        {
            _destroyAskedFor = 0;
            LockoutDestroyOn = false;
        }
    }

    /// <summary>Part of Save. When automatic destroy is switched on with a different count than the confirmation named
    /// (the box changed after Turn on), the question is asked again with the count to be saved. Returns false when the
    /// answer is Cancel, in which case the switch is turned off and nothing is saved.</summary>
    private async Task<bool> ConfirmFinalDestroyCountAsync()
    {
        bool turningOn = LockoutDestroyAfter > 0 && ChosenDestroyAfter(AppServices.Instance.AttemptLimiter) == 0;
        if (!turningOn || LockoutDestroyAfter == _destroyAskedFor)
        {
            return true;
        }

        int asked = LockoutDestroyAfter;
        if (await DestroyConfirm.AskAsync(asked))
        {
            _destroyAskedFor = asked;
            return LockoutDestroyAfter == asked; // changed again while being asked, so it is asked again at the next Save
        }

        _destroyAskedFor = 0;
        LockoutDestroyOn = false;
        return false;
    }

    /// <summary>The Save message when everything except the card was saved.</summary>
    internal const string LockoutNotSaved = "Everything was saved except Wrong passwords, because attempts.json is not writable. Press Save changes again to retry.";

    /// <summary>Part of Save. Passes the card choices to the guard, which delays any step down by 24 hours.</summary>
    private void SaveLockout(int chosenSlowdown, int destroyAfter)
    {
        AttemptLimiter guard = AppServices.Instance.AttemptLimiter;
        if (chosenSlowdown == (int)ChosenSlowdown(guard) && destroyAfter == ChosenDestroyAfter(guard))
        {
            return;
        }

        Slowdown slowdown = Enum.IsDefined((Slowdown)chosenSlowdown) ? (Slowdown)chosenSlowdown : Slowdown.Standard;
        try
        {
            guard.Configure(slowdown, destroyAfter);
        }
        finally
        {
            LockoutPendingText = PendingLine(guard);
        }
    }

    /// <summary>Discards the pending change, so the card shows the settings in force
    /// again.</summary>
    [RelayCommand]
    private void CancelLockoutPending()
    {
        SavedMessage = string.Empty; // an earlier "Settings are saved." no longer describes what is in force
        AttemptLimiter guard = AppServices.Instance.AttemptLimiter;
        try
        {
            guard.CancelPending();
        }
        catch (IOException ex)
        {
            Log.Error("Canceling a pending wrong password change failed", ex);
            SavedMessage = "The change could not be canceled: attempts.json is not writable.";
        }

        LockoutSlowdown = (int)ChosenSlowdown(guard);
        int destroyAfter = ChosenDestroyAfter(guard);
        if (destroyAfter > 0)
        {
            LockoutDestroyCount = destroyAfter;
        }

        LockoutDestroyOn = destroyAfter > 0; // in force, so no confirmation
        LockoutPendingText = PendingLine(guard);
        RefreshPasswordAsk();
        RefreshChanges();
    }

    /// <summary>Describes the pending change in one line: what it lowers and when (local
    /// time).</summary>
    internal static string PendingLine(AttemptLimiter guard)
    {
        if (guard.Pending is not { } p)
        {
            return string.Empty;
        }

        var parts = new List<string>(2);
        if (p.Slowdown != guard.Slowdown)
        {
            parts.Add("Slow down set to " + p.Slowdown);
        }

        if (p.DestroyAfter != guard.DestroyAfter)
        {
            parts.Add(p.DestroyAfter == 0 ? "automatic destroy turned off" : $"automatic destroy after {p.DestroyAfter} wrong passwords");
        }

        string what = parts.Count > 0 ? string.Join(" and ", parts) : "This change";
        what = char.ToUpperInvariant(what[0]) + what[1..];
        string when = p.EffectiveUtc.ToLocalTime().ToString("MMM d, yyyy · HH:mm", CultureInfo.InvariantCulture);
        return $"{what} {(parts.Count == 2 ? "apply" : "applies")} from {when}. Lowering a protection waits 24 hours.";
    }
}
