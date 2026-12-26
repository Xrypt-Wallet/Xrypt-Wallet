using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Xrypt.App.ViewModels;

/// <summary>The question asked before automatic destroy is switched on (Settings, Wrong passwords): what a destroy
/// removes, what remains to recover funds from, what it cannot reach, and that anyone at the lock screen can
/// trigger it. The same dialog asks before the kept vault copies are deleted (Settings, Encrypted vault backup).
/// Cancel is where a stray Enter lands, and closing the dialog (close button, Esc) also answers Cancel.</summary>
public sealed partial class DestroyConfirmViewModel : ViewModelBase
{
    public const int MinCount = 5;
    public const int MaxCount = 100;
    public const int SuggestedCount = 20;

    private TaskCompletionSource<bool>? _answer;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Title))]
    [NotifyPropertyChangedFor(nameof(WhatGoes))]
    [NotifyPropertyChangedFor(nameof(Announcement))]
    private int _destroyAfter = SuggestedCount;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Announcement))]
    private bool _isOpen;

    /// <summary>Gets the number of kept vault copies the question is about, or 0 when it is about automatic
    /// destroy.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Title))]
    [NotifyPropertyChangedFor(nameof(WhatGoes))]
    [NotifyPropertyChangedFor(nameof(Recovery))]
    [NotifyPropertyChangedFor(nameof(Anyone))]
    [NotifyPropertyChangedFor(nameof(YesText))]
    [NotifyPropertyChangedFor(nameof(Announcement))]
    private int _keptCopies;

    public string Title => KeptCopies > 0 ? "Delete the kept vault copies?" : $"Destroy the vault after {DestroyAfter} wrong passwords?";

    public string WhatGoes => KeptCopies > 0
        ? $"Xrypt overwrites and deletes {(KeptCopies == 1 ? "the dated vault copy" : $"the {KeptCopies} dated vault copies")} in its data folder. The vault you use now stays."
        : $"After {DestroyAfter} failed attempts, Xrypt deletes the vault and all copies it manages. After the waiting period, one attempt expires every 10 minutes. A correct password does not reset the count.";

    public string Recovery => KeptCopies > 0
        ? "A copy can hold wallets that this vault does not. Make sure you have the seed (and passphrase) or the keys of each, or an exported backup."
        : "Recovery requires the seed (and passphrase) or the keys of each wallet, or an exported backup.";

    public string NotReached => "External copies remain intact.";

    public string Anyone => KeptCopies > 0
        ? "Deleted copies cannot be brought back."
        : "Anyone at the lock screen can trigger deletion by entering wrong passwords.";

    /// <summary>Gets the text of the button that answers yes.</summary>
    public string YesText => KeptCopies > 0 ? "Delete the copies" : "Enable automatic deletion";

    /// <summary>Gets the screen reader text read when the dialog opens: all of it, then the focused
    /// answer.</summary>
    public string Announcement => IsOpen ? $"{Title} {WhatGoes} {Recovery} {NotReached} {Anyone}" : string.Empty;

    /// <summary>Opens the dialog for <paramref name="destroyAfter"/> wrong passwords. Returns true only for Turn
    /// on; Cancel, the close button, Esc and a second question over this one all return false.</summary>
    public Task<bool> AskAsync(int destroyAfter)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(destroyAfter, MinCount);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(destroyAfter, MaxCount);
        DestroyAfter = destroyAfter;
        return OpenAsync(keptCopies: 0);
    }

    /// <summary>Opens the dialog for deleting <paramref name="count"/> kept vault copies. Returns true only for Delete the
    /// copies.</summary>
    public Task<bool> AskKeptCopiesAsync(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        return OpenAsync(count);
    }

    private Task<bool> OpenAsync(int keptCopies)
    {
        _answer?.TrySetResult(false);
        var answer = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        _answer = answer;
        KeptCopies = keptCopies;
        IsOpen = true;
        return answer.Task;
    }

    [RelayCommand]
    private void Cancel() => Answer(false);

    [RelayCommand]
    private void TurnOn() => Answer(true);

    private void Answer(bool turnOn)
    {
        TaskCompletionSource<bool>? answer = _answer;
        _answer = null;
        IsOpen = false;
        answer?.TrySetResult(turnOn);
    }
}
