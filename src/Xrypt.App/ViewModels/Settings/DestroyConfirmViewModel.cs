using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Xrypt.App.ViewModels;

/// <summary>The question asked before automatic destroy is switched on (Settings, Wrong passwords): what a destroy
/// removes, what remains to recover funds from, what it cannot reach, and that anyone at the lock screen can
/// trigger it. Cancel is where a stray Enter lands, and closing the dialog (close button, Esc) also answers
/// Cancel.</summary>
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

    public string Title => $"Destroy the vault after {DestroyAfter} wrong passwords?";

    public string WhatGoes =>
        $"Once {DestroyAfter} wrong passwords are typed on the lock screen, Xrypt destroys the vault and each copy of it that it keeps. After the wait, one counted password expires every 10 minutes; a correct password does not reset the count.";

    public string Recovery => "After that, funds come back only from your seeds or from an exported backup.";

    public string NotReached => "Copies of the vault file made somewhere else stay as they are.";

    public string Anyone => "Anyone typing wrong passwords on this lock screen can set it off.";

    /// <summary>Gets the screen reader text read when the dialog opens: all of it, then the focused
    /// answer.</summary>
    public string Announcement => IsOpen ? $"{Title} {WhatGoes} {Recovery} {NotReached} {Anyone}" : string.Empty;

    /// <summary>Opens the dialog for <paramref name="destroyAfter"/> wrong passwords. Returns true only for Turn
    /// on; Cancel, the close button, Esc and a second question over this one all return false.</summary>
    public Task<bool> AskAsync(int destroyAfter)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(destroyAfter, MinCount);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(destroyAfter, MaxCount);
        _answer?.TrySetResult(false);
        var answer = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        _answer = answer;
        DestroyAfter = destroyAfter;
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
