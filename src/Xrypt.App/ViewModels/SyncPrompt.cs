using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Files;

namespace Xrypt.App.ViewModels;

/// <summary>What the user answered when the folder they chose for a file is kept in sync by a cloud service.</summary>
public enum SyncChoice
{
    /// <summary>Choose another folder. This is also what Esc and the close button answer, and what a screen that is
    /// left answers: nothing is written.</summary>
    ChooseAnother,

    /// <summary>Save an encrypted backup instead (seed backups only).</summary>
    SaveEncrypted,

    /// <summary>Write the file here anyway.</summary>
    SaveHere,
}

/// <summary>
/// The question asked after a folder is chosen and before anything is written: the folder is kept in sync by
/// <see cref="Service"/>. It is closable; closing it, and Esc, answer <see cref="SyncChoice.ChooseAnother"/>.
/// </summary>
public sealed partial class SyncedFolderQuestion : ObservableObject
{
    private readonly TaskCompletionSource<SyncChoice> _answer = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public SyncedFolderQuestion(SyncedFolder folder, bool isSeedBackup, string what = "your payment history")
    {
        Service = folder.Service;
        OffersEncrypted = isSeedBackup;
        Title = "Cloud backup warning";
        Text = isSeedBackup
            ? $"{Service} will copy your unencrypted seed to cloud storage and synced devices. " +
              "Choose an offline folder or save an encrypted backup."
            : $"{Service} will copy {what} to cloud storage and synced devices. " +
              "Choose another folder to keep the file local.";
    }

    public string Service { get; }

    public string Title { get; }

    public string Text { get; }

    /// <summary>Gets whether <em>Save encrypted instead</em> is offered: for a seed backup, not for the history.</summary>
    public bool OffersEncrypted { get; }

    internal Task<SyncChoice> Answer => _answer.Task;

    [RelayCommand]
    private void ChooseAnother() => _answer.TrySetResult(SyncChoice.ChooseAnother);

    [RelayCommand]
    private void SaveEncrypted() => _answer.TrySetResult(SyncChoice.SaveEncrypted);

    [RelayCommand]
    private void SaveHere() => _answer.TrySetResult(SyncChoice.SaveHere);

    /// <summary>Answers <see cref="SyncChoice.ChooseAnother"/> if nothing was answered (the screen was left).</summary>
    internal void Withdraw() => _answer.TrySetResult(SyncChoice.ChooseAnother);
}

/// <summary>The place on a screen where the question appears. A screen holds one of these, its sheet shows the
/// <see cref="Question"/> while there is one, and the code that saves a file awaits <see cref="AskAsync"/>.</summary>
public sealed partial class SyncPrompt : ObservableObject
{
    /// <summary>Gets the question being asked, or null when there is none.</summary>
    [ObservableProperty] private SyncedFolderQuestion? _question;

    /// <summary>Asks about <paramref name="folder"/> and returns the answer. A question still open is withdrawn first.</summary>
    public async Task<SyncChoice> AskAsync(SyncedFolder folder, bool isSeedBackup, string what = "your payment history")
    {
        Dismiss();
        var question = new SyncedFolderQuestion(folder, isSeedBackup, what);
        Question = question;
        try
        {
            return await question.Answer;
        }
        finally
        {
            if (ReferenceEquals(Question, question))
            {
                Question = null;
            }
        }
    }

    /// <summary>Closes the question as <see cref="SyncChoice.ChooseAnother"/>, as when the screen is left.</summary>
    public void Dismiss()
    {
        SyncedFolderQuestion? open = Question;
        Question = null;
        open?.Withdraw();
    }
}
