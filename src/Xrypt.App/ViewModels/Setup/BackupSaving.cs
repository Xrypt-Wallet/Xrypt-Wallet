using CommunityToolkit.Mvvm.ComponentModel;
using Xrypt.Engine.Files;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>
/// What a screen that saves a seed backup holds besides its own buttons: the question asked when the chosen folder is
/// kept in sync by a cloud service, and the sheet that saves an encrypted backup. The create screen and Add wallet each
/// hold one. <see cref="Begin"/> says which words a save is about, so that <em>Save encrypted instead</em> in the
/// question opens the sheet for the same words.
/// </summary>
public sealed partial class BackupSaving : ObservableObject
{
    private Func<string?>? _content;
    private MoneroNetwork _network;
    private Action? _onSaved;

    /// <summary>Gets the place of the synced-folder question.</summary>
    public SyncPrompt Sync { get; } = new();

    /// <summary>Gets the sheet that saves an encrypted backup while it is open, or null.</summary>
    [ObservableProperty] private EncryptedBackupViewModel? _encrypted;

    /// <summary>Gets or sets what the view supplies to the sheet: the save dialog for the encrypted file.</summary>
    public Func<string, Task<Func<byte[], Task>?>>? PickWriter { get; set; }

    /// <summary>Notes the words the next save is about. <paramref name="content"/> returns their backup text, or null when
    /// the screen was left or the seed changed; <paramref name="onSaved"/> runs after an encrypted backup of them is
    /// written.</summary>
    public void Begin(Func<string?> content, MoneroNetwork network, Action onSaved)
    {
        _content = content;
        _network = network;
        _onSaved = onSaved;
    }

    /// <summary>The question for the save dialog: asks about <paramref name="folder"/> and, when the answer is to save an
    /// encrypted backup, opens that sheet.</summary>
    public async Task<SyncChoice> AskAsync(SyncedFolder folder)
    {
        SyncChoice choice = await Sync.AskAsync(folder, isSeedBackup: true);
        if (choice == SyncChoice.SaveEncrypted)
        {
            OpenEncrypted();
        }

        return choice;
    }

    /// <summary>Opens the sheet for an encrypted backup of the words noted by <see cref="Begin"/>.</summary>
    public void OpenEncrypted()
    {
        if (_content is not { } content)
        {
            return;
        }

        Encrypted?.Close();
        Action? onSaved = _onSaved;
        var sheet = new EncryptedBackupViewModel(content, _network) { PickWriter = PickWriter };
        sheet.Saved += () => onSaved?.Invoke();
        sheet.Closed += () =>
        {
            if (ReferenceEquals(Encrypted, sheet))
            {
                Encrypted = null;
            }
        };
        Encrypted = sheet;
    }

    /// <summary>Ends whatever is open (the screen is left or the vault locks): the question is withdrawn and the sheet
    /// closed with its passphrase zeroed, so nothing is written.</summary>
    public void Scrub()
    {
        Sync.Dismiss();
        Encrypted?.Close();
        Encrypted = null;
        _content = null;
        _onSaved = null;
    }
}
