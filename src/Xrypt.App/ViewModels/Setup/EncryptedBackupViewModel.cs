using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.App.Controls;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>
/// The sheet that saves a seed backup sealed under a passphrase (<see cref="EncryptedSeedBackup"/>). The passphrase is
/// typed twice into fields that keep it in pinned memory (never as a string), with the strength meter of the vault
/// password. The words are read, sealed and written only once the place is chosen and the key is derived, and the
/// passphrase fields and every buffer are zeroed when the sheet closes.
/// </summary>
public sealed partial class EncryptedBackupViewModel : ObservableObject
{
    /// <summary>Said when the file could not be written where the user chose.</summary>
    internal const string NotSavedText =
        "The backup file could not be saved there. Choose another place: the drive may be full, read-only or unplugged.";

    /// <summary>Said when the system refuses the memory that the key takes.</summary>
    internal const string NeedsMemoryText =
        "There is not enough free memory to encrypt the backup, so nothing was saved. Close other programs and try again.";

    private readonly Func<string?> _content;
    private readonly MoneroNetwork _network;
    private bool _closed;

    /// <param name="content">Returns the text to seal, asked once the place is chosen; null when the screen was left or
    /// the seed changed meanwhile, which writes nothing.</param>
    /// <param name="network">The network the header names.</param>
    public EncryptedBackupViewModel(Func<string?> content, MoneroNetwork network)
    {
        _content = content;
        _network = network;
        Passphrase.Changed += OnPassphraseChanged;
    }

    public SecretText Passphrase { get; } = new();

    public SecretText Confirm { get; } = new();

    /// <summary>Gets or sets what the view supplies: asked with a suggested file name, it shows the save dialog and returns a
    /// function that writes the bytes where the user chose, or null when the dialog was canceled.</summary>
    public Func<string, Task<Func<byte[], Task>?>>? PickWriter { get; set; }

    /// <summary>Gets or sets what runs where the key is derived (for the checks: a system that refuses the memory).</summary>
    internal Action? SealingForCheck { get; set; }

    /// <summary>Raised after the file is written.</summary>
    public event Action? Saved;

    /// <summary>Raised when the sheet closes, saved or not.</summary>
    public event Action? Closed;

    [ObservableProperty] private int _strengthScore;
    [ObservableProperty] private bool _strengthIsFair;
    [ObservableProperty] private bool _strengthIsStrong;
    [ObservableProperty] private string _strengthLabel = string.Empty;
    [ObservableProperty] private string _error = string.Empty;
    [ObservableProperty] private bool _busy;

    private void OnPassphraseChanged()
    {
        var (level, bits) = PasswordStrength.Evaluate(Passphrase.Span);
        StrengthScore = (int)level;
        StrengthIsFair = level == StrengthLevel.Fair;
        StrengthIsStrong = level >= StrengthLevel.Strong;
        StrengthLabel = Passphrase.Length == 0
            ? string.Empty
            : level < PasswordStrength.MinimumAccepted
                ? "Easy to guess"
                : $"{CreateWalletViewModel.LevelName(level)} · roughly {bits.ToString("0", System.Globalization.CultureInfo.InvariantCulture)} bits";
    }

    /// <summary>Returns why the passphrase cannot be used, or null.</summary>
    private string? Problem()
    {
        if (Passphrase.Length < 8)
        {
            return "The passphrase needs at least 8 characters.";
        }

        if (PasswordStrength.Evaluate(Passphrase.Span).level < PasswordStrength.MinimumAccepted)
        {
            return "That passphrase is easy to guess (a common word, a sequence or a repeated pattern). " +
                   "Whoever gets the file can guess passphrases offline: pick a longer or less predictable one.";
        }

        // As the vault compares two passwords, in Unicode normalization form C.
        if (!Passphrase.SameAs(Confirm))
        {
            return "The two passphrases are different.";
        }

        return null;
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        if (Busy || _closed)
        {
            return;
        }

        Error = string.Empty;
        if (Problem() is { } problem)
        {
            Error = problem;
            return;
        }

        if (PickWriter is null)
        {
            Error = "The save dialog is not available.";
            return;
        }

        try
        {
            Func<byte[], Task>? write = await PickWriter(SeedBackupFile.SuggestedEncryptedName(DateTime.Now));
            if (write is null || _closed)
            {
                return; // canceled, or the screen was left while the dialog was open
            }

            if (Problem() is { } stillProblem)
            {
                Error = stillProblem; // the fields changed or were cleared (a lock) while the dialog was open
                return;
            }

            Busy = true;

            // The words and the passphrase are taken on this thread, into buffers of their own: closing the sheet (Esc, a
            // lock) zeroes the passphrase fields while the key is still being derived, and must not reach into that.
            if (_content() is not { } text)
            {
                return; // the screen was left or the seed changed meanwhile: nothing is written
            }

            using PinnedSecret plaintext = new(Encoding.UTF8.GetByteCount(text));
            Encoding.UTF8.GetBytes(text, plaintext.Span);
            using PinnedSecret password = Passphrase.ToPassword();
            byte[] file = await Task.Run(() =>
            {
                SealingForCheck?.Invoke();
                return EncryptedSeedBackup.Seal(password, plaintext.Span, _network);
            });
            if (_closed)
            {
                return; // the screen was left while the key was derived
            }

            await write(file);
            Saved?.Invoke();
            Close();
        }
        catch (OutOfMemoryException)
        {
            Error = NeedsMemoryText;
        }
        catch (Exception)
        {
            Error = NotSavedText; // whatever it was, the sheet stays for another try
        }
        finally
        {
            Busy = false;
        }
    }

    [RelayCommand]
    internal void Close()
    {
        if (_closed)
        {
            return;
        }

        _closed = true;
        Passphrase.Clear();
        Confirm.Clear();
        Passphrase.Changed -= OnPassphraseChanged;
        Closed?.Invoke();
    }
}
