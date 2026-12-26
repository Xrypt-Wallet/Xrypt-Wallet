using CommunityToolkit.Mvvm.ComponentModel;
using Xrypt.App.Controls;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>Handles the Settings changes that Save needs a password for. Settings choose the programs Xrypt runs
/// (monero-wallet-rpc, which receives each wallet seed, and tor) and whether Enhanced Security guards the
/// window, and those changes outlive the session. With a vault on this computer they therefore need one
/// of its passwords: the password of the open wallet while one is open, otherwise either vault password.
/// Settings opened from the lock screen took one at the gate and do not ask again.</summary>
public sealed partial class SettingsViewModel
{
    /// <summary>Whether Settings were opened from the lock screen after the gate accepted a vault
    /// password.</summary>
    private readonly bool _passwordChecked;

    /// <summary>Counts passwords asked here while no profile is open (Settings opened from the lock screen, after the
    /// gate). They count with those of the lock screen in the app counter, are written before the check, and include
    /// its automatic destroy (<see cref="DestroyDue"/>). No session is open, so this is another place to guess at the
    /// vault, like the gate. With a profile open, its own in-memory counter counts.</summary>
    private readonly AttemptLimiter _lockedGuard;

    /// <summary>Raised when a password asked here while no profile is open reached the automatic destroy count; the
    /// shell destroys the vault with this guard, as from the gate.</summary>
    public event Action<AttemptLimiter>? DestroyDue;

    /// <summary>Hands a refused check from the lock screen side that reached the count to the shell.</summary>
    private void DestroyIfDue(PasswordCheck check)
    {
        if (_profile is null && check.Verdict == CheckVerdict.DestroyDue)
        {
            DestroyDue?.Invoke(_lockedGuard);
        }
    }

    /// <summary>Gets the password typed for this save (characters in memory the app zeroes); Save reads
    /// it and clears it.</summary>
    public SecretText ConfirmPassword { get; } = new();

    /// <summary>Raised when the password typed for Save was refused (missing, or not a vault password); the
    /// screen shakes the panel it was typed in.</summary>
    public event Action? ConfirmRefused;

    /// <summary>Gets whether monero-wallet-rpc or tor would be a different program than the saved
    /// one.</summary>
    public bool ProgramChangeNeedsPassword => VaultExists && !_passwordChecked && (WalletRpcChanged || TorChanged);

    public bool SaveNeedsPassword => EnhancedOffNeedsPassword || ProgramChangeNeedsPassword || DestroyChangeNeedsPassword;

    /// <summary>Gets what the password is for, as the panel next to Save says.</summary>
    public string ConfirmReason
    {
        get
        {
            List<string> what = PasswordReasons();
            if (what.Count == 0)
            {
                return string.Empty;
            }

            string list = what.Count == 1 ? what[0] : string.Join(", ", what.Take(what.Count - 1)) + " and " + what[^1];
            string whose = _profile is not null ? "the password you unlocked with" : "your password";
            return char.ToUpperInvariant(list[0]) + list[1..] + (what.Count == 1 ? " needs " : " need ") + whose + ". Type it, then press Save changes.";
        }
    }

    private bool WalletRpcChanged => !SamePath(WalletRpcBinaryPath, AppServices.Instance.Settings.WalletRpcBinaryPath)
                                     || PinnedFileChanged(WalletRpcBinaryPath);

    private bool TorChanged => !SamePath(TorBinaryPath, AppServices.Instance.Settings.TorBinaryPath)
                               || PinnedFileChanged(TorBinaryPath);

    /// <summary>Whether a path has already been checked against its recorded hash, and the
    /// result.</summary>
    private readonly Dictionary<string, bool> _pinnedFileChanged = new(StringComparer.Ordinal);

    /// <summary>Gets whether the file at the saved path is no longer the chosen one (it changed on disk,
    /// perhaps an update of the user's own copy). Saving it again is a choice of program, so it also needs the
    /// password.</summary>
    private bool PinnedFileChanged(string? typed)
    {
        string path = ExecutableLocator.ResolveConfigured(typed, Environment.GetEnvironmentVariable("PATH"));
        if (path.Length == 0 || !Path.IsPathFullyQualified(path))
        {
            return false;
        }

        if (!_pinnedFileChanged.TryGetValue(path, out bool changed))
        {
            changed = AppServices.Instance.PinDiffers(path);
            _pinnedFileChanged[path] = changed;
        }

        return changed;
    }

    /// <summary>Returns the path as Save writes it. Any other difference, even in case or quotes, counts as a
    /// change.</summary>
    private static bool SamePath(string? typed, string? saved) =>
        string.Equals((typed ?? string.Empty).Trim(), (saved ?? string.Empty).Trim(), StringComparison.Ordinal);

    private List<string> PasswordReasons()
    {
        var what = new List<string>(3);
        if (EnhancedOffNeedsPassword)
        {
            what.Add("switching Enhanced Security off");
        }

        if (ProgramChangeNeedsPassword && WalletRpcChanged)
        {
            what.Add("switching to a different monero-wallet-rpc");
        }

        if (ProgramChangeNeedsPassword && TorChanged)
        {
            what.Add("switching to a different tor");
        }

        if (DestroyChangeNeedsPassword)
        {
            what.Add("changing when the vault gets destroyed");
        }

        return what;
    }

    /// <summary>Recomputes whether Save asks for a password, and why, after anything it depends on
    /// changes. A password typed for a change that was reverted is dropped.</summary>
    private void RefreshPasswordAsk()
    {
        OnPropertyChanged(nameof(EnhancedOffNeedsPassword));
        OnPropertyChanged(nameof(ProgramChangeNeedsPassword));
        OnPropertyChanged(nameof(DestroyChangeNeedsPassword));
        OnPropertyChanged(nameof(SaveNeedsPassword));
        OnPropertyChanged(nameof(CanSave));
        OnPropertyChanged(nameof(ConfirmReason));
        if (!SaveNeedsPassword)
        {
            ConfirmPassword.Clear();
        }
    }

    /// <summary>Part of Save: returns null when the password typed for it is right, otherwise the message to show (and
    /// nothing is saved). With a wallet open it is the password of that wallet; from the lock screen, either vault
    /// password. The wording is the same for both, as for a password change, and the check writes nothing, so a duress
    /// password checked here does not wipe. Wrong passwords are slowed down, and from the lock screen they count with
    /// those of the lock screen, automatic destroy included.</summary>
    private async Task<string?> CheckConfirmPasswordAsync()
    {
        const string NotSaved = " No change was saved.";
        if (ConfirmPassword.IsEmpty)
        {
            return "Type your password to save " + (PasswordReasons().Count == 1 ? "this change." : "these changes.") + NotSaved;
        }

        char[] password = ConfirmPassword.ToPinnedArray(); // pinned, because it waits for the save of the last lock
        ConfirmPassword.Clear(); // once emptied its field is masked again, so the next input is not revealed
        BeginVaultWork();
        try
        {
            await _closing; // the save of the last lock may still be writing the vault
            PasswordCheck check = _profile is not null
                ? await _profile.CheckPasswordAsync(password)
                : await Task.Run(() =>
                {
                    using var pw = PinnedSecret.FromPassword(password); // takes ownership of the characters and zeroes them
                    VaultStore vault = VaultStore.Load(AppServices.Instance.VaultPath);
                    return _lockedGuard.Check(pw, vault.CheckPassword);
                });
            DestroyIfDue(check);
            return check.IsRight ? null
                : (_profile is not null ? WrongPasswords.Refusal("Wrong password.", check) : WrongPasswords.SharedCountRefusal("Wrong password.", check)) + NotSaved;
        }
        catch (ObjectDisposedException)
        {
            return "The vault locked before the password was checked." + NotSaved;
        }
        catch (Exception ex)
        {
            Log.Error("Checking the password for Settings failed", ex);
            return "The password could not be checked: " + ex.Message + NotSaved;
        }
        finally
        {
            Array.Clear(password);
            EndVaultWork();
        }
    }
}
