using System.ComponentModel;
using CommunityToolkit.Mvvm.ComponentModel;

namespace Xrypt.App.ViewModels;

/// <summary>The Settings sections, in rail order.</summary>
public static class SettingsSection
{
    public const int Backend = 0;
    public const int Network = 1;
    public const int Security = 2;
    public const int Companion = 3;
    public const int Vault = 4;
    public const int Appearance = 5;

    public const int Count = 6;
}

/// <summary>Tracks the visible Settings section and which choices differ from the saved settings. Fields,
/// switches and radio buttons wait for Save changes; actions such as Connect, Change password, Export
/// backup and Start Tor apply at once and are not counted.</summary>
public sealed partial class SettingsViewModel
{
    /// <summary>Gets or sets the visible section (see <see cref="SettingsSection"/>).</summary>
    [ObservableProperty] private int _section;

    /// <summary>The choices that wait for Save changes; a change to any of them recounts the
    /// differences.</summary>
    private static readonly HashSet<string> SavedChoices = new(StringComparer.Ordinal)
    {
        nameof(WalletRpcBinaryPath), nameof(DefaultDaemonAddress), nameof(NetworkIndex), nameof(NetworkMode), nameof(ProxyAddress),
        nameof(TorBinaryPath), nameof(AutoRefreshSeconds), nameof(AutoLockMinutes), nameof(KeepSyncProgress),
        nameof(LockWhenSystemLocks), nameof(EnhancedSecurity), nameof(CompanionSavesSiteNames), nameof(ThemeMode),
        nameof(FiatRatesEnabled), nameof(FiatProviderIndex), nameof(SelectedFiatCurrency), nameof(HistoryDetailed),
        nameof(LockoutSlowdown), nameof(LockoutDestroyOn), nameof(LockoutDestroyCount),
    };

    protected override void OnPropertyChanged(PropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (e.PropertyName is { } name && SavedChoices.Contains(name))
        {
            RefreshChanges();
        }
    }

    private static string Typed(string? text) => (text ?? string.Empty).Trim();

    /// <summary>Gets whether the wallet backend path differs from the saved one.</summary>
    public bool BackendDirty => Typed(WalletRpcBinaryPath) != AppServices.Instance.Settings.WalletRpcBinaryPath;

    /// <summary>Gets whether the default node, its route, the tor program, a bridge choice left in the panel or the price rate
    /// choice differs from the saved settings.</summary>
    public bool NetworkDirty
    {
        get
        {
            AppSettings s = AppServices.Instance.Settings;
            int savedMode = s.StayOffline ? 3 : s.UseBuiltInTor ? 1 : s.ProxyAddress.Trim().Length > 0 ? 2 : 0;
            return Typed(DefaultDaemonAddress) != s.DefaultDaemonAddress
                   || NetworkIndex != s.DefaultNetworkIndex
                   || NetworkMode != savedMode
                   || RatesDirty
                   || (NetworkMode == 2 && Typed(ProxyAddress) != s.ProxyAddress)
                   || (NetworkMode == 1 && Bridges.Differs)
                   || Typed(TorBinaryPath) != s.TorBinaryPath;
        }
    }

    /// <summary>Gets whether the idle lock, refresh interval, system lock, kept sync progress, Enhanced Security or a
    /// Wrong passwords choice differs from the saved settings.</summary>
    public bool SecurityDirty
    {
        get
        {
            AppSettings s = AppServices.Instance.Settings;
            return AutoRefreshSeconds != s.AutoRefreshSeconds
                   || AutoLockMinutes != s.AutoLockMinutes
                   || KeepSyncProgress != s.KeepSyncProgress
                   || LockWhenSystemLocks != s.LockWhenSystemLocks
                   || EnhancedSecurity != (s.EnhancedSecurity && EnhancedSecuritySupported)
                   || LockoutDirty;
        }
    }

    public bool CompanionDirty => CompanionSavesSiteNames != AppServices.Instance.Settings.CompanionSavesSiteNames;

    public bool AppearanceDirty => ThemeChoice != AppTheme.Normalize(AppServices.Instance.Settings.Theme)
                                   || HistoryDetailed != AppServices.Instance.Settings.HistoryDetailed;

    /// <summary>Gets whether any choice differs from the saved settings. Immediate actions, such as starting
    /// Tor or changing the password, are not choices.</summary>
    public bool IsDirty => BackendDirty || NetworkDirty || SecurityDirty || CompanionDirty || AppearanceDirty;

    /// <summary>Gets whether Save changes has work to do: a changed choice, a password needed for another program, or
    /// settings that were read badly and are held until reviewed and saved (see AppSettings.NeedsReview).</summary>
    public bool CanSave => IsDirty || SaveNeedsPassword || AppServices.Instance.Settings.NeedsReview;

    /// <summary>Gets whether the unsaved changes warning was shown, in which case the next Close
    /// leaves.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CloseLabel))]
    [NotifyPropertyChangedFor(nameof(CloseName))]
    private bool _closeWarned;

    public string CloseLabel => CloseWarned ? "Close without saving" : "Close";

    /// <summary>Gets the accessible name of the close button, which says so when the next press drops the
    /// changes.</summary>
    public string CloseName => CloseWarned ? "Close Settings without saving" : "Close Settings";

    private const string UnsavedWarning = "Some changes are not saved. Save changes keeps them; Close without saving drops them.";

    /// <summary>Recomputes the differences and what Save and Close do after a choice changes or is saved. A
    /// warning already shown referred to the earlier state, so it is withdrawn.</summary>
    private void RefreshChanges()
    {
        if (CloseWarned)
        {
            CloseWarned = false;
            if (SavedMessage == UnsavedWarning)
            {
                SavedMessage = string.Empty;
            }
        }

        OnPropertyChanged(nameof(BackendDirty));
        OnPropertyChanged(nameof(NetworkDirty));
        OnPropertyChanged(nameof(SecurityDirty));
        OnPropertyChanged(nameof(CompanionDirty));
        OnPropertyChanged(nameof(AppearanceDirty));
        OnPropertyChanged(nameof(IsDirty));
        OnPropertyChanged(nameof(CanSave));
    }
}
