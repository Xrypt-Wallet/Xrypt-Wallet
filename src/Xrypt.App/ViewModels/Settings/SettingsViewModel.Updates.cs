using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Pricing;
using Xrypt.Engine.Updates;

namespace Xrypt.App.ViewModels;

/// <summary>Check for updates: one question to the official repository, asked only when the button is pressed.</summary>
public sealed partial class SettingsViewModel
{
    /// <summary>Gets whether a check is under way (the button waits for it).</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckForUpdatesCommand))]
    private bool _checkingForUpdates;

    /// <summary>Gets what the last check found, or what it is doing; empty before the first press.</summary>
    [ObservableProperty] private string _updateText = string.Empty;

    /// <summary>Gets whether the last check found a newer release, which shows the Release page button.</summary>
    [ObservableProperty] private bool _updateAvailable;

    /// <summary>Runs one check for the given version of this program; a screen check supplies its own answer.</summary>
    internal Func<string, CancellationToken, Task<UpdateResult>> CheckUpdates { get; set; } = CheckUpdatesAsync;

    private bool CanCheckForUpdates() => !CheckingForUpdates;

    /// <summary>Asks GitHub which release of the official repository is the latest and says whether this one is it.
    /// Nothing is downloaded, and nothing checks again until the button is pressed again.</summary>
    [RelayCommand(CanExecute = nameof(CanCheckForUpdates))]
    private async Task CheckForUpdates()
    {
        if (CheckingForUpdates)
        {
            return; // Execute does not consult CanExecute: one check at a time, whatever starts it
        }

        CheckingForUpdates = true;
        UpdateAvailable = false;
        UpdateText = "Asking GitHub for the latest release...";
        try
        {
            UpdateResult result = await CheckUpdates(AppVersion, AppServices.Instance.WhileOnline);
            UpdateText = result.Message;
            UpdateAvailable = result.Status == UpdateStatus.Newer;
        }
        catch (OperationCanceledException)
        {
            UpdateText = "The check was canceled, because another way to connect was saved.";
        }
        catch (Exception ex)
        {
            UpdateText = "The check could not be made (" + ex.GetType().Name + ").";
        }
        finally
        {
            CheckingForUpdates = false;
        }
    }

    /// <summary>Opens the official releases page, the address fixed in the code, never one from the answer.</summary>
    [RelayCommand]
    private void OpenReleasePage() => OpenOfficial(Xrypt.Engine.OfficialSource.ReleasesUrl);

    /// <summary>Sends the check over the wallet's route: built-in Tor once it is connected, the SOCKS proxy, or direct
    /// when the user chose Direct. A route that is not ready sends nothing.</summary>
    private static async Task<UpdateResult> CheckUpdatesAsync(string version, CancellationToken ct)
    {
        string? route;
        try
        {
            route = await AppServices.Instance.GetUpdateRouteAsync(ct);
        }
        catch (Exception ex) when (ex is TorNotReadyException or RateException)
        {
            return new UpdateResult(UpdateStatus.Failed, string.Empty, "Nothing was sent. " + ex.Message);
        }

        return await new UpdateChecker().CheckAsync(version, route, ct);
    }
}
