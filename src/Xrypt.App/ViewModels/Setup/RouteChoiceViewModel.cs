using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Logging;

namespace Xrypt.App.ViewModels;

/// <summary>The network route chosen on the first run (startup setup card and Create your vault): built-in Tor, the
/// default for a new install, or Direct. It is offered only while no vault exists, nor a copy of a missing one;
/// afterwards the route changes in Settings, which ask for the vault password first. A choice is saved immediately,
/// because a first run has no password to ask for. Settings that could not be read are not decided here but in Settings,
/// after review and save.</summary>
public sealed partial class RouteChoiceViewModel : ViewModelBase
{
    /// <param name="offered">False when this computer has a vault or the copy of one; nothing is shown or looked up then.</param>
    /// <param name="heading">Whether to show a heading (Create your vault); the setup card keeps it to one
    /// row.</param>
    public RouteChoiceViewModel(bool offered, bool heading = true)
    {
        AppSettings s = AppServices.Instance.Settings;
        offered &= !s.StayOffline; // No connection was chosen in Settings, and only Settings changes it
        Offered = offered;
        ShowHeading = heading;
        _routeMode = s.UseBuiltInTor ? 1 : s.ProxyAddress.Trim().Length > 0 ? 2 : 0;
        _torInstalled = offered && Tor.ResolveBinary().Length > 0;
        Bridges = new BridgeChoiceViewModel("FirstRun", inspect: offered && !s.NeedsReview);
        if (CanChoose)
        {
            AppServices.Instance.BridgePanelHoldsTor = () => ShowBridges && Bridges.HoldsTor() ? Bridges.Result : null;
        }

        TorSetup.Installed += installed =>
        {
            TorInstalled = true;
            Bridges.Refresh(); // the new install carries the transports
            if (RouteMode == 1)
            {
                _ = StartTorAsync(); // switch to the newly installed tor
            }
        };
    }

    /// <summary>Gets whether the choice is shown (no vault yet).</summary>
    public bool Offered { get; }

    public bool ShowHeading { get; }

    public TorController Tor => AppServices.Instance.Tor;

    /// <summary>Gets the "Download &amp; install Tor" step, the only download that goes straight to
    /// torproject.org.</summary>
    public TorSetupViewModel TorSetup { get; } = new();

    /// <summary>Gets the bridge panel, shown while Tor is chosen and not connected: before Tor is installed, so that it need
    /// not connect without bridges even once, and where it waits on a network that blocks it.</summary>
    public BridgeChoiceViewModel Bridges { get; }

    /// <summary>Gets whether the settings could not be read, in which case Settings decide the
    /// connection.</summary>
    public bool CanChoose => Offered && !AppServices.Instance.Settings.NeedsReview;

    public bool WaitsForSettings => Offered && AppServices.Instance.Settings.NeedsReview;

    /// <summary>Gets or sets the route: 1 built-in Tor, 0 Direct, 2 a SOCKS proxy set in Settings (shown but not
    /// offered).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OwnProxyChosen))]
    [NotifyPropertyChangedFor(nameof(NeedsTorInstall))]
    [NotifyPropertyChangedFor(nameof(ShowTorStatus))]
    [NotifyPropertyChangedFor(nameof(ShowBridges))]
    private int _routeMode;

    public bool OwnProxyChosen => RouteMode == 2;

    /// <summary>Gets whether a tor can run (installed by the app, set in Settings, or on PATH).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NeedsTorInstall))]
    [NotifyPropertyChangedFor(nameof(ShowTorStatus))]
    private bool _torInstalled;

    /// <summary>Gets whether Tor is selected without a tor present, so the install is offered
    /// here.</summary>
    public bool NeedsTorInstall => CanChoose && RouteMode == 1 && !TorInstalled;

    /// <summary>Gets whether Tor is selected and a tor is present, so its progress is
    /// shown.</summary>
    public bool ShowTorStatus => CanChoose && RouteMode == 1 && TorInstalled;

    /// <summary>Gets whether Tor is selected, so its bridges can be chosen here until it is connected.</summary>
    public bool ShowBridges => CanChoose && RouteMode == 1;

    /// <summary>Gets the save error when the choice could not be saved.</summary>
    [ObservableProperty] private string _saveProblem = string.Empty;

    /// <summary>Raised after a new choice is written to the settings; the download note on the setup card follows
    /// it.</summary>
    public event Action? Changed;

    partial void OnRouteModeChanged(int oldValue, int newValue)
    {
        if (newValue == oldValue || newValue is not (0 or 1))
        {
            return;
        }

        AppSettings s = AppServices.Instance.Settings;
        if (!CanChoose)
        {
            return; // nothing is offered, Settings decide
        }

        (bool Offline, bool Tor, string Proxy) before = AppServices.Instance.SavedRoute;
        bool tor = newValue == 1;
        s.UseBuiltInTor = tor;
        if (!tor)
        {
            s.ProxyAddress = string.Empty; // Direct means no proxy, as Settings store it
        }

        try
        {
            AppServices.Instance.SaveSettings();
            SaveProblem = string.Empty;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warn("Saving settings failed: " + ex.GetType().Name);
            SaveProblem = string.Empty; // shows a closed callout again when the same text returns
            SaveProblem = "The choice is in use now, but it could not be saved for the next start: " + ex.Message;
        }

        AppServices.Instance.EndTrafficOf(before); // a download goes on by the route it began with, whatever the note says
        Changed?.Invoke();
        if (tor && TorInstalled)
        {
            _ = StartTorAsync();
        }
        else if (!tor)
        {
            _ = StopTorAsync();
        }
    }

    /// <summary>Saves the current route once the vault exists, whether it was chosen, left at the offered default or not
    /// offered (a new vault in place of a missing one). A default that was never written would make the next start find a
    /// vault without settings and wait for Settings showing Direct, so a first run that ended before any other save would
    /// return closed and on a different route than the one shown.</summary>
    internal void SaveWithTheVault()
    {
        AppServices.Instance.BridgePanelHoldsTor = null; // the panel of this screen goes with it
        if (AppServices.Instance.Settings.NeedsReview)
        {
            return; // unreadable settings are decided and saved in Settings
        }

        try
        {
            AppServices.Instance.SaveSettings();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warn("Saving settings failed: " + ex.GetType().Name); // the next start waits for Settings, unchanged
        }
    }

    /// <summary>Starts Tor again, for example after a failed start.</summary>
    [RelayCommand]
    private Task StartTor() => StartTorAsync();

    private static async Task StartTorAsync()
    {
        try
        {
            await AppServices.Instance.Tor.EnsureStartedAsync();
        }
        catch (TorNotReadyException)
        {
            // the status line explains why
        }
    }

    private static async Task StopTorAsync()
    {
        try
        {
            await AppServices.Instance.Tor.StopAsync();
        }
        catch (Exception ex)
        {
            Log.Warn("Stopping built-in Tor failed: " + ex.GetType().Name);
        }
    }
}
