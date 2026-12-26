using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Money;

namespace Xrypt.App.ViewModels;

/// <summary>Settings for the Browser link (connecting Chrome and Firefox, opening monero: links)
/// and Enhanced Security.</summary>
public sealed partial class SettingsViewModel
{
    // ------------------------------------------------------------------ Enhanced Security

    /// <summary>Gets or sets the setting, saved with the others and applied and confirmed by the
    /// shell.</summary>
    [ObservableProperty] private bool _enhancedSecurity;

    /// <summary>Gets whether it was switched off here while saved as on, with a vault to take a
    /// password from; Save asks for the password first (see SettingsViewModel.Confirm). Switching
    /// itself off after a missing click needs no password.</summary>
    public bool EnhancedOffNeedsPassword => !EnhancedSecurity && AppServices.Instance.Settings.EnhancedSecurity && VaultExists && !_passwordChecked;

    partial void OnEnhancedSecurityChanged(bool value) => RefreshPasswordAsk();

    partial void OnVaultExistsChanged(bool value) => RefreshPasswordAsk();

    /// <summary>Shows it off after the shell switched it off on its own (the click never came); nothing to
    /// confirm.</summary>
    internal void EnhancedSecurityTurnedOff()
    {
        EnhancedSecurity = false;
        RefreshPasswordAsk();
    }

    public bool EnhancedSecuritySupported => Xrypt.App.EnhancedSecurity.IsSupported;

    /// <summary>Gets whether the card describes what Enhanced Security does on Linux, which is less than on
    /// Windows.</summary>
    public bool EnhancedSecurityIsLinux { get; } = OperatingSystem.IsLinux();

    /// <summary>Gets whether a click has to confirm the setting after a save (Windows).</summary>
    public bool EnhancedSecurityAsksForClick => EnhancedSecuritySupported && !EnhancedSecurityIsLinux;

    /// <summary>Gets what Enhanced Security cannot do in this Linux session (X11, or Wayland).</summary>
    public string EnhancedDisplayNote { get; } = LinuxEnhancedSecurity.DisplayNote(
        Environment.GetEnvironmentVariable("XDG_SESSION_TYPE"), Environment.GetEnvironmentVariable("WAYLAND_DISPLAY"));

    /// <summary>Raised after a save that switched Enhanced Security on (true) or off
    /// (false).</summary>
    public event Action<bool>? EnhancedSecurityChanged;

    /// <summary>Raised when a browser is disconnected here, so the shell ends its questions on screen.</summary>
    public event Action<CompanionCaller>? BrowserDisconnected;

    // ------------------------------------------------------------------ Browser link

    // Each browser, and the monero: links, show a pill with the state in one word and a line with whatever else
    // is known.
    [ObservableProperty] private string _chromeState = string.Empty;
    [ObservableProperty] private string _chromeStatus = string.Empty;
    [ObservableProperty] private bool _chromeConnected;
    [ObservableProperty] private bool _chromeElsewhere;
    [ObservableProperty] private bool _chromeCanDisconnect;
    [ObservableProperty] private string _firefoxState = string.Empty;
    [ObservableProperty] private string _firefoxStatus = string.Empty;
    [ObservableProperty] private bool _firefoxConnected;
    [ObservableProperty] private bool _firefoxElsewhere;
    [ObservableProperty] private bool _firefoxCanDisconnect;
    [ObservableProperty] private string _linksState = string.Empty;
    [ObservableProperty] private string _linksStatus = string.Empty;
    [ObservableProperty] private bool _linksRegistered;
    [ObservableProperty] private bool _linksElsewhere;
    [ObservableProperty] private bool _linksCanStop;
    [ObservableProperty] private string _companionResult = string.Empty;
    [ObservableProperty] private bool _companionOk;

    /// <summary>Gets or sets whether browser addresses are named after the site (saved with the other settings;
    /// off by default).</summary>
    [ObservableProperty] private bool _companionSavesSiteNames;

    /// <summary>Gets whether browsers can be connected, which requires a real executable rather than a development
    /// run through dotnet.</summary>
    public bool CanConnectBrowsers => AppServices.ExecutablePath is not null;

    public bool LinksSupported => MoneroLinkRegistration.IsSupported && CanConnectBrowsers;

    private void InitializeCompanion()
    {
        EnhancedSecurity = AppServices.Instance.Settings.EnhancedSecurity;
        CompanionSavesSiteNames = AppServices.Instance.Settings.CompanionSavesSiteNames;
        RefreshCompanion();
    }

    /// <summary>Reads the registrations again, as the browsers would find them right now.</summary>
    private void RefreshCompanion()
    {
        AppServices app = AppServices.Instance;
        string exe = AppServices.ExecutablePath ?? string.Empty;
        (ChromeState, ChromeStatus, ChromeConnected, ChromeElsewhere, ChromeCanDisconnect) = DescribeBrowser(CompanionBrowser.Chrome, "chrome", exe);
        (FirefoxState, FirefoxStatus, FirefoxConnected, FirefoxElsewhere, FirefoxCanDisconnect) = DescribeBrowser(CompanionBrowser.Firefox, "firefox", exe);

        RegistrationState links = exe.Length == 0 ? RegistrationState.Unsupported : MoneroLinkRegistration.Status(exe, app.BrowserPaths, app.UserRegistry);
        bool watched = app.Settings.OpensMoneroLinks;
        (LinksState, LinksStatus, LinksRegistered, LinksElsewhere) = links switch
        {
            RegistrationState.Registered => ("Registered", string.Empty, true, false),
            RegistrationState.Elsewhere => ("A different program", "A different program opens them.", false, true),
            RegistrationState.NotRegistered when watched => ("Removed", "Removed by something other than Xrypt.", false, true),
            RegistrationState.NotRegistered => ("Not set up", string.Empty, false, false),
            _ => ("Not offered on this system", string.Empty, false, false),
        };
        LinksCanStop = links == RegistrationState.Registered || watched;
        if (links == RegistrationState.Registered && MoneroLinkRegistration.WindowsUserChoiceOverrides(app.UserRegistry))
        {
            LinksState = "Overridden";
            LinksStatus = "Windows opens them with a different app (Settings, Apps, Default apps).";
            LinksElsewhere = true;
        }
    }

    /// <summary>Returns the row of a browser: the state in one word (the pill), other known details (a line below
    /// it), whether it points here, whether it points elsewhere or was removed behind the app's back, and whether
    /// Disconnect has anything to do.</summary>
    internal static (string state, string detail, bool on, bool elsewhere, bool canDisconnect) DescribeBrowser(CompanionBrowser browser, string key, string exe)
    {
        if (exe.Length == 0)
        {
            return ("Not offered on this system", string.Empty, false, false, false);
        }

        AppServices app = AppServices.Instance;
        bool watched = app.Settings.ConnectedBrowsers.Contains(key);
        RegistrationCheck check = BrowserRegistration.Check(browser, exe, app.BrowserPaths, app.UserRegistry);
        string? pairing = CompanionAccess.PairingKey(browser == CompanionBrowser.Chrome ? CompanionCaller.Chrome : CompanionCaller.Firefox);
        string extension = pairing is null ? string.Empty
            : app.Settings.RefusedExtensions.Contains(pairing) ? "Its extension is denied. Disconnect and Connect to be asked again."
            : app.Settings.AllowedExtensions.Contains(pairing) ? "Its extension is allowed. Disconnect withdraws that."
            : "You are asked about its extension on its first connection.";
        return check.State switch
        {
            RegistrationState.Registered when watched => ("Connected", extension, true, false, true),
            // Set up by an earlier Connect that the settings no longer hold: the channel refuses it (CompanionAccess).
            RegistrationState.Registered => ("Not in use", "Set up earlier, but Xrypt does not answer it. Connect to use it again.", false, false, true),
            RegistrationState.Elsewhere => ("A different program", check.Target is not { } target
                    ? check.Altered
                        ? "Changed by something other than Xrypt: it still points here, but not in the way Xrypt set it up (for example, another extension is allowed). Connect again to restore it."
                        : "Changed by something other than Xrypt: it no longer points to Xrypt."
                    : (check.Altered ? "Changed by something other than Xrypt. " : string.Empty) + "Points to " + ForeignText.ShowPath(target, 80), false, true, true),
            RegistrationState.NotRegistered when watched => ("Removed", "Removed by something other than Xrypt.", false, true, true),
            RegistrationState.NotRegistered => ("Not connected", string.Empty, false, false, false),
            _ => ("Not offered on this system", string.Empty, false, false, false),
        };
    }

    /// <summary>Forgets whether the user let in or turned away the extension of <paramref
    /// name="browser"/>.</summary>
    internal static void ForgetExtension(AppSettings settings, CompanionBrowser browser)
    {
        if (CompanionAccess.PairingKey(browser == CompanionBrowser.Chrome ? CompanionCaller.Chrome : CompanionCaller.Firefox) is { } key)
        {
            settings.AllowedExtensions.Remove(key);
            settings.RefusedExtensions.Remove(key);
        }
    }

    [RelayCommand]
    private void ConnectBrowser(string? which) => ChangeBrowser(which, connect: true);

    [RelayCommand]
    private void DisconnectBrowser(string? which) => ChangeBrowser(which, connect: false);

    private void ChangeBrowser(string? which, bool connect)
    {
        if (which is not ("chrome" or "firefox") || AppServices.ExecutablePath is not { } exe)
        {
            return;
        }

        AppServices app = AppServices.Instance;
        CompanionBrowser browser = which == "chrome" ? CompanionBrowser.Chrome : CompanionBrowser.Firefox;
        string name = browser.ToString();
        bool wasWatched = app.Settings.ConnectedBrowsers.Contains(which);
        try
        {
            if (connect)
            {
                // Recorded as watched first, because a registration made but not recorded would never be checked by
                // the integrity check.
                if (!wasWatched)
                {
                    app.Settings.ConnectedBrowsers.Add(which);
                    app.SaveSettings();
                }

                BrowserRegistration.Register(browser, exe, app.BrowserPaths, app.UserRegistry);
                bool connected = BrowserRegistration.Status(browser, exe, app.BrowserPaths, app.UserRegistry) == RegistrationState.Registered;
                CompanionOk = connected;
                CompanionResult = connected
                    ? $"{name} is connected. Add the Xrypt browser extension to {name} (the README explains how), then open it from its toolbar button."
                    : $"The {name} connection was written, but reading it again does not point to this Xrypt. Try again, or find out what changes the settings of {name}.";
            }
            else
            {
                // Removes the registration of this app, or one another program put in its place.
                BrowserRegistration.Unregister(browser, app.BrowserPaths, app.UserRegistry);
                app.Settings.ConnectedBrowsers.Remove(which);
                ForgetExtension(app.Settings, browser); // connecting again asks again
                BrowserDisconnected?.Invoke(browser == CompanionBrowser.Chrome ? CompanionCaller.Chrome : CompanionCaller.Firefox);
                app.SaveSettings();
                CompanionOk = true;
                CompanionResult = $"{name} is disconnected: its extension cannot reach Xrypt anymore.";
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or PlatformNotSupportedException or System.Security.SecurityException or InvalidDataException)
        {
            if (connect && !wasWatched && BrowserRegistration.Status(browser, exe, app.BrowserPaths, app.UserRegistry) == RegistrationState.NotRegistered)
            {
                app.Settings.ConnectedBrowsers.Remove(which); // nothing was registered after all
                TrySave(app);
            }

            CompanionOk = false;
            CompanionResult = $"The {name} connection could not be changed: {ex.Message}";
            Log.Error("Changing a browser connection failed", ex);
        }

        RefreshCompanion();
    }

    /// <summary>Gets or sets what runs between registering the link handler and reading it back, simulating another
    /// program changing the default at that moment, as desktop settings can (for the checks).</summary>
    internal static Action? AfterLinksRegisteredForTesting { get; set; }

    [RelayCommand]
    private void RegisterLinks() => ChangeLinks(register: true);

    [RelayCommand]
    private void UnregisterLinks() => ChangeLinks(register: false);

    private void ChangeLinks(bool register)
    {
        if (AppServices.ExecutablePath is not { } exe)
        {
            return;
        }

        AppServices app = AppServices.Instance;
        try
        {
            if (register)
            {
                // States what is replaced, because it may be another wallet the user still wants.
                string? before = MoneroLinkRegistration.Status(exe, app.BrowserPaths, app.UserRegistry) == RegistrationState.Elsewhere
                    ? MoneroLinkRegistration.CurrentHandler(app.BrowserPaths, app.UserRegistry)
                    : null;
                app.Settings.OpensMoneroLinks = true;
                app.SaveSettings();
                MoneroLinkRegistration.Register(exe, app.BrowserPaths, app.UserRegistry);
                AfterLinksRegisteredForTesting?.Invoke();
                if (MoneroLinkRegistration.Status(exe, app.BrowserPaths, app.UserRegistry) != RegistrationState.Registered)
                {
                    // Not recorded as watched, because the integrity check would otherwise warn at every start that
                    // links no longer open here.
                    app.Settings.OpensMoneroLinks = false;
                    TrySave(app);
                    CompanionOk = false;
                    CompanionResult = "Xrypt was registered for monero: links, but reading it again does not point to this Xrypt. Try again, or find out what changes your default apps.";
                    RefreshCompanion();
                    return;
                }

                CompanionResult = "monero: links open in Xrypt from now on. Each payment request waits in the Send tab for your review, and nothing is sent until you confirm it." +
                                  (before is { Length: > 0 } ? " It took over from: " + ForeignText.Clean(before, 120) + "." : string.Empty);
            }
            else
            {
                MoneroLinkRegistration.Unregister(exe, app.BrowserPaths, app.UserRegistry); // only that of this copy
                app.Settings.OpensMoneroLinks = false;
                app.SaveSettings();
                CompanionResult = "monero: links do not open in Xrypt anymore.";
            }

            CompanionOk = true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or PlatformNotSupportedException or System.Security.SecurityException or InvalidDataException)
        {
            if (register && MoneroLinkRegistration.Status(exe, app.BrowserPaths, app.UserRegistry) != RegistrationState.Registered)
            {
                app.Settings.OpensMoneroLinks = false;
                TrySave(app);
            }

            CompanionOk = false;
            CompanionResult = "What opens monero: links could not be changed: " + ex.Message;
            Log.Error("Changing the monero: link handler failed", ex);
        }

        RefreshCompanion();
    }

    private static void TrySave(AppServices app)
    {
        try
        {
            app.SaveSettings();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Error("Saving settings failed", ex);
        }
    }

    /// <summary>Part of Save: Enhanced Security is stored like any setting, then the shell applies it. When switched
    /// on it starts unconfirmed, and starts with the app only after the user pressed Leave it on.</summary>
    private void SaveEnhancedSecurity(AppSettings s, bool wanted, out bool changed)
    {
        bool before = s.EnhancedSecurity;
        s.EnhancedSecurity = wanted && EnhancedSecuritySupported;
        changed = before != s.EnhancedSecurity;
        if (changed)
        {
            s.EnhancedSecurityConfirmed = false;
        }
    }

    private void AfterSave(bool enhancedChanged)
    {
        RefreshPasswordAsk();
        if (enhancedChanged)
        {
            EnhancedSecurityChanged?.Invoke(AppServices.Instance.Settings.EnhancedSecurity);
        }
    }
}
