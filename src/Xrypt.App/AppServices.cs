using Xrypt.Engine.Browser;
using Xrypt.Engine.Files;
using Xrypt.Engine.Pricing;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App;

/// <summary>A single object that holds the app-wide services and state and is passed between view
/// models, in place of a dependency injection container.</summary>
public sealed class AppServices
{
    public static AppServices Instance { get; } = new();

    private AppServices()
    {
        DataDirectory = DefaultDataDirectory();
        LogsDirectory = Path.Combine(DataDirectory, "logs");
        VaultPath = Path.Combine(DataDirectory, "wallets.dat");
        PrepareDataFolder(DataDirectory, VaultPath);
        SettingsPath = Path.Combine(DataDirectory, "settings.json");
        // A request that is canceled takes a connection still being made with it, at once and not after .NET's five seconds:
        // it could otherwise reach the network after the route was changed or the vault locked.
        AppContext.SetData("System.Net.SocketsHttpHandler.PendingConnectionTimeoutOnRequestCompletion", 0);

        // A vault without settings (deleted, or a profile restored without them) leaves Tor and its proxy unknown,
        // so no node is contacted until Settings are reviewed. Neither file present means a new install, which
        // starts on Tor.
        Settings = LoadSettings(SettingsPath, VaultPath);
        AttemptLimiter = new AttemptLimiter(Path.Combine(DataDirectory, "attempts.json"));

        // Programs the installer did not place there run only as the user chose them (see
        // ReleaseVerifier).
        ReleaseVerifier.Policy = new BinaryTrustPolicy { PinnedHash = PinnedHashFor, RequireSafeLocation = true };
        WalletRpcInstallRoot = Path.Combine(LocalDataRoot() ?? DataDirectory, "Xrypt", "monero-cli");
        TorInstallRoot = Path.Combine(LocalDataRoot() ?? DataDirectory, "Xrypt", "tor");

        // An install.json counts only under these two folders, which the installers write to. The app
        // folder is excluded, because a program next to the app is a copy the user supplied.
        WalletRpcInstaller.RegisterManagedRoot(WalletRpcInstallRoot);
        Xrypt.Engine.Provisioning.TorInstaller.RegisterManagedRoot(TorInstallRoot);
        TorDataDirectory = Path.Combine(LocalDataRoot() ?? DataDirectory, "Xrypt", "tor-data");
        Tor = new TorController(() => TorInstallRoot, () => TorDataDirectory, () => Settings.TorBinaryPath, () => Settings.UseBuiltInTor && !Settings.StayOffline,
            () => BridgePanelHoldsTor?.Invoke() is { } reason ? throw new TorNotReadyException(reason)
                : new TorBridgeChoice(Settings.TorBridgeMode, [.. Settings.TorBridges], Settings.BridgesUnknown), () => Settings.StayOffline);
        Rates = new RateFeed(() => Settings.FiatRatesEnabled, () => Settings.FiatProvider, () => Settings.FiatCurrency,
            GetRateProxyAsync, new RateFetcher());
        CompanionEndpoint = CompanionEndpoint.ForDataDirectory(DataDirectory);
        BrowserPaths = TestProfile.Root is { } test
            ? new BrowserPaths(Path.Combine(test, "home"), Path.Combine(test, "home", ".config"), Path.Combine(test, "home", ".local", "share"), Path.Combine(test, "local", "Xrypt"))
            : BrowserPaths.ForCurrentUser(Path.Combine(LocalDataRoot() ?? DataDirectory, "Xrypt"));
        UserRegistry = !OperatingSystem.IsWindows() ? null : TestProfile.Root is not null ? new MemoryRegistry() : new WindowsUserRegistry();
    }

    /// <summary>Reads the settings a start goes by. The copy of a missing vault counts as a vault, as it does for the lock
    /// screen: this computer has wallets then, and lost settings said how they connect.</summary>
    internal static AppSettings LoadSettings(string settingsPath, string vaultPath) =>
        AppSettings.LoadForStart(settingsPath, VaultStore.IsLockedHere(vaultPath));

    /// <summary>Makes the data folder ready at a start: folder mode 0700 and file mode 0600, also tightening anything created
    /// earlier under a looser umask, and a vault that a swap cut short left without its name is put back. Not while another
    /// copy of the program runs on the folder: a second launch gets this far before it hands over, and the swap it would
    /// finish could be one that the other copy is making.</summary>
    internal static void PrepareDataFolder(string dataDirectory, string vaultPath)
    {
        RestrictedFiles.EnsureDirectory(dataDirectory);
        if (InstanceLock.IsHeld(dataDirectory))
        {
            return;
        }

        RestrictedFiles.TightenTree(dataDirectory);
        VaultStore.RecoverInterruptedSwap(vaultPath);
    }

    /// <summary>Returns the folder of the vault and settings (%APPDATA%\Xrypt, ~/.config/Xrypt and
    /// so on). The native host of the Browser link uses it to find the running app, without
    /// creating anything.</summary>
    internal static string DefaultDataDirectory() => Path.Combine(UserConfigRoot(), "Xrypt");

    /// <summary>Gets the endpoint on which this app listens for the Browser link and for monero:
    /// links.</summary>
    public CompanionEndpoint CompanionEndpoint { get; }

    /// <summary>Gets the folders from which browsers read native messaging hosts (a throwaway home in
    /// tests).</summary>
    public BrowserPaths BrowserPaths { get; }

    /// <summary>Gets HKEY_CURRENT_USER on Windows (in memory for the screenshot tool and tests), or null
    /// elsewhere.</summary>
    public IUserRegistry? UserRegistry { get; }

    /// <summary>Gets the executable that browsers and monero: links should start, which is this one.
    /// Null when it cannot be determined, as in a development run through the dotnet
    /// command.</summary>
    public static string? ExecutablePath =>
        Environment.ProcessPath is { } path && Path.IsPathFullyQualified(path)
        && !Path.GetFileNameWithoutExtension(path).Equals("dotnet", StringComparison.OrdinalIgnoreCase)
            ? path
            : null;

    /// <summary>Gets the folder where "Download &amp; install Tor" places tor, one subfolder per Tor
    /// Browser release.</summary>
    public string TorInstallRoot { get; }

    /// <summary>Gets the Tor DataDirectory (consensus cache and guard choice, kept between
    /// runs).</summary>
    public string TorDataDirectory { get; }

    /// <summary>Gets the Tor instance of the app.</summary>
    public TorController Tor { get; }

    /// <summary>Gets or sets what returns why Tor may not start now, or null: the bridge panel on screen holds a choice that is
    /// not saved, and Tor would connect without it. The screen with the panel sets it and takes it back.</summary>
    internal Func<string?>? BridgePanelHoldsTor { get; set; }

    /// <summary>Gets the XMR price feed for the currency view in the header. It is queried only while that
    /// view is on, through the wallet route (see <see cref="RateFeed"/>). A check can replace it.</summary>
    public RateFeed Rates { get; internal set; }

    /// <summary>Said wherever something would need a connection while <see cref="AppSettings.StayOffline"/> is on.</summary>
    internal const string StaysOfflineText = "No connection is selected in Settings, so Xrypt contacts nothing.";

    private CancellationTokenSource _online = new();
    private CancellationTokenSource _torDownload = new();

    /// <summary>Gets a token for a download or a question of the program's own, canceled when another route is saved while it
    /// is under way (<see cref="EndTrafficOf"/>).</summary>
    internal CancellationToken WhileOnline => _online.Token;

    /// <summary>Gets the token for the download of Tor, which cannot go through Tor: it is canceled when No connection, or
    /// another way to torproject.org, is saved meanwhile.</summary>
    internal CancellationToken WhileTorDownload => _torDownload.Token;

    /// <summary>Gets the saved route, with the proxy only while it is in use.</summary>
    internal (bool Offline, bool Tor, string Proxy) SavedRoute =>
        Settings.StayOffline ? (true, false, string.Empty)
        : Settings.UseBuiltInTor ? (false, true, string.Empty)
        : (false, false, Settings.ProxyAddress.Trim());

    /// <summary>Ends what the program itself has under way over <paramref name="before"/>, the route that was saved until now:
    /// downloads, the check for updates and the price request. Each took its route as it began and would go on by it, with
    /// new connections among them. Nothing ends when the route is the same. Open wallets keep theirs until the lock.</summary>
    internal void EndTrafficOf((bool Offline, bool Tor, string Proxy) before)
    {
        (bool Offline, bool Tor, string Proxy) now = SavedRoute;
        if (now == before)
        {
            return;
        }

        End(ref _online);
        Rates.Reset();
        if (now.Offline || (!now.Tor && now.Proxy != before.Proxy))
        {
            End(ref _torDownload);
        }

        static void End(ref CancellationTokenSource source)
        {
            CancellationTokenSource ended = source;
            source = new CancellationTokenSource();
            ended.Cancel();
            ended.Dispose();
        }
    }

    /// <summary>Returns the SOCKS proxy for traffic to <paramref name="destination"/> (a node URL, or null for general
    /// internet traffic such as downloads). That is the built-in Tor when it is on (started and awaited here, so
    /// nothing leaves directly in the meantime), otherwise the user's own proxy, otherwise null for a direct
    /// connection. A node on this computer is always contacted directly, whether a proxy or Tor is set: Tor refuses
    /// loopback destinations, a remote proxy would learn about the node without being able to reach it, and that
    /// traffic never leaves the machine.</summary> <exception cref="TorNotReadyException">Thrown when built-in Tor is
    /// on but could not connect, or when the settings wait for review (<see cref="AppSettings.NeedsReview"/>; a node
    /// on this computer is still reachable), and for every destination while <see cref="AppSettings.StayOffline"/> is
    /// on. A <see cref="NodeNeedsRouteException"/> for an .onion or .i2p node the route cannot carry.</exception>
    public async Task<string?> GetNetworkProxyAsync(string? destination, CancellationToken ct = default)
    {
        if (Settings.StayOffline)
        {
            throw new TorNotReadyException(StaysOfflineText);
        }

        if (Settings.NeedsReview && (destination is null || !DaemonAddress.IsLoopback(destination)))
        {
            // The settings were read badly, so the choice of Tor or proxy is unknown and the defaults would
            // mean a direct connection. The network stays closed until the user has reviewed Settings and
            // saved.
            throw new TorNotReadyException(
                "The settings file could not be read, so Xrypt does not know the connection you picked (Tor, proxy). " +
                "No node is contacted until you open Settings, review them and save.");
        }

        if (destination is not null && DaemonAddress.IsLoopback(destination))
        {
            return null;
        }

        if (NodeRouteProblem(destination) is { } problem)
        {
            throw new NodeNeedsRouteException(problem);
        }

        if (Settings.UseBuiltInTor)
        {
            return await Tor.EnsureStartedAsync(ct);
        }

        string proxy = Settings.ProxyAddress.Trim();
        return proxy.Length > 0 ? proxy : null;
    }

    /// <summary>Returns why the saved route cannot carry the address of the node at <paramref name="destination"/>, or null
    /// when it can (<see cref="NodeProbe.RouteProblem"/>).</summary>
    internal string? NodeRouteProblem(string? destination) =>
        NodeProbe.RouteProblem(destination, Settings.UseBuiltInTor, !Settings.UseBuiltInTor && Settings.ProxyAddress.Trim().Length > 0);

    private async Task<string?> GetRateProxyAsync(CancellationToken ct)
    {
        if (Settings.StayOffline)
        {
            throw new Xrypt.Engine.Pricing.RateException(StaysOfflineText);
        }

        if (Settings.NeedsReview)
        {
            throw new TorNotReadyException(
                "The settings file could not be read, so Xrypt does not know the connection you picked (Tor, proxy). " +
                "Nothing leaves until you open Settings, review them and save.");
        }

        if (Settings.UseBuiltInTor)
        {
            if (!Tor.IsReady && !Tor.IsStarting && Tor.ResolveBinary().Length == 0)
            {
                throw new Xrypt.Engine.Pricing.RateException("Built-in Tor is on, but Tor is not installed.");
            }

            // The rates use Tor only once it is connected and never start it, so Tor that the user stopped (or that
            // stopped after failing) stays stopped for them; the feed tries again later.
            if (!Tor.IsReady)
            {
                throw new Xrypt.Engine.Pricing.RateException("Built-in Tor is not connected.");
            }

            return await Tor.EnsureStartedAsync(ct);
        }

        string proxy = Settings.ProxyAddress.Trim();
        return proxy.Length > 0 ? proxy : null;
    }

    /// <summary>Returns the route of a check for updates, which the user starts by pressing the button: the same as the
    /// price rates' (built-in Tor once it is connected, never started for it, or the SOCKS proxy), and null for direct
    /// when the user chose Direct. Throws, sending nothing, while the route is not ready.</summary>
    internal Task<string?> GetUpdateRouteAsync(CancellationToken ct) => GetRateProxyAsync(ct);

    /// <summary>Works like <see cref="GetNetworkProxyAsync"/> for the traffic of an open wallet (its backend
    /// and the app checks of its node). With built-in Tor each wallet gets a SOCKS port of its own, so the
    /// node cannot tell from Tor circuits which wallets belong together. Each opening takes the next port in
    /// turn.</summary> <exception cref="TorNotReadyException">Thrown when built-in Tor is on but could not
    /// connect.</exception>
    public async Task<string?> GetWalletProxyAsync(string destination, CancellationToken ct = default)
    {
        string? proxy = await GetNetworkProxyAsync(destination, ct);
        return proxy is not null && Settings.UseBuiltInTor ? Tor.WalletSocksAddress(proxy) : proxy;
    }

    /// <summary>Returns one word describing how traffic to <paramref name="destination"/> is routed, for the wallet
    /// badge.</summary>
    public string DescribeRoute(string? destination)
    {
        if (Settings.StayOffline)
        {
            return "Offline";
        }

        bool proxied = Settings.UseBuiltInTor || Settings.ProxyAddress.Trim().Length > 0;
        if (proxied && destination is not null && DaemonAddress.IsLoopback(destination))
        {
            return "Local node"; // contacted directly, as GetNetworkProxyAsync does
        }

        return Settings.UseBuiltInTor ? "Tor" : proxied ? "SOCKS proxy" : "Direct";
    }

    /// <summary>Returns %LOCALAPPDATA% on Windows (not the roaming profile, because a 30 MB program should not
    /// follow the user between machines), ~/.local/share on Linux, or null when it cannot be
    /// determined.</summary>
    private static string? LocalDataRoot()
    {
        if (TestProfile.Root is { } testRoot)
        {
            return Path.Combine(testRoot, "local");
        }

        string root = Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify);
        return Path.IsPathFullyQualified(root) ? root : null;
    }

    /// <summary>Gets the folder where "Download &amp; install" places monero-wallet-rpc, one subfolder
    /// per version.</summary>
    public string WalletRpcInstallRoot { get; }

    /// <summary>Returns %APPDATA% on Windows, ~/Library/Application Support on macOS, and
    /// $XDG_CONFIG_HOME or ~/.config on Linux, whether or not the folder exists yet. The default
    /// GetFolderPath option returns "" for a missing folder (such as ~/.config on a fresh Linux
    /// account), and Path.Combine("", "Xrypt") is relative, which would create the vault in the
    /// launch directory and find it only from there.</summary>
    internal static string UserConfigRoot()
    {
        if (TestProfile.Root is { } testRoot)
        {
            return Path.Combine(testRoot, "config");
        }

        string root = Environment.GetFolderPath(
            Environment.SpecialFolder.ApplicationData, Environment.SpecialFolderOption.DoNotVerify);
        if (!Path.IsPathFullyQualified(root))
        {
            throw new InvalidOperationException(
                "Your user profile folder cannot be found (is HOME set?), so there is no safe place for the vault.");
        }

        return root;
    }

    public string DataDirectory { get; }

    /// <summary>Gets every folder the app keeps its own data in (the vault folder, the local data with installed
    /// programs and the Tor state). Secure wallet files are never kept in or below one of them.</summary>
    internal IReadOnlyList<string> OwnFolders =>
        [DataDirectory, Path.GetDirectoryName(Path.GetFullPath(VaultPath)) ?? DataDirectory, Path.Combine(LocalDataRoot() ?? DataDirectory, "Xrypt")];

    public string LogsDirectory { get; }

    public string VaultPath { get; set; }

    public string SettingsPath { get; }

    public AppSettings Settings { get; }

    /// <summary>Gets the counter that tracks and slows down wrong passwords at the lock screen and the Settings gate
    /// (one count for both), stored in attempts.json next to the settings.</summary>
    public AttemptLimiter AttemptLimiter { get; }

    /// <summary>Gets what monero-wallet-rpc resolves to when the user set no explicit path (empty
    /// when it is neither installed by the app nor on PATH).</summary>
    public string ResolvedDefaultWalletRpcBinary => ResolveDefaultWalletRpcBinary();

    /// <summary>Gets the path used to launch monero-wallet-rpc: the explicit setting, otherwise the
    /// default. A bare name typed in Settings is looked up on PATH; a relative path is passed through
    /// so the launcher refuses it (see ExecutableLocator.EnsureLaunchable).</summary>
    public string WalletRpcBinaryPath =>
        string.IsNullOrWhiteSpace(Settings.WalletRpcBinaryPath)
            ? ResolveDefaultWalletRpcBinary()
            : ExecutableLocator.ResolveConfigured(Settings.WalletRpcBinaryPath, Environment.GetEnvironmentVariable("PATH"));

    public string DefaultDaemonAddress => Settings.DefaultDaemonAddress;

    public int DefaultNetworkIndex => Settings.DefaultNetworkIndex;

    public int AutoRefreshSeconds => Settings.AutoRefreshSeconds;
    public int AutoLockMinutes => Settings.AutoLockMinutes;

    /// <summary>Raised when Settings saved a new History layout (<see cref="AppSettings.HistoryDetailed"/>), so open
    /// wallets read it again.</summary>
    public event Action? HistoryLayoutChanged;

    internal void RaiseHistoryLayoutChanged() => HistoryLayoutChanged?.Invoke();

    /// <summary>False when part of the change had to wait because the settings are under review (see
    /// AppSettings.Save).</summary>
    public bool SaveSettings() => Settings.Save(SettingsPath);

    /// <summary>Saves from Settings. The user has reviewed the choices, so badly read settings now belong to
    /// the user.</summary>
    public void SaveSettingsConfirmed()
    {
        if (Settings.NeedsReview)
        {
            AppSettings.KeepCopyBeforeReviewSave(SettingsPath);
        }

        Settings.SaveReviewed(SettingsPath);
    }

    /// <summary>Returns the hash a program (a monero-wallet-rpc or tor the installer did not place) was
    /// chosen with. A program in use without a recorded hash (found on PATH, or chosen before hashes were
    /// recorded) is recorded once as it is now, and any later change is refused. Lost settings no longer hold what was
    /// recorded, so nothing is recorded anew until they are reviewed. With the vault gone as well, Settings ask for the
    /// password of that vault, so a new one can only be made first: until there is one, monero-wallet-rpc runs as on a new
    /// install. A vault that is restored instead still waits for the review.</summary>
    private string? PinnedHashFor(string path)
    {
        lock (Settings.PinGate)
        {
            if (Settings.PinnedPrograms.TryGetValue(path, out string? pinned))
            {
                return pinned;
            }
        }

        bool review = Settings.NeedsReview, isWalletRpc = SamePath(path, WalletRpcBinaryPath);
        bool inUse = !review && (isWalletRpc || SamePath(path, Tor.ResolveBinary()));
        bool forNewVault = review && isWalletRpc && VaultStore.IsMissingWithRecovery(VaultPath);
        if (!inUse && !forNewVault)
        {
            return null;
        }

        string hash;
        try
        {
            hash = ReleaseVerifier.Sha256Hex(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }

        if (forNewVault)
        {
            return hash;
        }

        lock (Settings.PinGate)
        {
            if (Settings.PinnedPrograms.TryGetValue(path, out string? other))
            {
                return other; // recorded in the meantime by another wallet starting; the first record stands
            }

            Settings.PinnedPrograms[path] = hash;
        }

        SaveSettings();
        return hash;
    }

    private static bool SamePath(string a, string b) => a.Length > 0 && AppSettings.PathComparer.Equals(a, b);

    /// <summary>Records the current hash of a program the user just chose (the caller saves the settings).
    /// Returns false when the file cannot be read.</summary>
    public bool PinProgram(string path)
    {
        try
        {
            string hash = ReleaseVerifier.Sha256Hex(path);
            lock (Settings.PinGate)
            {
                Settings.PinnedPrograms[path] = hash;
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>Returns why a program the user is about to choose (a resolved full path) is not acceptable
    /// because it sits where other accounts could replace it, or null when it is acceptable or the installer
    /// placed it there (its own checks apply). An install.json outside the installer folders counts for
    /// nothing, and the location is checked.</summary>
    public string? ChoiceProblem(string path, string what)
    {
        if (!Path.IsPathFullyQualified(path) || !File.Exists(path))
        {
            return null; // the launch check explains the problem
        }

        if (WalletRpcInstaller.IsInstallerManaged(path) || Xrypt.Engine.Provisioning.TorInstaller.IsInstallerManaged(path))
        {
            return null;
        }

        return ReleaseVerifier.UnsafeLocationReason(path) is { } reason
            ? $"{what} is not usable from there: {reason} Move it to a folder that only you can change (one under your user profile, for example)."
            : null;
    }

    /// <summary>Returns true when a hash is recorded for <paramref name="path"/> and the file now has a
    /// different one.</summary>
    public bool PinDiffers(string path)
    {
        string? pinned;
        lock (Settings.PinGate)
        {
            if (!Settings.PinnedPrograms.TryGetValue(path, out pinned))
            {
                return false;
            }
        }

        try
        {
            return File.Exists(path) && !string.Equals(pinned, ReleaseVerifier.Sha256Hex(path), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    /// <summary>Creates a wallet backend whose node traffic goes through <paramref name="proxy"/>
    /// (from <see cref="GetNetworkProxyAsync"/>), or direct when it is null. With <paramref name="offline"/>, and always
    /// while <see cref="AppSettings.StayOffline"/> is on, it runs without a node.</summary>
    public MoneroWalletService CreateWalletService(string? proxy, bool offline = false) =>
        new(WalletRpcBinaryPath, new WalletRpcOptions { ProxyAddress = proxy, Offline = offline || Settings.StayOffline });

    /// <summary>Creates a backend that makes or checks a wallet whose node is <paramref name="daemon"/>, over the route to
    /// it, or without a node while <see cref="AppSettings.StayOffline"/> is on. The setting is read once, so a change
    /// meanwhile never leads to a connection without the route. It also runs without a node when lost settings hold the node
    /// back and the vault is missing as well: Settings then ask for the password of that vault, which someone who sets up a
    /// new one in its place may not have.</summary>
    public async Task<MoneroWalletService> CreateHelperServiceAsync(string daemon, CancellationToken ct)
    {
        bool offline = Settings.StayOffline
                       || (Settings.NeedsReview && !DaemonAddress.IsLoopback(daemon) && VaultStore.IsMissingWithRecovery(VaultPath));
        return CreateWalletService(offline ? null : await GetNetworkProxyAsync(daemon, ct), offline);
    }

    /// <summary>Gets the backends started briefly outside an open wallet (seed generation, import
    /// checks).</summary>
    public ScratchBackends ScratchBackends { get; } = new();

    private string ResolveDefaultWalletRpcBinary()
    {
        string exe = ExecutableLocator.WalletRpcFileName;

        // A copy placed by the in-app installer comes first, and only while its bytes still match the
        // hash recorded after the signed checksum check. The user's own copy on PATH follows, which runs
        // only from a folder others cannot change and with the hash first seen (ReleaseVerifier). The
        // folder of this program is not searched: the zip can be unpacked in Downloads, where a file of
        // that name may be one the user never chose. The result is always an absolute path, because the
        // launcher refuses bare names.
        string? installed = Xrypt.Engine.Provisioning.WalletRpcInstaller.FindInstalledVerified(WalletRpcInstallRoot);
        if (installed is not null)
        {
            return installed;
        }

        // An install whose hashes do not match (or whose install.json is missing) is not offered, because
        // it is neither verified nor chosen by the user; it is reinstalled from Settings rather than run
        // quietly.
        return ExecutableLocator.FindOnPath(exe, Environment.GetEnvironmentVariable("PATH")) ?? string.Empty;
    }

    /// <summary>A throwaway folder that stands in for the user profile, for the screenshot tool and
    /// the in-process end-to-end test. Set <see cref="Root"/> before anything touches <see
    /// cref="Instance"/>, because Windows takes the profile folders from the shell and setting
    /// APPDATA or HOME does not move them. It is a separate class because setting a static field of
    /// AppServices would first create the instance with the real folders.</summary>
    internal static class TestProfile
    {
        internal static string? Root { get; set; }

        /// <summary>Returns the app folders and files (vault, settings) that lie outside <paramref
        /// name="root"/>. A run meant to stay inside a throwaway profile stops when there are
        /// any.</summary>
        internal static string[] PathsOutside(string root)
        {
            AppServices app = Instance;
            string prefix = Path.TrimEndingDirectorySeparator(root) + Path.DirectorySeparatorChar;
            BrowserPaths browsers = app.BrowserPaths;
            return new[] { app.DataDirectory, app.VaultPath, app.SettingsPath, app.WalletRpcInstallRoot, app.TorInstallRoot, app.TorDataDirectory,
                    browsers.Home, browsers.ConfigHome, browsers.DataHome, browsers.AppLocalData }
                .Where(path => !(Path.TrimEndingDirectorySeparator(path) + Path.DirectorySeparatorChar).StartsWith(prefix, StringComparison.Ordinal))
                .ToArray();
        }
    }
}
