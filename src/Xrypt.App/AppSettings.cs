using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Xrypt.Engine.Files;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Pricing;
using Xrypt.Engine.Tor;

namespace Xrypt.App;

/// <summary>Application settings that hold no secrets and can be changed by the user (binary path,
/// default node, refresh interval). They are stored as plain JSON in the data directory and
/// deliberately kept out of the encrypted vault, since nothing in them is sensitive.</summary>
public sealed class AppSettings
{
    /// <summary>Gets or sets an explicit monero-wallet-rpc path; empty means it is resolved automatically
    /// (bundled folder, then PATH).</summary>
    public string WalletRpcBinaryPath { get; set; } = "";

    /// <summary>Gets or sets the node that pre-fills the node field when a wallet is
    /// created.</summary>
    public string DefaultDaemonAddress { get; set; } = "http://127.0.0.1:38081";

    /// <summary>Gets or sets the default network: 0 Mainnet, 1 Stagenet, 2 Testnet. Stagenet is the
    /// default because this is beta software and a first wallet should not start on real money.
    /// Mainnet remains one click away, behind its warning.</summary>
    public int DefaultNetworkIndex { get; set; } = 1;

    /// <summary>Gets or sets how often the open wallet polls balance, height and history
    /// again.</summary>
    public int AutoRefreshSeconds { get; set; } = 20;

    /// <summary>Gets or sets the idle lock in minutes without input; 0 means never.</summary>
    public int AutoLockMinutes { get; set; } = 10;

    /// <summary>Gets or sets whether the wallet locks when the system locks the session or goes to sleep (on by default,
    /// on Windows, Linux and macOS).</summary>
    public bool LockWhenSystemLocks { get; set; } = true;

    /// <summary>Gets or sets whether balances on the wallet screen are hidden until
    /// revealed.</summary>
    public bool HideBalances { get; set; }

    /// <summary>Gets or sets whether the scan of each wallet is kept between unlocks in the sync cache next
    /// to the vault (off by default), so unlocking resumes where the scan ended instead of scanning again
    /// from the restore height. The part of the cache that belongs to a profile reveals how far its wallets
    /// had synced.</summary>
    public bool KeepSyncProgress { get; set; }

    /// <summary>Gets or sets whether the hint below the sync bar that suggests <see cref="KeepSyncProgress"/>
    /// was dismissed for good. It is the same for every password, so it reveals nothing about which one is
    /// used.</summary>
    public bool HideKeepSyncHint { get; set; }

    /// <summary>Gets or sets whether History shows the detailed ledger (date, labels, in, out and balance columns)
    /// instead of two-line rows. Off by default; Settings, Appearance.</summary>
    public bool HistoryDetailed { get; set; }

    /// <summary>Gets or sets an optional SOCKS proxy for the node traffic of the wallet backend
    /// (for example "127.0.0.1:9050" for Tor). Empty means a direct connection. It is passed to
    /// monero-wallet-rpc as --proxy, so the configured node never sees the real IP address of the
    /// user.</summary>
    public string ProxyAddress { get; set; } = "";

    /// <summary>Gets or sets whether node traffic (and the in-app downloads) uses the Tor of the app. While it is on
    /// nothing goes direct, and node traffic waits until Tor is connected. It overrides <see cref="ProxyAddress"/>. A
    /// node on this computer (127.0.0.1) is contacted directly, because Tor cannot reach it and nothing leaves the
    /// machine. It is on for a new install (<see cref="LoadForStart"/>), and a file that does not mention it reads as
    /// off.</summary>
    public bool UseBuiltInTor { get; set; }

    /// <summary>Gets or sets whether Xrypt uses no connection at all (Settings, Network &amp; privacy, No connection; off
    /// by default). No node is contacted, not even one on this computer, Tor does not run, nothing is downloaded or asked,
    /// and wallet backends start without a node, which offline signing needs. The other route choices keep their values. It
    /// is the same for every password.</summary>
    public bool StayOffline { get; set; }

    /// <summary>Gets or sets whether the balance is also shown in a currency (off by default). While off, no
    /// price service is contacted. When on, the rate is requested through the wallet route, never directly (see
    /// RateFeed). It is the same for every password.</summary>
    public bool FiatRatesEnabled { get; set; }

    /// <summary>Gets or sets the price service the user picked (<see cref="RateAdapters"/>): "coingecko",
    /// "coinpaprika" or "kraken". Empty means none, so nothing is requested.</summary>
    public string FiatProvider { get; set; } = "";

    /// <summary>Gets or sets the currency shown next to XMR: "USD", "CAD", "EUR" or "GBP". Empty means XMR
    /// only.</summary>
    public string FiatCurrency { get; set; } = "";

    /// <summary>Gets or sets an explicit tor binary. Empty means the one Xrypt installed, otherwise
    /// tor on PATH.</summary>
    public string TorBinaryPath { get; set; } = "";

    /// <summary>Gets or sets the bridges the built-in Tor uses (Settings, Network &amp; privacy, and the first-run Tor
    /// setup): empty for none (the default), "obfs4", "snowflake" or "meek" for the bridges built into the installed
    /// Tor, or "custom" for <see cref="TorBridges"/> (see <see cref="TorBridgeConfig"/>).</summary>
    public string TorBridgeMode { get; set; } = "";

    /// <summary>Gets or sets the bridge lines the user pasted, normalized (<see cref="TorBridgeLines"/>). They are kept
    /// when another choice is made, so a switch does not lose them, and are stored here as written, in plain text,
    /// because Tor starts before the vault opens.</summary>
    public List<string> TorBridges { get; set; } = new();

    /// <summary>Gets or sets the main window bounds at the last close (0 means never saved). Not
    /// secret and the same for every password, so it reveals nothing about which one was
    /// used.</summary>
    public double WindowWidth { get; set; }

    public double WindowHeight { get; set; }

    public bool WindowMaximized { get; set; }

    /// <summary>Gets or sets the appearance: "Dark" (the default), "Light", or "System" to follow the
    /// operating system (see <see cref="AppTheme"/>). The same for every password.</summary>
    public string Theme { get; set; } = AppTheme.Dark;

    /// <summary>Gets or sets Enhanced Security (Windows and Linux, off by default). On Linux it closes the memory of the
    /// app and its wallet backends to other programs, from the next start. On Windows the window is excluded from
    /// screenshots, recordings and screen sharing, the app refuses to run on a hidden desktop, only key
    /// presses and clicks from a real keyboard, mouse, touchscreen or pen act on it, and other programs
    /// can neither read its window through accessibility interfaces nor open its memory or that of its
    /// wallet backend. Like every setting here, it is the same for every password.</summary>
    public bool EnhancedSecurity { get; set; }

    /// <summary>Gets or sets whether Enhanced Security was confirmed (the user pressed Leave it on) since
    /// it was last switched on. Until then it is not trusted to start with the app, because the app may
    /// have been closed while nothing could be clicked; a start that finds it unconfirmed leaves it
    /// off.</summary>
    public bool EnhancedSecurityConfirmed { get; set; }

    /// <summary>Gets or sets the browsers connected to the Browser link from this app ("chrome", "firefox").
    /// The list lets the app notice when a connection is changed behind its back (another program posing as
    /// Xrypt) and gates the channel: only a listed browser gets answers (CompanionAccess). An install that
    /// connected a browser before the gate existed already lists it, so it keeps working.</summary>
    public List<string> ConnectedBrowsers { get; set; } = new();

    /// <summary>Gets or sets whether the user made this app the handler for monero: links (kept for the
    /// same purpose as above).</summary>
    public bool OpensMoneroLinks { get; set; }

    /// <summary>Gets or sets the browser extensions the user let in on their first connection
    /// (CompanionAccess.PairingKey, for example "chrome:iaep…"). Disconnecting the browser in Settings
    /// forgets the answer.</summary>
    public List<string> AllowedExtensions { get; set; } = new();

    /// <summary>Gets or sets the browser extensions the user turned away; they are not asked about again until the
    /// browser is connected again.</summary>
    public List<string> RefusedExtensions { get; set; } = new();

    /// <summary>Gets or sets whether an address handed to the browser is labeled with the site (or with
    /// the text typed in the extension). Off by default, so the vault records only "Browser" and not
    /// where you shop.</summary>
    public bool CompanionSavesSiteNames { get; set; }

    /// <summary>Gets or sets whether the Browser link's native host answers only when a browser started it (see
    /// <c>BrowserParent</c>). On by default, and a file that does not say false keeps it on. Only an edit of
    /// settings.json turns it off, which the browser link tests do for their runs: no screen, message or request of the
    /// Browser link changes it, and the app writes back the value it read.</summary>
    public bool BrowserParentCheck { get; set; } = true;

    /// <summary>Gets or sets the programs the user chose (a personal copy of monero-wallet-rpc or tor, or one found on
    /// PATH), by full path, with the SHA-256 (hex) of the file when it was chosen. Xrypt runs such a file only while
    /// it still has that hash (see ReleaseVerifier). Not secret and the same for every password.</summary>
    public Dictionary<string, string> PinnedPrograms { get; set; } = new(PathComparer);

    /// <summary>The comparer for paths in <see cref="PinnedPrograms"/>.</summary>
    internal static StringComparer PathComparer => OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    /// <summary>Gets whether the last Load found a settings file that was unreadable, not understood or
    /// missing values, and used defaults for them (a damaged file is kept next to the original as *.bad).
    /// See <see cref="NeedsReview"/>.</summary>
    public static bool RecoveredFromCorruptFile { get; private set; }

    /// <summary>Gets what the last Load lost, in words the notice and Settings repeat; empty when nothing was
    /// lost.</summary>
    public static string RecoveredDescription { get; private set; } = string.Empty;

    /// <summary>Gets whether the settings were read badly (or are missing next to a vault), so what they say
    /// about Tor, the proxy and the programs to run is unknown. No node is contacted until the user has reviewed
    /// Settings and saved. Meanwhile a save writes only the choices that do not decide where traffic goes or
    /// what runs (see <see cref="UnprotectedProperties"/>), merged into the existing file content, and writes
    /// nothing at all over a file that cannot be read (it may still be valid; another program may only have held
    /// it briefly).</summary>
    [JsonIgnore]
    public bool NeedsReview { get; private set; }

    /// <summary>Gets or sets the marker written to the file while <see cref="NeedsReview"/> holds and a
    /// save had to write something (the Enhanced Security way back, a browser connection, the window
    /// position), so the next start stays closed too instead of finding a file that looks complete. Null
    /// otherwise; a normal save never writes it.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ReviewPending { get; set; }

    /// <summary>Gets or sets whether the last load could not read the route (<see cref="UseBuiltInTor"/> and
    /// <see cref="ProxyAddress"/>): the file was missing beside a vault, unreadable or damaged, or either value was
    /// absent or of the wrong type. Under review, Settings then starts from the built-in Tor; a route the file stated
    /// is shown as it was. Not saved.</summary>
    internal bool RouteUnknown { get; set; }

    /// <summary>Gets or sets whether the bridges are unknown: the file was missing beside a vault, unreadable or damaged,
    /// <see cref="TorBridgeMode"/> or <see cref="TorBridges"/> was of the wrong type, the mode was not one Xrypt knows, or
    /// a pasted line did not pass <see cref="TorBridgeLines"/> (it is dropped). The built-in Tor does not start
    /// meanwhile, since without the bridges it would reach the Tor network directly. A review that ends without bridges
    /// does not end this: it is saved and holds over every restart until the user chooses bridges, or none, in the bridge
    /// panel. Not written while it is false.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool BridgesUnknown { get; set; }

    /// <summary>Marks the settings as reviewed: from now on the values belong to the user and are saved. Bridges that are
    /// unknown stay so unless a bridge choice is left, because the review screen shows "Not used" for what was lost.</summary>
    public void ConfirmReview()
    {
        NeedsReview = false;
        ReviewPending = null;
        RouteUnknown = false;
        BridgesUnknown &= string.IsNullOrEmpty(TorBridgeMode);
    }

    /// <summary>Saves what the user has reviewed. When the file cannot be written, the review goes on and the network stays
    /// closed, since the choices are nowhere but on the screen.</summary>
    public void SaveReviewed(string path)
    {
        var review = (NeedsReview, ReviewPending, RouteUnknown, BridgesUnknown);
        ConfirmReview();
        try
        {
            Save(path);
        }
        catch
        {
            (NeedsReview, ReviewPending, RouteUnknown, BridgesUnknown) = review;
            throw;
        }
    }

    /// <summary>Returns what puts every value back as it is now, for a save that fails, so that this run does not go by
    /// choices the file does not hold. Of <see cref="PinnedPrograms"/> only <paramref name="programs"/> go back, since a
    /// backend starting on another thread can record a hash meanwhile.</summary>
    internal Action Remember(params string[] programs)
    {
        (PropertyInfo Property, object? Value)[] values = [.. typeof(AppSettings).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => p.CanWrite && p.Name != nameof(PinnedPrograms)).Select(p => (p, p.GetValue(this)))];
        (string Path, string? Hash)[] pins;
        lock (PinGate)
        {
            pins = [.. programs.Select(p => (p, PinnedPrograms.GetValueOrDefault(p)))];
        }

        return () =>
        {
            foreach ((PropertyInfo property, object? value) in values)
            {
                property.SetValue(this, value);
            }

            lock (PinGate)
            {
                foreach ((string path, string? hash) in pins)
                {
                    if (hash is null)
                    {
                        PinnedPrograms.Remove(path);
                    }
                    else
                    {
                        PinnedPrograms[path] = hash;
                    }
                }
            }
        };
    }

    /// <summary>The properties a save may write while <see cref="NeedsReview"/> holds: choices that say
    /// nothing about nodes, routes (Tor, proxy) or programs to run. Everything else, including any property
    /// added later, stays as the file has it until the user reviews Settings.</summary>
    private static readonly string[] UnprotectedProperties =
    [
        nameof(EnhancedSecurity), nameof(EnhancedSecurityConfirmed), nameof(ConnectedBrowsers),
        nameof(AllowedExtensions), nameof(RefusedExtensions), nameof(CompanionSavesSiteNames),
        nameof(OpensMoneroLinks), nameof(WindowWidth), nameof(WindowHeight), nameof(WindowMaximized),
        nameof(HideBalances),
    ];

    /// <summary>Keeps the network closed until the settings are reviewed (see <see cref="NeedsReview"/>).</summary>
    internal void RequireReview(string what)
    {
        NeedsReview = true;
        RecoveredFromCorruptFile = true;
        RecoveredDescription = what;
    }

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    private static readonly object SaveGate = new();

    /// <summary>Held while <see cref="PinnedPrograms"/> is changed, rebuilt or written (a backend starting on another
    /// thread records a hash while Settings saves). Never held while taking <see cref="SaveGate"/>.</summary>
    internal readonly object PinGate = new();

    private static readonly string[] ReadAttempts = ["1", "2", "3", "4"];

    /// <summary>Returns the settings the app starts with. An existing file is read as is, so an update never
    /// changes a choice it holds, and an unreadable one waits for review in Settings (<see cref="NeedsReview"/>).
    /// Without a file next to a vault, the connection is unknown as well and waits in the same way. Without a file
    /// and without a vault this is a new install: it starts on the built-in Tor, and the first-run screens offer
    /// Direct as the alternative. Nothing is written here; the first save writes the choices the user has made by
    /// then.</summary>
    internal static AppSettings LoadForStart(string path, bool vaultExists)
    {
        AppSettings settings = Load(path, out bool found);
        if (!found && vaultExists)
        {
            settings.RequireReview("settings.json is missing, so the way Xrypt connects (Tor, proxy) is unknown.");
            settings.RouteUnknown = true;
            settings.BridgesUnknown = true;
        }
        else if (!found)
        {
            settings.UseBuiltInTor = true;
        }

        return settings;
    }

    public static AppSettings Load(string path) => Load(path, out _);

    private static AppSettings Load(string path, out bool found)
    {
        RecoveredFromCorruptFile = false;
        RecoveredDescription = string.Empty;
        found = File.Exists(path);
        if (!found)
        {
            return new AppSettings();
        }

        // A program that holds the file open briefly (antivirus, a sync or backup client) must not make
        // the app think the file is damaged, so it is read again a few times first.
        string? text = null;
        foreach (string _ in ReadAttempts)
        {
            try
            {
                text = RestrictedFiles.ReadBoundedText(path, 4 * 1024 * 1024);
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(150);
            }
        }

        var settings = new AppSettings();
        if (text is null)
        {
            settings.RequireReview("settings.json could not be read (a different program may have it open), so its choices are unknown.");
            settings.RouteUnknown = true;
            settings.BridgesUnknown = true;
            return settings;
        }

        JsonElement root;
        try
        {
            using JsonDocument document = JsonDocument.Parse(text);
            root = document.RootElement.Clone();
            if (root.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty property in root.EnumerateObject())
                {
                    _ = property.Name; // one that is no valid text throws here, and not at each lookup below
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return DamagedFile(path, settings, "settings.json is damaged, so its choices are unknown.");
        }

        if (root.ValueKind != JsonValueKind.Object)
        {
            return DamagedFile(path, settings, "settings.json contains no settings, so its choices are unknown.");
        }

        // A single value of the wrong type (a hand edit such as a quoted "false"; a trailing comma
        // elsewhere is a different case) loses only that value, not the whole file.
        var lost = new List<string>();
        foreach (PropertyInfo property in typeof(AppSettings).GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            if (!property.CanWrite || property.GetCustomAttribute<JsonIgnoreAttribute>() is not null
                || !root.TryGetProperty(property.Name, out JsonElement value))
            {
                continue;
            }

            try
            {
                property.SetValue(settings, value.Deserialize(property.PropertyType));
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException or NotSupportedException or FormatException or ArgumentException)
            {
                lost.Add(property.Name);
            }
        }

        if (root.TryGetProperty(nameof(ReviewPending), out JsonElement pending) && pending.ValueKind == JsonValueKind.String)
        {
            // Skipped above because it carries a JsonIgnore condition. A text that cannot be read still asks for the review.
            try
            {
                settings.ReviewPending = pending.GetString();
            }
            catch (InvalidOperationException)
            {
                settings.ReviewPending = "The settings were not checked.";
            }
        }

        if (lost.Contains(nameof(StayOffline)))
        {
            settings.StayOffline = true; // a computer meant to stay offline never connects because of a damaged value
        }

        settings.RouteUnknown = !root.TryGetProperty(nameof(UseBuiltInTor), out _) || !root.TryGetProperty(nameof(ProxyAddress), out _)
                                || lost.Contains(nameof(UseBuiltInTor)) || lost.Contains(nameof(ProxyAddress));
        bool badBridges = lost.Contains(nameof(TorBridgeMode)) || lost.Contains(nameof(TorBridges))
                          || !TorBridgeConfig.Modes.Contains(settings.TorBridgeMode ?? string.Empty, StringComparer.Ordinal);
        settings.Clamp();
        badBridges |= !settings.KeepValidBridges();

        // A save under review writes no bridges into a file that was lost, so such a file does not say "none" (see
        // SaveDuringReview). Any value of the marker but false counts, as it is written only to hold Tor back.
        settings.BridgesUnknown = badBridges
                                  || (root.TryGetProperty(nameof(BridgesUnknown), out JsonElement unknown) && unknown.ValueKind != JsonValueKind.False)
                                  || (!string.IsNullOrWhiteSpace(settings.ReviewPending) && !root.TryGetProperty(nameof(TorBridgeMode), out _));
        if (lost.Count > 0)
        {
            settings.RequireReview("These settings were unreadable and went back to their defaults: " + string.Join(", ", lost) + "." + KeepAsBad(path));
        }
        else if (!settings.UseBuiltInTor && settings.ProxyAddress.Trim() is { Length: > 0 } proxy && !Xrypt.Engine.Rpc.NodeProbe.IsSocksHostPort(proxy))
        {
            // Settings never saves a proxy in another form, so this one is a hand edit or a host name from an older
            // version. It would reach wallet-rpc's config file and the program's own SOCKS connections as written, so
            // nothing leaves until it is corrected in Settings, as for a damaged file. With the built-in Tor the
            // proxy is never used, so it is not looked at.
            settings.RequireReview("The SOCKS proxy in settings.json is not an IP address and port, such as 127.0.0.1:9050." + KeepAsBad(path));
        }
        else if (badBridges)
        {
            // Settings save only bridges that pass the check, so these are a hand edit or come from another version. Tor
            // waits until they are reviewed, as it would reach the network without them.
            settings.RequireReview("The bridges in settings.json are not all bridges Xrypt accepts, so Tor waits until Settings are reviewed and saved." + KeepAsBad(path));
        }
        else if (!string.IsNullOrWhiteSpace(settings.ReviewPending))
        {
            // An earlier run could not trust the file and saved only what is safe to save, so it is still
            // unreviewed.
            settings.RequireReview(Cap(settings.ReviewPending));
        }

        return settings;
    }

    private static AppSettings DamagedFile(string path, AppSettings defaults, string what)
    {
        defaults.RequireReview(what + KeepAsBad(path));
        defaults.RouteUnknown = true;
        defaults.BridgesUnknown = true;
        return defaults;
    }

    /// <summary>Copies the file as it is to *.bad and returns the sentence that says so, or an empty string when there is
    /// no copy.</summary>
    private static string KeepAsBad(string path)
    {
        try
        {
            File.Copy(path, path + ".bad", overwrite: true);
            return " The file as it was is kept as settings.json.bad.";
        }
        catch
        {
            return string.Empty; // best effort
        }
    }

    /// <summary>Keeps the pasted bridge lines that pass <see cref="TorBridgeLines"/>, normalized, at most ten, and
    /// returns whether every line did.</summary>
    private bool KeepValidBridges()
    {
        var kept = new List<string>();
        bool all = true;
        foreach (string line in TorBridges)
        {
            if (TorBridgeLines.ParseLine(line, out _) is { } bridge && kept.Count < TorBridgeLines.MaxLines)
            {
                if (!kept.Contains(bridge.Line, StringComparer.Ordinal))
                {
                    kept.Add(bridge.Line);
                }
            }
            else
            {
                all = false;
            }
        }

        TorBridges = kept;
        return all;
    }

    /// <summary>Writes the settings. While <see cref="NeedsReview"/> holds, only the unprotected choices are
    /// written, merged into the existing file content (see <see cref="UnprotectedProperties"/>). Returns
    /// true when everything was written and false when something was held back, which is logged and never
    /// silent.</summary>
    public bool Save(string path)
    {
        if (NeedsReview)
        {
            return SaveDuringReview(path);
        }

        lock (SaveGate)
        {
            Clamp();
            RecoveredFromCorruptFile = false; // a successful save writes a valid file again
            string json;
            lock (PinGate)
            {
                json = JsonSerializer.Serialize(this, Options);
            }

            WriteFile(path, json);
        }

        return true;
    }

    private bool SaveDuringReview(string path)
    {
        lock (SaveGate)
        {
            Clamp();
            JsonObject target;
            if (!File.Exists(path))
            {
                target = new JsonObject();
            }
            else
            {
                string? text = ReadForMerge(path);
                if (text is null)
                {
                    // Still unreadable, so its content is unknown and nothing is written over it.
                    Log.Warn("Settings: settings.json could not be read, so this change was not saved. Open Settings and save to keep it.");
                    return false;
                }

                if (ParseObject(text) is { } parsed)
                {
                    target = parsed;
                }
                else if (KeepBadCopy(path, text))
                {
                    target = new JsonObject(); // damaged, and kept as *.bad before it is replaced
                }
                else
                {
                    Log.Warn("Settings: settings.json is damaged and no copy of it could be kept, so this change was not saved. Open Settings and save to keep it.");
                    return false;
                }
            }

            JsonNode me;
            lock (PinGate)
            {
                me = JsonSerializer.SerializeToNode(this, Options)!; // a backend starting on another thread may be pinning a program
            }

            foreach (string name in UnprotectedProperties)
            {
                target[name] = me[name]?.DeepClone();
            }

            target[nameof(ReviewPending)] = string.IsNullOrWhiteSpace(RecoveredDescription) ? "The settings were not checked." : Cap(RecoveredDescription);
            WriteFile(path, target.ToJsonString(Options));
        }

        Log.Info("Settings: saved the window, browser and Enhanced Security choices; the rest waits until Settings is saved.");
        return false;
    }

    private static string Cap(string text) => text.Length <= 300 ? text : text[..300];

    /// <summary>Copies a damaged settings file, whose text is <paramref name="text"/>, to *.bad before it is replaced
    /// (S1-07). A *.bad that already holds that text counts as kept; one that holds other text (the file as it was
    /// damaged at start) is not overwritten, and nothing is kept, so the caller writes nothing.</summary>
    private static bool KeepBadCopy(string path, string text)
    {
        string bad = path + ".bad";
        try
        {
            if (File.Exists(bad))
            {
                return RestrictedFiles.ReadBoundedText(bad, 4 * 1024 * 1024) == text;
            }

            File.Copy(path, bad);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>Keeps the file as it is now as *.bad, unless one is there already, before a save after a review
    /// replaces it (S1-06): a file that was only locked at start still holds the earlier route and program hashes,
    /// which the save writes over with what the review screen showed.</summary>
    internal static void KeepCopyBeforeReviewSave(string path)
    {
        try
        {
            if (File.Exists(path) && !File.Exists(path + ".bad"))
            {
                File.Copy(path, path + ".bad");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warn("Settings: the earlier settings.json could not be kept as settings.json.bad.");
        }
    }

    private static string? ReadForMerge(string path)
    {
        foreach (string _ in ReadAttempts)
        {
            try
            {
                return RestrictedFiles.ReadBoundedText(path, 4 * 1024 * 1024);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(150);
            }
        }

        return null;
    }

    private static JsonObject? ParseObject(string text)
    {
        try
        {
            var json = JsonNode.Parse(text) as JsonObject;
            _ = json?.Count; // reads the names now: one that is there twice throws here
            _ = json?.ToJsonString(); // and this reads the values: text that is no valid Unicode throws here, not at the save
            return json;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    private static void WriteFile(string path, string json)
    {
        string tmp = path + ".tmp";
        try
        {
            RestrictedFiles.WriteAllText(tmp, json);
            if (File.Exists(path))
            {
                File.Replace(tmp, path, destinationBackupFileName: null);
            }
            else
            {
                File.Move(tmp, path);
            }
        }
        catch
        {
            try { if (File.Exists(tmp)) { File.Delete(tmp); } } catch { /* ignore */ }
            throw;
        }
    }

    /// <summary>Returns the pins as the file holds them, keeping only well-formed entries (a path and a hex SHA-256),
    /// at most 40. The dictionary of the file compares paths exactly while the app compares them as the system does
    /// (case-insensitive on Windows), so two entries can name one path, and the first is kept. Never none: a program in
    /// use without a pin is pinned as it is now, so dropping both would require a changed file; with either hash kept,
    /// a file that matches neither is refused until it is chosen again in Settings.</summary>
    internal static Dictionary<string, string> CleanPins(IEnumerable<KeyValuePair<string, string>>? pins, StringComparer paths)
    {
        var clean = new Dictionary<string, string>(paths);
        foreach ((string key, string value) in (pins ?? [])
                     .Where(p => p.Key is { Length: > 0 and <= 1024 } && p.Value is { Length: 64 } && p.Value.All(Uri.IsHexDigit))
                     .Take(40))
        {
            clean.TryAdd(key, value.ToUpperInvariant());
        }

        return clean;
    }

    private void Clamp()
    {
        WalletRpcBinaryPath ??= "";
        DefaultDaemonAddress ??= "";
        ProxyAddress ??= "";
        TorBinaryPath ??= "";
        TorBridgeMode = TorBridgeConfig.Modes.Contains(TorBridgeMode ?? string.Empty, StringComparer.Ordinal) ? TorBridgeMode ?? "" : "";
        TorBridges = (TorBridges ?? new List<string>()).Where(b => b is not null).ToList();
        FiatProvider = RateAdapters.Find(FiatProvider)?.Id ?? "";
        FiatCurrency = RateAdapters.Find(FiatProvider)?.Supports(FiatCurrency) == true ? FiatCurrency : "";
        lock (PinGate)
        {
            PinnedPrograms = CleanPins(PinnedPrograms, PathComparer);
        }
        ConnectedBrowsers = (ConnectedBrowsers ?? new List<string>())
            .Where(b => b is "chrome" or "firefox").Distinct(StringComparer.Ordinal).ToList();
        AllowedExtensions = (AllowedExtensions ?? new List<string>()).Where(k => k is { Length: > 0 and <= 200 }).Distinct(StringComparer.Ordinal).ToList();
        RefusedExtensions = (RefusedExtensions ?? new List<string>()).Where(k => k is { Length: > 0 and <= 200 }).Distinct(StringComparer.Ordinal).ToList();
        if (WindowWidth is < 0 or > 20000 || double.IsNaN(WindowWidth) || WindowHeight is < 0 or > 20000 || double.IsNaN(WindowHeight))
        {
            WindowWidth = WindowHeight = 0;
        }
        if (DefaultNetworkIndex is < 0 or > 2)
        {
            DefaultNetworkIndex = 1;
        }

        AutoRefreshSeconds = Math.Clamp(AutoRefreshSeconds, 5, 600);
        if (AutoLockMinutes != 0)
        {
            AutoLockMinutes = Math.Clamp(AutoLockMinutes, 1, 240);
        }
    }
}
