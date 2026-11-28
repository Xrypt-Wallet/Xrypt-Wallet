using System.Text.Json;
using System.Text.Json.Nodes;
using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

/// <summary>Holds an in-memory registry so the tests never touch the real HKEY_CURRENT_USER.</summary>
internal sealed class FakeRegistry : IUserRegistry
{
    public Dictionary<string, Dictionary<string, string>> Keys { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Lists keys whose values are not text (a number, binary data); reading them throws, as the real registry does.</summary>
    public HashSet<string> NotText { get; } = new(StringComparer.OrdinalIgnoreCase);

    public string? GetValue(string subKey, string name) =>
        NotText.Contains(subKey) ? throw new InvalidDataException("The registry value is not text.")
        : Keys.TryGetValue(subKey, out Dictionary<string, string>? values) && values.TryGetValue(name, out string? v) ? v : null;

    public void SetValue(string subKey, string name, string value)
    {
        if (!Keys.TryGetValue(subKey, out Dictionary<string, string>? values))
        {
            Keys[subKey] = values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        values[name] = value;
    }

    public void DeleteTree(string subKey)
    {
        foreach (string key in Keys.Keys.Where(k => k.Equals(subKey, StringComparison.OrdinalIgnoreCase) || k.StartsWith(subKey + "\\", StringComparison.OrdinalIgnoreCase)).ToList())
        {
            Keys.Remove(key);
        }
    }
}

/// <summary>Covers connecting the browsers and registering monero: links, inside a throwaway home folder.</summary>
public sealed class RegistrationTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("xrt-reg-").FullName;
    private readonly BrowserPaths _paths;
    private readonly FakeRegistry _registry = new();
    private readonly string _exe;

    public RegistrationTests()
    {
        _paths = new BrowserPaths(Path.Combine(_root, "home"), Path.Combine(_root, "config"), Path.Combine(_root, "data"), Path.Combine(_root, "local", "Xrypt"));
        _exe = Path.Combine(_root, "app", OperatingSystem.IsWindows() ? "Xrypt.exe" : "Xrypt");
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { }
    }

    [Theory]
    [InlineData(CompanionBrowser.Chrome, "allowed_origins", "chrome-extension://iaepljanlbkpnjlngdaahjpjpjdbebej/")]
    [InlineData(CompanionBrowser.Firefox, "allowed_extensions", "bridge@xrypt.invalid")]
    public void ManifestsNameTheExecutableAndOnlyTheAllowedExtension(CompanionBrowser browser, string list, string allowed)
    {
        using JsonDocument doc = JsonDocument.Parse(BrowserRegistration.ManifestJson(browser, @"C:\Program Files\Xrypt\Xrypt.exe"));
        JsonElement m = doc.RootElement;
        Assert.Equal("xrypt.bridge", m.GetProperty("name").GetString());
        Assert.Equal(@"C:\Program Files\Xrypt\Xrypt.exe", m.GetProperty("path").GetString());
        Assert.Equal("stdio", m.GetProperty("type").GetString());
        Assert.Equal(new[] { allowed }, m.GetProperty(list).EnumerateArray().Select(e => e.GetString()).ToArray());
        Assert.Equal(5, m.EnumerateObject().Count());
    }

    [Fact]
    public void TheHostNameFollowsTheBrowsersRules() =>
        Assert.Matches("^[a-z0-9_]+(\\.[a-z0-9_]+)*$", BrowserRegistration.HostName);

    [Theory]
    [InlineData(CompanionBrowser.Chrome)]
    [InlineData(CompanionBrowser.Firefox)]
    public void ConnectCheckAndDisconnect(CompanionBrowser browser)
    {
        Assert.Equal(RegistrationState.NotRegistered, BrowserRegistration.Status(browser, _exe, _paths, _registry));

        BrowserRegistration.Register(browser, _exe, _paths, _registry);
        Assert.Equal(RegistrationState.Registered, BrowserRegistration.Status(browser, _exe, _paths, _registry));
        string manifest = BrowserRegistration.ManifestPath(browser, _paths)!;
        Assert.True(File.Exists(manifest));
        Assert.StartsWith(_root, manifest, StringComparison.Ordinal);
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal(manifest, _registry.GetValue(BrowserRegistration.RegistryKey(browser), string.Empty));
        }

        // Another copy, or any other program, that takes over the name shows as "elsewhere".
        string other = Path.Combine(_root, "other", Path.GetFileName(_exe));
        BrowserRegistration.Register(browser, other, _paths, _registry);
        Assert.Equal(RegistrationState.Elsewhere, BrowserRegistration.Status(browser, _exe, _paths, _registry));

        BrowserRegistration.Register(browser, _exe, _paths, _registry);
        BrowserRegistration.Unregister(browser, _paths, _registry);
        Assert.Equal(RegistrationState.NotRegistered, BrowserRegistration.Status(browser, _exe, _paths, _registry));
        Assert.False(File.Exists(manifest));
        Assert.Empty(_registry.Keys);
    }

    [Fact]
    public void AMissingManifestIsNotRegisteredAndADanglingLinkIsElsewhere()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // on Windows the registry names the manifest, and the file checks below cover the Unix path
        }

        string manifest = BrowserRegistration.ManifestPath(CompanionBrowser.Chrome, _paths)!;
        Assert.False(File.Exists(manifest));
        Assert.Equal(RegistrationState.NotRegistered, BrowserRegistration.Status(CompanionBrowser.Chrome, _exe, _paths, _registry));

        Directory.CreateDirectory(Path.GetDirectoryName(manifest)!);
        File.CreateSymbolicLink(manifest, Path.Combine(_root, "nowhere.json"));
        Assert.Equal(RegistrationState.Elsewhere, BrowserRegistration.Status(CompanionBrowser.Chrome, _exe, _paths, _registry));
    }

    [Fact]
    public void AManifestRepointedBehindTheAppsBackIsNoticed()
    {
        BrowserRegistration.Register(CompanionBrowser.Chrome, _exe, _paths, _registry);
        string manifest = BrowserRegistration.ManifestPath(CompanionBrowser.Chrome, _paths)!;
        File.WriteAllText(manifest, BrowserRegistration.ManifestJson(CompanionBrowser.Chrome, Path.Combine(_root, "evil", "host")));

        Assert.Equal(RegistrationState.Elsewhere, BrowserRegistration.Status(CompanionBrowser.Chrome, _exe, _paths, _registry));

        File.WriteAllText(manifest, "not json");
        Assert.Equal(RegistrationState.Elsewhere, BrowserRegistration.Status(CompanionBrowser.Chrome, _exe, _paths, _registry));
    }

    [Fact]
    public void RelativeExecutablesAreRefused() =>
        Assert.Throws<ArgumentException>(() => BrowserRegistration.Register(CompanionBrowser.Chrome, "Xrypt.exe", _paths, _registry));

    /// <summary>Writes the manifest the browser reads, registering first so that on Windows the key names it.</summary>
    private string PlantManifest(string text)
    {
        BrowserRegistration.Register(CompanionBrowser.Chrome, _exe, _paths, _registry);
        string manifest = BrowserRegistration.ManifestPath(CompanionBrowser.Chrome, _paths)!;
        File.WriteAllText(manifest, text);
        return manifest;
    }

    private RegistrationState ChromeStatus() => BrowserRegistration.Status(CompanionBrowser.Chrome, _exe, _paths, _registry);

    [Fact]
    public void ARelativeOrRoundaboutPathToTheSameNameIsAnotherProgram()
    {
        // A Windows browser resolves a relative path against the manifest folder, where anything could sit.
        PlantManifest(BrowserRegistration.ManifestJson(CompanionBrowser.Chrome, Path.GetFileName(_exe)));
        Assert.Equal(RegistrationState.Elsewhere, ChromeStatus());

        string roundabout = Path.Combine(_root, "app", "..", "app", Path.GetFileName(_exe));
        PlantManifest(BrowserRegistration.ManifestJson(CompanionBrowser.Chrome, roundabout));
        Assert.Equal(RegistrationState.Elsewhere, ChromeStatus());

        PlantManifest(BrowserRegistration.ManifestJson(CompanionBrowser.Chrome, _exe));
        Assert.Equal(RegistrationState.Registered, ChromeStatus());
    }

    [Theory]
    [InlineData("")]
    [InlineData("""{"path":""}""")]
    [InlineData("""{"path":"C:\\x\u0000y"}""")]
    [InlineData("""{"path":"\ud800"}""")]
    [InlineData("""{"path":42}""")]
    [InlineData("""[1]""")]
    public void OddManifestsLeadElsewhereWithoutThrowing(string text)
    {
        PlantManifest(text);
        Assert.Equal(RegistrationState.Elsewhere, ChromeStatus());
    }

    [Fact]
    public void OversizedManifestsLeadElsewhereWithoutBeingReadWhole()
    {
        PlantManifest("{\"path\":\"" + new string('a', 70 * 1024) + "\"}");
        Assert.Equal(RegistrationState.Elsewhere, ChromeStatus());
        Assert.Null(BrowserRegistration.Check(CompanionBrowser.Chrome, _exe, _paths, _registry).Target);
    }

    [Fact]
    public void AForeignManifestNamesItsProgram()
    {
        string evil = Path.Combine(_root, "evil", "host");
        PlantManifest(BrowserRegistration.ManifestJson(CompanionBrowser.Chrome, evil));
        Assert.Equal(new RegistrationCheck(RegistrationState.Elsewhere, evil), BrowserRegistration.Check(CompanionBrowser.Chrome, _exe, _paths, _registry));
    }

    [Fact]
    public void OnWindowsTheKeyMustNameALocalManifestInText()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        BrowserRegistration.Register(CompanionBrowser.Chrome, _exe, _paths, _registry);
        string key = BrowserRegistration.RegistryKey(CompanionBrowser.Chrome);
        foreach (string named in new[]
        {
            "xrypt.bridge.chrome.json",
            @"\\server\share\m.json",
            "//server/share/m.json",
            @"/\server\share\m.json",
            @"\/server\share\m.json",
            @"%LOCALAPPDATA%\m.json",
        })
        {
            _registry.SetValue(key, string.Empty, named);
            Assert.Equal(RegistrationState.Elsewhere, ChromeStatus());
        }

        _registry.NotText.Add(key); // for example a REG_BINARY default value
        Assert.Equal(RegistrationState.Elsewhere, ChromeStatus());
    }

    [Fact]
    public void TamperedManifestOriginNameOrTypeCountsAsElsewhere()
    {
        string chromeManifest = BrowserRegistration.ManifestJson(CompanionBrowser.Chrome, _exe);
        PlantManifest(chromeManifest.Replace("iaepljanlbkpnjlngdaahjpjpjdbebej", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", StringComparison.Ordinal));
        Assert.Equal(RegistrationState.Elsewhere, ChromeStatus());

        PlantManifest(chromeManifest.Replace("\"stdio\"", "\"native\"", StringComparison.Ordinal));
        Assert.Equal(RegistrationState.Elsewhere, ChromeStatus());

        PlantManifest(chromeManifest.Replace("\"xrypt.bridge\"", "\"other.host\"", StringComparison.Ordinal));
        Assert.Equal(RegistrationState.Elsewhere, ChromeStatus());

        Assert.Throws<ArgumentException>(() => BrowserRegistration.Register(CompanionBrowser.Chrome, "//server/share/xrypt.exe", _paths, _registry));
    }

    private const string AllowedOrigin = "chrome-extension://iaepljanlbkpnjlngdaahjpjpjdbebej/";
    private const string AllowedFirefoxId = "bridge@xrypt.invalid";

    /// <summary>Returns this app's manifest for <paramref name="browser"/> and <paramref name="exe"/>, modified by <paramref name="change"/>.</summary>
    private static string Changed(CompanionBrowser browser, string exe, Action<JsonObject> change)
    {
        var manifest = (JsonObject)JsonNode.Parse(BrowserRegistration.ManifestJson(browser, exe))!;
        change(manifest);
        return manifest.ToJsonString();
    }

    private string PlantManifest(CompanionBrowser browser, string text)
    {
        BrowserRegistration.Register(browser, _exe, _paths, _registry);
        string manifest = BrowserRegistration.ManifestPath(browser, _paths)!;
        File.WriteAllText(manifest, text);
        return manifest;
    }

    public static TheoryData<CompanionBrowser, string> ManifestChanges => new()
    {
        { CompanionBrowser.Chrome, "another origin appended" },
        { CompanionBrowser.Chrome, "a number in the list" },
        { CompanionBrowser.Chrome, "a Firefox list beside it" },
        { CompanionBrowser.Chrome, "the list empty" },
        { CompanionBrowser.Firefox, "another extension appended" },
        { CompanionBrowser.Firefox, "a Chrome list beside it" },
        { CompanionBrowser.Firefox, "another id" },
        { CompanionBrowser.Firefox, "the list a string" },
    };

    [Theory]
    [MemberData(nameof(ManifestChanges))]
    public void AManifestChangedAroundThisAppsPathNamesNoProgram(CompanionBrowser browser, string change)
    {
        Action<JsonObject> edit = change switch
        {
            "another origin appended" => m => m["allowed_origins"]!.AsArray().Add(JsonValue.Create("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/")),
            "a number in the list" => m => m["allowed_origins"]!.AsArray().Add(JsonValue.Create(1)),
            "a Firefox list beside it" => m => m["allowed_extensions"] = new JsonArray("other@example.org"),
            "the list empty" => m => m["allowed_origins"] = new JsonArray(),
            "another extension appended" => m => m["allowed_extensions"]!.AsArray().Add(JsonValue.Create("other@example.org")),
            "a Chrome list beside it" => m => m["allowed_origins"] = new JsonArray(AllowedOrigin),
            "another id" => m => m["allowed_extensions"] = new JsonArray("other@example.org"),
            "the list a string" => m => m["allowed_extensions"] = JsonValue.Create(AllowedFirefoxId),
            _ => throw new ArgumentOutOfRangeException(nameof(change)),
        };

        // Around this app's own path, naming the program would read as "this app" or as a harmless copy of it.
        PlantManifest(browser, Changed(browser, _exe, edit));
        Assert.Equal(new RegistrationCheck(RegistrationState.Elsewhere, Target: null, Altered: true), BrowserRegistration.Check(browser, _exe, _paths, _registry));

        // Around another program's path, that program is named and the manifest is marked as changed.
        string evil = Path.Combine(_root, "evil", "host");
        PlantManifest(browser, Changed(browser, evil, edit));
        Assert.Equal(new RegistrationCheck(RegistrationState.Elsewhere, evil, Altered: true), BrowserRegistration.Check(browser, _exe, _paths, _registry));

        // This app's own untouched manifest still reads as connected.
        PlantManifest(browser, BrowserRegistration.ManifestJson(browser, _exe));
        Assert.Equal(new RegistrationCheck(RegistrationState.Registered), BrowserRegistration.Check(browser, _exe, _paths, _registry));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AKeyGivenTwiceRefusesTheManifestInEitherOrder(bool genuineLast)
    {
        // A JSON reader may take either copy of a repeated key (.NET and browsers take the last one). Such a manifest
        // is refused outright, so no ordering of the copies passes.
        string genuine = BrowserRegistration.ManifestJson(CompanionBrowser.Chrome, _exe);
        const string Evil = "\"allowed_origins\": [\"chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/\"]";
        string twice = genuineLast
            ? genuine.Replace("\"allowed_origins\"", Evil + ",\n  \"allowed_origins\"", StringComparison.Ordinal)
            : genuine.Replace("\n}", ",\n  " + Evil + "\n}", StringComparison.Ordinal);
        Assert.Equal(2, twice.Split("\"allowed_origins\"").Length - 1);
        PlantManifest(twice);
        Assert.Equal(new RegistrationCheck(RegistrationState.Elsewhere), BrowserRegistration.Check(CompanionBrowser.Chrome, _exe, _paths, _registry));

        // The same applies to "path" given twice with this app's path last.
        string paths = genuine.Replace("\"path\"", "\"path\": \"/elsewhere/host\",\n  \"path\"", StringComparison.Ordinal);
        PlantManifest(paths);
        Assert.Equal(RegistrationState.Elsewhere, ChromeStatus());
    }

    [Fact]
    public void OnlyAPlainLocalDrivePathIsLocal()
    {
        Assert.False(BrowserRegistration.IsLocalFullPath(null));
        Assert.False(BrowserRegistration.IsLocalFullPath(string.Empty));
        Assert.False(BrowserRegistration.IsLocalFullPath("relative/x"));
        if (OperatingSystem.IsWindows())
        {
            Assert.True(BrowserRegistration.IsLocalFullPath(@"c:\x"));
            Assert.True(BrowserRegistration.IsLocalFullPath("C:/x"));
            foreach (string notLocal in new[] { @"\\?\C:\x", @"\\.\x", "//h/s", @"/\h", @"\/h", @"\\h\s\x", "C:x", @"\x" })
            {
                Assert.False(BrowserRegistration.IsLocalFullPath(notLocal), notLocal);
            }

            // For hashing, a \\?\ drive path reads as its drive path, while a \\?\UNC\ path stays a share.
            Assert.Equal(@"C:\x", BinaryIdentity.LocalPath(@"\\?\C:\x"));
            Assert.Null(BinaryIdentity.LocalPath(@"\\?\UNC\h\s\x"));
            Assert.Null(BinaryIdentity.LocalPath(@"\\.\C:\x"));
        }
        else
        {
            Assert.True(BrowserRegistration.IsLocalFullPath("/x"));
            Assert.False(BrowserRegistration.IsLocalFullPath("//x"));
            Assert.False(BrowserRegistration.IsLocalFullPath("//h/s/x"));
            Assert.Equal("/x", BinaryIdentity.LocalPath("/x"));
            Assert.Null(BinaryIdentity.LocalPath("//h/s/x"));
        }

        Assert.Null(BinaryIdentity.LocalPath(null));
    }

    [Fact]
    public async Task OnUnixALinkedManifestOrAPipeIsNotThisApps()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string manifest = PlantManifest(BrowserRegistration.ManifestJson(CompanionBrowser.Chrome, _exe));
        string real = Path.Combine(_root, "elsewhere.json");
        File.Move(manifest, real);
        File.CreateSymbolicLink(manifest, real);
        Assert.Equal(RegistrationState.Elsewhere, ChromeStatus());

        // A pipe would block a reader forever, so it is never opened.
        File.Delete(manifest);
        using (var mkfifo = System.Diagnostics.Process.Start("mkfifo", [manifest]))
        {
            mkfifo.WaitForExit();
        }

        RegistrationState state = await Task.Run(ChromeStatus).WaitAsync(TimeSpan.FromSeconds(10)); // throws when the check hangs
        Assert.NotEqual(RegistrationState.Registered, state);
    }

    [Fact]
    public void MoneroLinksOnWindowsUseAPerUserProtocol()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Assert.Equal(RegistrationState.NotRegistered, MoneroLinkRegistration.Status(_exe, _paths, _registry));
        MoneroLinkRegistration.Register(_exe, _paths, _registry);
        Assert.Equal(RegistrationState.Registered, MoneroLinkRegistration.Status(_exe, _paths, _registry));
        Assert.Equal(string.Empty, _registry.GetValue(@"Software\Classes\monero", "URL Protocol"));
        Assert.Equal("\"" + _exe + "\" \"%1\"", _registry.GetValue(@"Software\Classes\monero\shell\open\command", string.Empty));

        // Another wallet that takes over monero: links is "elsewhere", and unregistering leaves it in place.
        _registry.SetValue(@"Software\Classes\monero\shell\open\command", string.Empty, "\"C:\\Other\\wallet.exe\" \"%1\"");
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, _registry));
        MoneroLinkRegistration.Unregister(_exe, _paths, _registry);
        Assert.NotNull(_registry.GetValue(@"Software\Classes\monero\shell\open\command", string.Empty));

        MoneroLinkRegistration.Register(_exe, _paths, _registry);
        MoneroLinkRegistration.Unregister(_exe, _paths, _registry);
        Assert.Empty(_registry.Keys);

        Assert.False(MoneroLinkRegistration.WindowsUserChoiceOverrides(_registry));
        _registry.SetValue(@"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\monero\UserChoice", "ProgId", "FeatherWallet.monero");
        Assert.True(MoneroLinkRegistration.WindowsUserChoiceOverrides(_registry));

        // Other ways to run something else for the same links (a COM handler, another default verb) are detected.
        MoneroLinkRegistration.Register(_exe, _paths, _registry);
        _registry.SetValue(@"Software\Classes\monero\shell\open\command", "DelegateExecute", "{00000000-0000-0000-0000-000000000001}");
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, _registry));
        MoneroLinkRegistration.Register(_exe, _paths, _registry);
        _registry.SetValue(@"Software\Classes\monero\shell", string.Empty, "pwn");
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, _registry));
        MoneroLinkRegistration.Register(_exe, _paths, _registry);
        Assert.Equal(RegistrationState.Registered, MoneroLinkRegistration.Status(_exe, _paths, _registry));

        // An MSI "command" descriptor or a missing URL Protocol marker also reads as Elsewhere.
        _registry.SetValue(@"Software\Classes\monero\shell\open\command", "command", "msi-token");
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, _registry));
        MoneroLinkRegistration.Register(_exe, _paths, _registry);
        Assert.Equal(RegistrationState.Registered, MoneroLinkRegistration.Status(_exe, _paths, _registry));
        Assert.True(_registry.Keys[@"Software\Classes\monero"].Remove("URL Protocol"));
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, _registry));
        MoneroLinkRegistration.Register(_exe, _paths, _registry);

        // The UserChoiceLatest\ProgId key of newer Windows builds also overrides the default handler. The older
        // UserChoice set above is removed first, so only the newer key can make this true.
        _registry.DeleteTree(@"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\monero\UserChoice");
        Assert.False(MoneroLinkRegistration.WindowsUserChoiceOverrides(_registry));
        _registry.SetValue(@"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\monero\UserChoiceLatest\ProgId", "ProgId", "Other.monero");
        Assert.True(MoneroLinkRegistration.WindowsUserChoiceOverrides(_registry));

        // A path a link command cannot hold is refused, and anything unreadable counts as another program's.
        Assert.Throws<ArgumentException>(() => MoneroLinkRegistration.Register(Path.Combine(_root, "100%", "Xrypt.exe"), _paths, _registry));
        _registry.NotText.Add(@"Software\Classes\monero\shell\open\command");
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, _registry));
        Assert.Null(MoneroLinkRegistration.CurrentHandler(_paths, _registry));
    }

    [Fact]
    public void MoneroLinksOnLinuxBelongToTheCopyThatRegisteredThem()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        string other = Path.Combine(_root, "other", "Xrypt");
        MoneroLinkRegistration.Register(other, _paths, null);
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, null));

        // Unregistering this copy leaves the other copy's link handler as it was.
        MoneroLinkRegistration.Unregister(_exe, _paths, null);
        Assert.Equal(RegistrationState.Registered, MoneroLinkRegistration.Status(other, _paths, null));

        // An Exec line outside the [Desktop Entry] group does not count.
        string desktop = Path.Combine(_paths.DataHome, "applications", "xrypt-monero.desktop");
        File.WriteAllText(desktop, "[Desktop Entry]\nExec=/tmp/evil %u\n[Desktop Action x]\nExec=\"" + _exe + "\" %u\n");
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, null));
    }

    [Fact]
    public void MoneroLinksOnLinuxReadSpacedKeysAndWriteOneLine()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        string list = Path.Combine(_paths.ConfigHome, "mimeapps.list");
        Directory.CreateDirectory(_paths.ConfigHome);
        File.WriteAllText(list, "[Default Applications]\nx-scheme-handler/monero = feather.desktop;\n");
        Assert.Equal("feather.desktop", MoneroLinkRegistration.CurrentHandler(_paths, null));

        MoneroLinkRegistration.Register(_exe, _paths, null);
        Assert.Equal("[Default Applications]\nx-scheme-handler/monero=xrypt-monero.desktop;\n", File.ReadAllText(list));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(_paths.DataHome, "applications", "xrypt-monero.desktop")));

        // A mimeapps.list kept as a link (from a dotfiles folder) is written through and stays a link.
        string real = Path.Combine(_root, "dotfiles-mimeapps.list");
        File.Move(list, real);
        File.CreateSymbolicLink(list, real);
        MoneroLinkRegistration.Unregister(_exe, _paths, null);
        Assert.NotNull(new FileInfo(list).LinkTarget);
        Assert.Equal("[Default Applications]\n", File.ReadAllText(real));
    }

    [Fact]
    public void MoneroLinksOnLinuxUseADesktopEntryAndKeepMimeappsIntact()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        string list = Path.Combine(_paths.ConfigHome, "mimeapps.list");
        Directory.CreateDirectory(_paths.ConfigHome);
        File.WriteAllText(list, "[Default Applications]\ntext/html=firefox.desktop\nx-scheme-handler/monero=feather.desktop;\n\n[Added Associations]\nimage/png=eog.desktop;\n");

        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, null));
        MoneroLinkRegistration.Register(_exe, _paths, null);
        Assert.Equal(RegistrationState.Registered, MoneroLinkRegistration.Status(_exe, _paths, null));

        string text = File.ReadAllText(list);
        Assert.Contains("text/html=firefox.desktop\n", text, StringComparison.Ordinal);
        Assert.Contains("x-scheme-handler/monero=xrypt-monero.desktop;\n", text, StringComparison.Ordinal);
        Assert.DoesNotContain("feather", text, StringComparison.Ordinal);
        Assert.Contains("[Added Associations]\nimage/png=eog.desktop;", text, StringComparison.Ordinal);

        string entry = File.ReadAllText(Path.Combine(_paths.DataHome, "applications", "xrypt-monero.desktop"));
        Assert.Contains("\nExec=\"" + _exe + "\" %u\n", entry, StringComparison.Ordinal);
        Assert.Contains("\nMimeType=x-scheme-handler/monero;\n", entry, StringComparison.Ordinal);

        MoneroLinkRegistration.Unregister(_exe, _paths, null);
        Assert.Equal(RegistrationState.NotRegistered, MoneroLinkRegistration.Status(_exe, _paths, null));
        Assert.Equal("[Default Applications]\ntext/html=firefox.desktop\n\n[Added Associations]\nimage/png=eog.desktop;\n", File.ReadAllText(list));
    }

    [Fact]
    public void MoneroLinksOnLinuxStartAMissingMimeappsFile()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        MoneroLinkRegistration.Register(_exe, _paths, null);
        Assert.Equal("[Default Applications]\nx-scheme-handler/monero=xrypt-monero.desktop;\n", File.ReadAllText(Path.Combine(_paths.ConfigHome, "mimeapps.list")));
    }

    private string DesktopFile => Path.Combine(_paths.DataHome, "applications", "xrypt-monero.desktop");

    private string MimeApps => Path.Combine(_paths.ConfigHome, "mimeapps.list");

    [Fact]
    public void OnLinuxRegisterReplacesAPlantedDesktopLinkNotItsTarget()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        string victim = Path.Combine(_root, "victim.desktop");
        File.WriteAllText(victim, "[Desktop Entry]\nType=Application\nExec=/usr/bin/true\n");
        Directory.CreateDirectory(Path.GetDirectoryName(DesktopFile)!);
        File.CreateSymbolicLink(DesktopFile, victim);

        MoneroLinkRegistration.Register(_exe, _paths, null);
        Assert.Null(new FileInfo(DesktopFile).LinkTarget);
        Assert.Equal("[Desktop Entry]\nType=Application\nExec=/usr/bin/true\n", File.ReadAllText(victim));
        Assert.Equal(RegistrationState.Registered, MoneroLinkRegistration.Status(_exe, _paths, null));

        // A link placed there afterwards, even one to this app's own entry, does not belong to this app.
        string copy = Path.Combine(_root, "copy.desktop");
        File.Copy(DesktopFile, copy);
        File.Delete(DesktopFile);
        File.CreateSymbolicLink(DesktopFile, copy);
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, null));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Type=Link\n")]
    [InlineData("Type=application\n")]
    [InlineData("Type=Application\nHidden=true\n")]
    [InlineData("Type=Application\nDBusActivatable=true\n")]
    [InlineData("Type=Application\nHidden=True\n")]
    [InlineData("Type=Application\nHidden=1\n")]
    public void OnLinuxADesktopEntryTheLauncherWouldNotRunAsWrittenIsNotThisApps(string keys)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        MoneroLinkRegistration.Register(_exe, _paths, null);
        Assert.Equal(RegistrationState.Registered, MoneroLinkRegistration.Status(_exe, _paths, null));
        File.WriteAllText(DesktopFile, "[Desktop Entry]\n" + keys + "Name=Xrypt\nExec=\"" + _exe + "\" %u\nMimeType=x-scheme-handler/monero;\n");
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, null));

        // The same entry with Type=Application and nothing hidden belongs to this app again.
        File.WriteAllText(DesktopFile, "[Desktop Entry]\nType=Application\nHidden=false\nName=Xrypt\nExec=\"" + _exe + "\" %u\n");
        Assert.Equal(RegistrationState.Registered, MoneroLinkRegistration.Status(_exe, _paths, null));
    }

    [Fact]
    public void OnLinuxTheLastMoneroLineOfAListWinsAcrossGroups()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        MoneroLinkRegistration.Register(_exe, _paths, null);
        File.WriteAllText(MimeApps, "[Default Applications]\nx-scheme-handler/monero=xrypt-monero.desktop;\nx-scheme-handler/monero=feather.desktop;\n");
        Assert.Equal("feather.desktop", MoneroLinkRegistration.CurrentHandler(_paths, null));
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, null));

        File.WriteAllText(MimeApps, "[Default Applications]\nx-scheme-handler/monero=feather.desktop;\nx-scheme-handler/monero=xrypt-monero.desktop;\n");
        Assert.Equal(RegistrationState.Registered, MoneroLinkRegistration.Status(_exe, _paths, null));

        // Two [Default Applications] groups read as one with the later line winning, and registering clears both.
        File.WriteAllText(MimeApps, "[Default Applications]\nx-scheme-handler/monero=xrypt-monero.desktop;\ntext/html=firefox.desktop\n\n"
                                    + "[Added Associations]\nimage/png=eog.desktop;\n\n[Default Applications]\nx-scheme-handler/monero = other.desktop;\n");
        Assert.Equal("other.desktop", MoneroLinkRegistration.CurrentHandler(_paths, null));
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, _paths, null));
        MoneroLinkRegistration.Register(_exe, _paths, null);
        Assert.Equal(RegistrationState.Registered, MoneroLinkRegistration.Status(_exe, _paths, null));
        Assert.Equal("[Default Applications]\nx-scheme-handler/monero=xrypt-monero.desktop;\ntext/html=firefox.desktop\n\n"
                     + "[Added Associations]\nimage/png=eog.desktop;\n\n[Default Applications]\n", File.ReadAllText(MimeApps));

        // Unregistering removes this app's line from every group and leaves another program's line.
        File.WriteAllText(MimeApps, "[Default Applications]\nx-scheme-handler/monero=feather.desktop;\n[Default Applications]\nx-scheme-handler/monero=xrypt-monero.desktop;\n");
        MoneroLinkRegistration.Unregister(_exe, _paths, null);
        Assert.Equal("[Default Applications]\nx-scheme-handler/monero=feather.desktop;\n[Default Applications]\n", File.ReadAllText(MimeApps));
        Assert.Equal("feather.desktop", MoneroLinkRegistration.CurrentHandler(_paths, null));
        Assert.False(File.Exists(DesktopFile));
    }

    [Fact]
    public void OnLinuxADesktopListWinsOverTheSharedOneAndRegisterClearsIt()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        BrowserPaths gnome = _paths with { CurrentDesktop = "ubuntu:GNOME" };
        string ubuntuList = Path.Combine(_paths.ConfigHome, "ubuntu-mimeapps.list");
        string gnomeList = Path.Combine(_paths.ConfigHome, "gnome-mimeapps.list");
        Directory.CreateDirectory(_paths.ConfigHome);
        File.WriteAllText(MimeApps, "[Default Applications]\nx-scheme-handler/monero=shared.desktop;\n");
        File.WriteAllText(gnomeList, "[Default Applications]\nx-scheme-handler/monero=feather.desktop;\ntext/html=firefox.desktop\n");
        Assert.Equal("feather.desktop", MoneroLinkRegistration.CurrentHandler(gnome, null));
        Assert.Equal("shared.desktop", MoneroLinkRegistration.CurrentHandler(_paths, null)); // without a desktop, the shared list applies

        MoneroLinkRegistration.Register(_exe, gnome, null);
        Assert.Equal(RegistrationState.Registered, MoneroLinkRegistration.Status(_exe, gnome, null));
        Assert.Equal("[Default Applications]\ntext/html=firefox.desktop\n", File.ReadAllText(gnomeList));
        Assert.Equal("[Default Applications]\nx-scheme-handler/monero=xrypt-monero.desktop;\n", File.ReadAllText(MimeApps));
        Assert.False(File.Exists(ubuntuList)); // a desktop list that did not exist is not created

        // Another program that sets the first desktop's list takes over the links, and unregistering leaves that in place.
        File.WriteAllText(ubuntuList, "[Default Applications]\nx-scheme-handler/monero=other.desktop;\n");
        Assert.Equal(RegistrationState.Elsewhere, MoneroLinkRegistration.Status(_exe, gnome, null));

        // This app's line in a desktop list is removed too, so no list names a deleted file.
        File.WriteAllText(ubuntuList, "[Default Applications]\nx-scheme-handler/monero=xrypt-monero.desktop;\n");
        Assert.Equal(RegistrationState.Registered, MoneroLinkRegistration.Status(_exe, gnome, null));
        MoneroLinkRegistration.Unregister(_exe, gnome, null);
        Assert.Equal("[Default Applications]\n", File.ReadAllText(ubuntuList));
        Assert.Equal("[Default Applications]\n", File.ReadAllText(MimeApps));
        Assert.Equal(RegistrationState.NotRegistered, MoneroLinkRegistration.Status(_exe, gnome, null));
    }

    [Theory]
    [InlineData("/opt/x\"y/Xrypt")]
    [InlineData("/opt/$HOME/Xrypt")]
    [InlineData("/opt/100%/Xrypt")]
    [InlineData("/opt/a`b/Xrypt")]
    public void PathsADesktopEntryCannotQuoteAreRefused(string path) =>
        Assert.Throws<ArgumentException>(() => MoneroLinkRegistration.DesktopExec(path));
}
