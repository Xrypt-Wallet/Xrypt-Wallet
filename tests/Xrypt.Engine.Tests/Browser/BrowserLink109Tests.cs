using System.IO.Pipes;
using System.Text;
using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

/// <summary>Covers the 1.0.9 Browser link items D2 (who is at the other end of the channel), D4 (who started the native
/// host), D5 (a flood of hosts starts the app once) and D6 (international site names).</summary>
public sealed class BrowserLink109Tests
{
    // ------------------------------------------------------------------ D6: site names

    [Fact]
    public void AKoreanNameIsOneScriptAndShowsBothForms()
    {
        // Hangul syllables span many 256-character blocks; counted per block, 한 and 국 looked like two scripts.
        string origin = CompanionProtocol.NormalizeOrigin("https://한국.example")!;
        Assert.StartsWith("https://xn--", origin, StringComparison.Ordinal);
        Assert.EndsWith("(한국.example)", CompanionProtocol.SiteForDisplay(origin), StringComparison.Ordinal);
        Assert.NotNull(Parse(origin, out _));
    }

    [Fact]
    public void AnInsecureOriginShowsTheSchemeAndBothForms()
    {
        Assert.Equal("http://xn--bcher-kva.example (bücher.example)",
            CompanionProtocol.SiteForDisplay("http://xn--bcher-kva.example", includeScheme: true));
        Assert.Equal("shop.example", CompanionProtocol.SiteForDisplay("https://shop.example"));
    }

    [Theory]
    [InlineData("https://pаypal.example")]  // Cyrillic a in a Latin name
    [InlineData("https://pɑypal.example")]  // IPA alpha in a Latin name
    [InlineData("https://bitсoin.example")] // Cyrillic es
    public void AMixedScriptLabelIsRefusedWithAPlainReason(string typed)
    {
        string origin = CompanionProtocol.NormalizeOrigin(typed)!;
        Assert.Empty(CompanionProtocol.SiteForDisplay(origin));
        Assert.Null(Parse(origin, out CompanionError? error));
        Assert.Contains("mixes alphabets", error!.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://e家.example", "(e家.example)")]
    [InlineData("https://日本語example.jp", "(日本語example.jp)")]
    [InlineData("https://ソニーstore.example", "(ソニーstore.example)")]
    [InlineData("https://한국shop.example", "(한국shop.example)")]
    public void LatinWithHanKanaOrHangulIsAccepted(string typed, string shownEnd)
    {
        // UTS #39 highly restrictive: Latin with Han and kana, or with Han and Hangul, is one allowed mix.
        string origin = CompanionProtocol.NormalizeOrigin(typed)!;
        Assert.EndsWith(shownEnd, CompanionProtocol.SiteForDisplay(origin), StringComparison.Ordinal);
        Assert.NotNull(Parse(origin, out _));
    }

    [Theory]
    [InlineData("https://pаypal.example")]   // Latin and Cyrillic
    [InlineData("https://pαypal.example")]   // Latin and Greek
    [InlineData("https://пαра.example")]     // Cyrillic and Greek
    [InlineData("https://家pаy.example")]     // Han beside a Latin and Cyrillic mix
    public void LatinWithCyrillicOrGreekAndCyrillicWithGreekStayRefused(string typed)
    {
        string origin = CompanionProtocol.NormalizeOrigin(typed)!;
        Assert.Empty(CompanionProtocol.SiteForDisplay(origin));
        Assert.Null(Parse(origin, out _));
    }

    [Fact]
    public void AWholeScriptNameIsShownInBothFormsSoTheAsciiFormIsVisible()
    {
        // Residual: a name wholly in Cyrillic that looks Latin is not refused; the xn-- form is shown first.
        string origin = CompanionProtocol.NormalizeOrigin("https://пример.example")!;
        string shown = CompanionProtocol.SiteForDisplay(origin);
        Assert.StartsWith("xn--", shown, StringComparison.Ordinal);
        Assert.EndsWith("(пример.example)", shown, StringComparison.Ordinal);
    }

    private static CompanionRequest? Parse(string origin, out CompanionError? error) =>
        CompanionProtocol.Parse(Encoding.UTF8.GetBytes($$"""{"v":1,"id":"q","type":"receive","origin":"{{origin}}"}"""), CompanionCaller.Chrome, out error);

    // ------------------------------------------------------------------ D2: the program at the other end of the socket

    [Fact]
    public void APeerOfAnotherUserIsRefusedBeforeItsProgramIsRead()
    {
        bool read = false;
        Assert.Null(UnixPeer.ProgramIfSameUser(4242, peerUid: 1001, ownUid: 1000, _ => { read = true; return "/opt/xrypt/Xrypt"; }));
        Assert.False(read);
        Assert.Null(UnixPeer.ProgramIfSameUser(0, 1000, 1000, _ => "/opt/xrypt/Xrypt"));
        Assert.Null(UnixPeer.ProgramIfSameUser(4242, 1000, 1000, _ => null));
        Assert.Equal("/opt/xrypt/Xrypt", UnixPeer.ProgramIfSameUser(4242, 1000, 1000, _ => "/opt/xrypt/Xrypt"));
    }

    [Theory]
    [InlineData("/opt/xrypt/Xrypt", "/opt/xrypt/Xrypt")]
    [InlineData("/opt/xrypt/Xrypt (deleted)", null)] // replaced since it started: not the file now at that path
    [InlineData("Xrypt", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void TheProcExeLinkIsTakenOnlyForALiveFullPath(string? link, string? expected)
    {
        if (OperatingSystem.IsWindows() && link is { Length: > 0 } && link[0] == '/')
        {
            return; // a Unix path is not fully qualified on Windows
        }

        Assert.Equal(expected, UnixPeer.FromProcExeLink(link));
    }

    [Fact]
    public async Task OnUnixTheSocketPeerIsThisProgramAndNoOther()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Windows reads the pipe's server process (CompanionEndpointTests)
        }

        string data = Directory.CreateTempSubdirectory("xrt-peer-").FullName;
        try
        {
            CompanionEndpoint endpoint = CompanionEndpoint.ForDataDirectory(data);
            await using var server = endpoint.CreateServer(maxInstances: 1);
            Task accept = server.WaitForConnectionAsync();
            await using NamedPipeClientStream client = endpoint.CreateClient();
            await client.ConnectAsync(5000);
            await accept;

            Assert.True(CompanionEndpoint.PeerRunsProgram(server, Environment.ProcessPath));
            Assert.True(CompanionEndpoint.PeerRunsProgram(client, Environment.ProcessPath));
            Assert.False(CompanionEndpoint.PeerRunsProgram(server, Path.Combine(data, "Xrypt")));
            Assert.False(CompanionEndpoint.PeerRunsProgram(client, null));
        }
        finally
        {
            Directory.Delete(data, recursive: true);
        }
    }

    // ------------------------------------------------------------------ D4: the program that started the host

    private static BrowserParent.BrowserSystem Os(string name) => name switch
    {
        "windows" => BrowserParent.BrowserSystem.Windows,
        "linux" => BrowserParent.BrowserSystem.Linux,
        "mac" => BrowserParent.BrowserSystem.MacOS,
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };

    [Theory]
    [InlineData(CompanionCaller.Chrome, @"C:\Program Files\Google\Chrome\Application\chrome.exe", "windows", true)]
    [InlineData(CompanionCaller.Chrome, @"C:\Program Files (x86)\Microsoft\Edge\Application\MSEDGE.EXE", "windows", true)]
    [InlineData(CompanionCaller.Firefox, @"C:\Program Files\Mozilla Firefox\firefox.exe", "windows", true)]
    [InlineData(CompanionCaller.Firefox, @"C:\Program Files\Google\Chrome\Application\chrome.exe", "windows", false)] // the wrong browser
    [InlineData(CompanionCaller.Chrome, @"C:\Users\me\AppData\Local\Temp\notchrome.exe", "windows", false)]
    [InlineData(CompanionCaller.Chrome, @"C:\Windows\System32\cmd.exe", "windows", false)]
    [InlineData(CompanionCaller.Link, @"C:\Program Files\Google\Chrome\Application\chrome.exe", "windows", false)]
    [InlineData(CompanionCaller.Chrome, "/opt/google/chrome/chrome", "linux", true)]
    [InlineData(CompanionCaller.Chrome, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "mac", true)]
    [InlineData(CompanionCaller.Chrome, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "linux", false)] // a macOS name
    [InlineData(CompanionCaller.Chrome, "/opt/google/chrome/chrome", "mac", false)] // a Linux name
    [InlineData(CompanionCaller.Firefox, "/usr/lib/firefox/firefox", "linux", true)]
    [InlineData(CompanionCaller.Firefox, "/usr/libexec/xdg-desktop-portal", "linux", true)] // snap Firefox
    [InlineData(CompanionCaller.Firefox, "/usr/libexec/xdg-desktop-portal", "mac", false)]
    [InlineData(CompanionCaller.Chrome, "/usr/libexec/xdg-desktop-portal", "linux", false)]
    [InlineData(CompanionCaller.Chrome, "/tmp/chrome-helper", "linux", false)]
    [InlineData(CompanionCaller.Chrome, "/usr/bin/bash", "linux", false)]
    [InlineData(CompanionCaller.Chrome, "", "linux", false)]
    public void OnlyABrowserProgramMayStartTheHost(CompanionCaller caller, string program, string system, bool expected) =>
        Assert.Equal(expected, BrowserParent.IsBrowserProgram(caller, program, Os(system)));

    [Theory]
    [InlineData(CompanionCaller.Chrome, "linux", "chrome google-chrome google-chrome-stable chromium chromium-browser microsoft-edge microsoft-edge-stable msedge brave brave-browser")]
    [InlineData(CompanionCaller.Firefox, "linux", "firefox firefox-bin firefox-esr xdg-desktop-portal")]
    [InlineData(CompanionCaller.Chrome, "mac", "Google Chrome|Microsoft Edge|Brave Browser|Chromium")]
    [InlineData(CompanionCaller.Firefox, "mac", "firefox firefox-bin")]
    [InlineData(CompanionCaller.Chrome, "windows", "chrome.exe msedge.exe brave.exe")]
    [InlineData(CompanionCaller.Firefox, "windows", "firefox.exe")]
    public void EachSystemAcceptsExactlyItsBrowserNames(CompanionCaller caller, string system, string names)
    {
        string[] expected = names.Split(names.Contains('|') ? '|' : ' ');
        Assert.Equal(expected, BrowserParent.BrowserNames(caller, Os(system)));
        foreach (string name in expected)
        {
            Assert.True(BrowserParent.IsBrowserProgram(caller, "/some/dir/" + name, Os(system)), name);
        }

        foreach (string refused in new[] { "vivaldi-bin", "opera", "python3", "vivaldi.exe", "opera.exe", "python3.exe", "Chrome", "FIREFOX" })
        {
            Assert.False(BrowserParent.IsBrowserProgram(caller, "/some/dir/" + refused, Os(system)), refused);
        }

        Assert.False(BrowserParent.IsBrowserProgram(caller, @"C:\x\vivaldi.exe", BrowserParent.BrowserSystem.Windows));
        Assert.False(BrowserParent.IsBrowserProgram(caller, @"C:\x\opera.exe", BrowserParent.BrowserSystem.Windows));
        Assert.False(BrowserParent.IsBrowserProgram(caller, @"C:\x\python3.exe", BrowserParent.BrowserSystem.Windows));
    }

    // ------------------------------------------------------------------ D4: the Windows parent walk, with a process table of its own

    private const string Comspec = @"C:\Windows\System32\cmd.exe";
    private const string Chrome = @"C:\Program Files\Google\Chrome\Application\chrome.exe";

    /// <summary>A process table: each row is a process id with its parent id, its program and its start time.</summary>
    private static BrowserParent.ProcessTable Table(params (int Pid, int? Parent, string Program, long Started)[] rows) => new(
        pid => rows.FirstOrDefault(r => r.Pid == pid) is { Program: not null } row ? row.Parent : null,
        pid => rows.FirstOrDefault(r => r.Pid == pid) is { Program: not null } row ? (row.Program, row.Started) : null);

    [Fact]
    public void TheWalkReturnsTheDirectParent() =>
        Assert.Equal(Chrome, BrowserParent.ParentProgram(10, Table((10, 5, @"C:\x\Xrypt.exe", 200), (5, 1, Chrome, 100)), Comspec));

    [Fact]
    public void TheWalkLooksPastOneCmdExe() =>
        Assert.Equal(Chrome, BrowserParent.ParentProgram(10,
            Table((10, 7, @"C:\x\Xrypt.exe", 300), (7, 5, Comspec.ToUpperInvariant(), 200), (5, 1, Chrome, 100)), Comspec));

    [Fact]
    public void TheWalkStopsAtASecondCmdExe() =>
        Assert.Null(BrowserParent.ParentProgram(10,
            Table((10, 8, @"C:\x\Xrypt.exe", 400), (8, 7, Comspec, 300), (7, 5, Comspec, 200), (5, 1, Chrome, 100)), Comspec));

    [Fact]
    public void AParentStartedAfterItsChildIsAReusedIdAndUnknown()
    {
        Assert.Null(BrowserParent.ParentProgram(10, Table((10, 5, @"C:\x\Xrypt.exe", 100), (5, 1, Chrome, 200)), Comspec));
        // The same rule at the second step: a browser that started after the cmd.exe holds a reused id.
        Assert.Null(BrowserParent.ParentProgram(10,
            Table((10, 7, @"C:\x\Xrypt.exe", 300), (7, 5, Comspec, 200), (5, 1, Chrome, 250)), Comspec));
        // Started at the same moment still counts (file times are coarse).
        Assert.Equal(Chrome, BrowserParent.ParentProgram(10, Table((10, 5, @"C:\x\Xrypt.exe", 100), (5, 1, Chrome, 100)), Comspec));
    }

    [Fact]
    public void AnUnreadableProcessEndsTheWalk()
    {
        Assert.Null(BrowserParent.ParentProgram(10, Table((10, 5, @"C:\x\Xrypt.exe", 200)), Comspec)); // the parent is gone
        Assert.Null(BrowserParent.ParentProgram(10, Table((10, null, @"C:\x\Xrypt.exe", 200), (5, 1, Chrome, 100)), Comspec));
        Assert.Null(BrowserParent.ParentProgram(10, Table((5, 1, Chrome, 100)), Comspec)); // this process unreadable
    }

    [WindowsFact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void OnWindowsTheLiveTableNamesTheParentOfAChildProcess()
    {
        var start = new System.Diagnostics.ProcessStartInfo(Comspec, "/d /c more")
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            CreateNoWindow = true,
        };
        using var child = System.Diagnostics.Process.Start(start)!;
        try
        {
            Assert.Equal(Environment.ProcessId, BrowserParent.ParentId(child.Id));
            (string program, long started) = BrowserParent.ProgramAndStart(child.Id)!.Value;
            Assert.Equal(Comspec, program, ignoreCase: true);
            Assert.True(started >= BrowserParent.ProgramAndStart(Environment.ProcessId)!.Value.Started);
            Assert.Null(BrowserParent.ParentId(int.MaxValue - 3)); // no such process
        }
        finally
        {
            child.StandardInput.Close();
            if (!child.WaitForExit(5000))
            {
                child.Kill();
            }
        }
    }

    [Theory]
    [InlineData("1234 (Xrypt) S 987 1234 1234 0 -1", 987)]
    [InlineData("1234 (a (b) c) S 55 1 1", 55)]  // a process name may hold spaces and parentheses
    [InlineData("1234 (Xrypt) S 1 1 1", null)]   // re-parented to init: the browser is gone
    [InlineData("1234 Xrypt S 987", null)]
    [InlineData("", null)]
    public void TheParentIsReadAfterTheProcessName(string stat, int? expected) =>
        Assert.Equal(expected, BrowserParent.ParentFromStat(stat));

    [WindowsFact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void OnWindowsAVendorSignedBrowserPassesAndARenamedOneDoesNot()
    {
        int positives = 0;
        string firefox = @"C:\Program Files\Mozilla Firefox\firefox.exe";
        string chrome = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        if (File.Exists(chrome))
        {
            Assert.True(BrowserParent.IsSignedBy(chrome, "Google LLC", "chrome.exe"));
            Assert.False(BrowserParent.IsSignedBy(chrome, "Mozilla Corporation", "chrome.exe"));
            positives++;
        }

        string dir = Directory.CreateTempSubdirectory("xrt-parent-").FullName;
        try
        {
            if (File.Exists(firefox))
            {
                Assert.True(BrowserParent.IsSignedBy(firefox, "Mozilla Corporation", "firefox.exe"));
                positives++;
                string renamed = Path.Combine(dir, "chrome.exe");
                File.Copy(firefox, renamed);
                Assert.False(BrowserParent.IsSignedBy(renamed, BrowserParent.VendorOf("chrome.exe")!, "chrome.exe"));
            }

            // Another program of the same maker under the browser's name: dotnet.exe is signed by Microsoft, like msedge.exe.
            // It is the signed program every machine that runs these tests has, so the positive case always runs.
            string dotnet = DotnetHost();
            if (File.Exists(dotnet))
            {
                // The control: Microsoft's valid signature on dotnet.exe passes under its own name.
                string own = System.Diagnostics.FileVersionInfo.GetVersionInfo(dotnet).OriginalFilename ?? "-";
                Assert.True(BrowserParent.IsSignedBy(dotnet, "Microsoft Corporation", own));
                positives++;
                string edge = Path.Combine(dir, "msedge.exe");
                File.Copy(dotnet, edge);
                Assert.False(BrowserParent.IsSignedBy(edge, BrowserParent.VendorOf("msedge.exe")!, "msedge.exe"));
            }

            // A catalog-signed system program carries no signature of its own.
            Assert.False(BrowserParent.IsSignedBy(Path.Combine(Environment.SystemDirectory, "notepad.exe"), "Microsoft Corporation", "notepad.exe"));
            Assert.True(positives > 0, "no signed program was found to check that a valid signature passes");
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Theory]
    [InlineData(null, true)] // no settings file: a new install is checked
    [InlineData("", true)]
    [InlineData("not json", true)]
    [InlineData("[]", true)]
    [InlineData("{}", true)]
    [InlineData("""{"BrowserParentCheck": true}""", true)]
    [InlineData("""{"BrowserParentCheck": "false"}""", true)] // text, not a JSON false
    [InlineData("""{"BrowserParentCheck": 0}""", true)]
    [InlineData("""{"Other": {"BrowserParentCheck": false}}""", true)] // only the top level counts
    [InlineData("""{"browserparentcheck": false}""", true)] // the name is exact
    [InlineData("""{"UseBuiltInTor": true, "BrowserParentCheck": false}""", false)]
    public void OnlyAJsonFalseInTheSettingsFileTurnsTheCheckOff(string? content, bool required)
    {
        string dir = Directory.CreateTempSubdirectory("xrt-switch-").FullName;
        try
        {
            string path = Path.Combine(dir, "settings.json");
            if (content is not null)
            {
                File.WriteAllText(path, content);
            }

            Assert.Equal(required, BrowserParent.IsRequired(path));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void TheHostRefusesANonBrowserParentUnlessTheFileTurnsTheCheckOff()
    {
        string dir = Directory.CreateTempSubdirectory("xrt-switch-").FullName;
        try
        {
            // This test process was started by the test runner, not by a browser: the end-to-end path.
            string path = Path.Combine(dir, "settings.json");
            Assert.False(BrowserParent.Admits(CompanionCaller.Chrome, path)); // default: no file, checked
            File.WriteAllText(path, """{"BrowserParentCheck": true}""");
            Assert.False(BrowserParent.Admits(CompanionCaller.Firefox, path));
            File.WriteAllText(path, """{"BrowserParentCheck": false}""");
            Assert.True(BrowserParent.Admits(CompanionCaller.Chrome, path));
            Assert.True(BrowserParent.Admits(CompanionCaller.Firefox, path));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [WindowsFact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void OnWindowsTheCheckRefusesARenamedDotnetAndANonBrowserButPassesChrome()
    {
        // The positive case uses a real browser where one is installed; otherwise the signed dotnet host under its own
        // name stands in, through the same signature and version-resource check (IsSignedBy) the browser rule ends in.
        int positives = 0;
        foreach ((CompanionCaller caller, string path, CompanionCaller other) in new[]
                 {
                     (CompanionCaller.Chrome, @"C:\Program Files\Google\Chrome\Application\chrome.exe", CompanionCaller.Firefox),
                     (CompanionCaller.Chrome, @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", CompanionCaller.Firefox),
                     (CompanionCaller.Firefox, @"C:\Program Files\Mozilla Firefox\firefox.exe", CompanionCaller.Chrome),
                 })
        {
            if (File.Exists(path))
            {
                Assert.True(BrowserParent.IsVerifiedProgram(caller, path), path);
                Assert.False(BrowserParent.IsVerifiedProgram(other, path), path);
                positives++;
            }
        }

        string dotnet = DotnetHost();
        Assert.True(File.Exists(dotnet), "the signed dotnet host is needed for the stand-in case");
        if (positives == 0)
        {
            string own = System.Diagnostics.FileVersionInfo.GetVersionInfo(dotnet).OriginalFilename ?? "-";
            Assert.True(BrowserParent.IsSignedBy(dotnet, "Microsoft Corporation", own));
        }

        Assert.False(BrowserParent.IsVerifiedProgram(CompanionCaller.Chrome, Environment.ProcessPath!)); // the test host

        string dir = Directory.CreateTempSubdirectory("xrt-parent-").FullName;
        try
        {
            foreach (string name in new[] { "msedge.exe", "chrome.exe", "brave.exe" })
            {
                string renamed = Path.Combine(dir, name);
                File.Copy(dotnet, renamed);
                Assert.False(BrowserParent.IsVerifiedProgram(CompanionCaller.Chrome, renamed), name);
            }

            string fox = Path.Combine(dir, "firefox.exe");
            File.Copy(dotnet, fox);
            Assert.False(BrowserParent.IsVerifiedProgram(CompanionCaller.Firefox, fox));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private static string DotnetHost() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");

    [Fact]
    public void ATestRunIsNotStartedByABrowser()
    {
        Assert.False(BrowserParent.IsVerified(CompanionCaller.Chrome));
        Assert.False(BrowserParent.IsVerified(CompanionCaller.Firefox));
        Assert.False(BrowserParent.IsVerified(CompanionCaller.Link));
    }

    // ------------------------------------------------------------------ D5: a flood of hosts

    private static string GuardPath() => Path.Combine(Directory.CreateTempSubdirectory("xrt-hoststart-").FullName, "host-start.lock");

    [Fact]
    public void AHundredHostsStartingAtOnceStartTheAppOnce()
    {
        int launched = 0;
        Func<bool> start = NativeHost.OneStartAtATime(() => { Interlocked.Increment(ref launched); return true; }, GuardPath());
        const int Hosts = 100;
        int waiting = 0;
        using var allAsked = new Barrier(Hosts);
        var threads = Enumerable.Range(0, Hosts).Select(_ => new Thread(() =>
        {
            // Each host is a process of its own; a thread of its own stands for one, since each open of the file is separate.
            if (start())
            {
                Interlocked.Increment(ref waiting);
            }

            allAsked.SignalAndWait(); // the first keeps the file while the others ask
        })).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => t.Join());

        Assert.Equal(1, launched);
        Assert.Equal(Hosts, waiting); // the others wait for the app the first one started
    }

    [Fact]
    public void TheStartLockOutlivesTheThreadThatTookIt()
    {
        // B8: a thread-affine lock taken on a pool thread is abandoned when that thread ends, and the next host started
        // the app a second time. The file lock belongs to the process.
        int launched = 0;
        Func<bool> start = NativeHost.OneStartAtATime(() => { Interlocked.Increment(ref launched); return true; }, GuardPath());
        var first = new Thread(() => Assert.True(start()));
        first.Start();
        first.Join(); // the thread that took the lock has ended

        bool later = false;
        var second = new Thread(() => later = start());
        second.Start();
        second.Join();
        Assert.True(later); // a start under way
        Assert.Equal(1, launched);
    }

    [Fact]
    public void AFailedStartLetsTheNextHostTry()
    {
        int launched = 0;
        bool fail = true;
        Func<bool> start = NativeHost.OneStartAtATime(() => { Interlocked.Increment(ref launched); return !fail; }, GuardPath());
        Assert.False(start());
        fail = false;
        Assert.True(start()); // the failed start held nothing back
        Assert.Equal(2, launched);
        Assert.True(start());
        Assert.Equal(2, launched);
    }

    [Fact]
    public void WithoutADataFolderTheHostStartsTheApp()
    {
        int launched = 0;
        string missing = Path.Combine(Path.GetTempPath(), "xrt-no-such-" + Guid.NewGuid().ToString("N"), "host-start.lock");
        Assert.True(NativeHost.OneStartAtATime(() => { launched++; return true; }, missing)());
        Assert.Equal(1, launched);
        Assert.False(Directory.Exists(Path.GetDirectoryName(missing)));
    }

    // ------------------------------------------------------------------ B2: an update replaced a program that still runs

    [Theory]
    [InlineData("/opt/xrypt/Xrypt (deleted)", true, "/opt/xrypt/Xrypt")]
    [InlineData("/usr/lib/firefox/firefox (deleted)", true, "/usr/lib/firefox/firefox")]
    [InlineData("/opt/xrypt/Xrypt", false, null)]
    [InlineData("Xrypt (deleted)", false, null)] // not a full path
    [InlineData("", false, null)]
    [InlineData(null, false, null)]
    public void AReplacedProgramIsRecognizedButNeverMatched(string? link, bool replaced, string? path)
    {
        Assert.Equal(replaced, UnixPeer.IsReplacedExeLink(link));
        Assert.Equal(path, UnixPeer.ReplacedProgramFromLink(link));
        if (replaced)
        {
            Assert.Null(UnixPeer.FromProcExeLink(link)); // fail closed: a deleted path never matches
        }
    }

    [Fact]
    public async Task AReplacedAppGetsTheRestartSentenceAndIsLoggedOnce()
    {
        int noted = 0;
        var host = new NativeHost(CompanionCaller.Chrome, (_, _) => throw new CompanionProgramReplacedException(), () => false,
            TimeSpan.Zero, programReplaced: () => noted++);
        byte[] reply = await host.HandleAsync(Encoding.UTF8.GetBytes("""{"v":1,"id":"q1","type":"status"}"""));
        string text = Encoding.UTF8.GetString(reply);
        Assert.Contains(NativeHost.ProgramReplacedSentence, text, StringComparison.Ordinal);
        Assert.Contains("\"q1\"", text, StringComparison.Ordinal);
        Assert.Equal(1, noted);
    }

    [Fact]
    public async Task ARefusedHostAnswersEveryMessageWithTheReasonAndForwardsNothing()
    {
        var input = new MemoryStream();
        foreach (string id in new[] { "a", "b" })
        {
            byte[] body = Encoding.UTF8.GetBytes($$"""{"v":1,"id":"{{id}}","type":"status"}""");
            input.Write(BitConverter.GetBytes(body.Length));
            input.Write(body);
        }

        input.Position = 0;
        var output = new MemoryStream();
        await NativeHost.RefuseAllAsync(input, output, new CompanionError(CompanionErrors.Failed, NativeHost.ProgramReplacedSentence));
        string written = Encoding.UTF8.GetString(output.ToArray());
        Assert.Equal(2, written.Split(NativeHost.ProgramReplacedSentence).Length - 1);
        Assert.Contains("\"a\"", written, StringComparison.Ordinal);
        Assert.Contains("\"b\"", written, StringComparison.Ordinal);
    }
}

/// <summary>A fact reported as skipped, not passed, on a system other than Windows.</summary>
internal sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Runs on Windows only.";
        }
    }
}
