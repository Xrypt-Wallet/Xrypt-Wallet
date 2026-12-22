using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.Runtime.InteropServices;
using FlaUI.Core;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Input;
using FlaUI.UIA3;

namespace Xrypt.Ui;

/// <summary>
/// Runs <see cref="WalletScenario"/> against the real published Xrypt.exe, checks while it runs that the port of its
/// monero-wallet-rpc speaks TLS only (<see cref="BackendLinkCheck"/>), closes it as a person does and checks what it
/// left behind: no monero-wallet-rpc still running, no wallet session folder in %TEMP%, nothing written beside the exe.
/// The exit code is 0 when all of it passed. The arguments are the path to Xrypt.exe and the screenshot
/// folder.
/// </summary>
internal static partial class Program
{
    private static async Task<int> Main(string[] args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("This end-to-end test drives Xrypt.exe through Windows UI Automation: run it on Windows.");
            return 2;
        }

        string exe = Path.GetFullPath(args.Length > 0 ? args[0] : "Xrypt.exe");
        string screenshots = Path.GetFullPath(args.Length > 1 ? args[1] : "e2e-screens");
        string daemon = Environment.GetEnvironmentVariable("XRYPT_UI_DAEMON") ?? "http://127.0.0.1:18081";
        double timeScale = double.Parse(Environment.GetEnvironmentVariable("XRYPT_UI_TIME_SCALE") ?? "2", CultureInfo.InvariantCulture);
        var log = new Action<string>(line => Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {line}"));

        // UI Automation reports physical pixels, so the process is per-monitor DPI aware and the pointer lands on the element.
        SetProcessDpiAwarenessContext(new IntPtr(-4));

        // The scenario creates a vault, so it is kept away from any real one.
        string profile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Xrypt");
        if (Directory.Exists(profile) && Directory.EnumerateFileSystemEntries(profile).Any())
        {
            Console.Error.WriteLine($"Refusing to run: {profile} already exists. This test creates a wallet vault; run it on a fresh Windows account or VM (CI runners are).");
            return 2;
        }

        // The native host is started by this test, not by a browser, so the check of the program that started it is turned
        // off by editing settings.json, the only way to turn it off. The file states what a new install starts with (the
        // built-in Tor), and the app writes the value back on every save. The app has no data folder of its own for a test
        // (it always uses %APPDATA%\Xrypt, which must be empty above), so the switch is turned back on at the end, however
        // the run ends, and the account is not left with the check off.
        Directory.CreateDirectory(profile);
        File.WriteAllText(Path.Combine(profile, "settings.json"),
            """{ "UseBuiltInTor": true, "ProxyAddress": "", "BrowserParentCheck": false }""");

        string appDir = Path.GetDirectoryName(exe)!;
        HashSet<string> appDirBefore = Directory.EnumerateFileSystemEntries(appDir).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Without monero-wallet-rpc on PATH (one beside the app is not used), the run starts by installing it with the "Download &
        // install" button of the app, which makes the real download from getmonero.org.
        bool installWalletRpc = !(Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(Path.PathSeparator)
            .Any(d => Path.IsPathFullyQualified(d.Trim('"')) && File.Exists(Path.Combine(d.Trim('"'), "monero-wallet-rpc.exe")));
        string installRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Xrypt", "monero-cli");
        if (installWalletRpc && Directory.Exists(installRoot))
        {
            Console.Error.WriteLine($"Refusing to run: {installRoot} already exists, so the install button would not be tested from scratch.");
            return 2;
        }
        HashSet<string> sessionsBefore = SessionFolders().ToHashSet(StringComparer.OrdinalIgnoreCase);
        var problems = new List<string>();

        using var uia = new UIA3Automation();
        using var chain = new TestChain(daemon);
        log($"Launching {exe}");
        using Application app = Application.Launch(new ProcessStartInfo(exe) { WorkingDirectory = appDir, UseShellExecute = false });
        int pid = app.ProcessId;
        WalletScenario? scenario = null;
        int accentBefore = 0;
        try
        {
            Window window = app.GetMainWindow(uia, TimeSpan.FromSeconds(120))
                            ?? throw new InvalidOperationException("Xrypt.exe showed no window within 120s.");
            log($"Window \"{window.Title}\" at {window.BoundingRectangle}; screen {GetSystemMetrics(0)}x{GetSystemMetrics(1)}");

            var driver = new UiaDriver(uia, window, pid, screenshots, log);
            await FitOnScreenAsync(window, driver, log);
            problems.AddRange(await CheckTitleBarAsync(window, log));

            scenario = new WalletScenario(driver, chain, log, timeScale, installWalletRpc,
                browserLink: json => NativeHostClient.AskAsync(HostStart(exe), json, TimeSpan.FromSeconds(90)),
                connectBrowsers: () => ConnectBrowsersAsync(driver, exe));
            try
            {
                using var scenarioOver = new CancellationTokenSource();
                Task<List<string>> backendLink = BackendLinkCheck.WatchAsync(log, scenarioOver.Token);
                try
                {
                    await scenario.RunAsync();
                }
                finally
                {
                    await scenarioOver.CancelAsync();
                    problems.AddRange(await backendLink);
                }

                // Now on the unlock screen, the arc-blue unlock button is captured as a screen capture sees it, since
                // Enhanced Security has to make it disappear later, and then the connections made in Settings follow.
                window.SetForeground();
                await Task.Delay(1000);
                accentBefore = AccentPixels(window.BoundingRectangle);
                problems.AddRange(await CheckConnectionsAsync(driver, exe, log));
            }
            catch (Exception ex)
            {
                problems.Add(ex.Message);
            }

            // The window is closed as a person closes it, with its own close button. The app then stops
            // monero-wallet-rpc and shreds the session folder of the wallet.
            log("> Close the app with its close button");
            await driver.ClickAsync("Shell.Close");
        }
        catch (Exception ex)
        {
            problems.Add(ex.Message);
        }

        if (!WaitForExit(pid, TimeSpan.FromSeconds(60)))
        {
            problems.Add("Xrypt.exe was still running 60s after Close");
            app.Kill();
        }
        else
        {
            log("  exited");
        }

        // A killed child gets a moment to be reaped before orphans are looked for.
        await Task.Delay(2000);
        foreach (Process orphan in Process.GetProcessesByName("monero-wallet-rpc"))
        {
            problems.Add($"monero-wallet-rpc (pid {orphan.Id}) outlived the app");
            try { orphan.Kill(); } catch (InvalidOperationException) { /* already gone */ }
        }

        if (installWalletRpc)
        {
            problems.AddRange(CheckInstalledWalletRpc(installRoot, profile));
        }

        foreach (string dir in SessionFolders().Where(d => !sessionsBefore.Contains(d)))
        {
            problems.Add($"wallet session folder left in %TEMP%: {dir}");
        }

        foreach (string path in Directory.EnumerateFileSystemEntries(appDir).Where(p => !appDirBefore.Contains(p)))
        {
            problems.Add($"written next to the exe: {Path.GetFileName(path)}");
        }

        // Started again, the integrity check and then Enhanced Security each get a run of their own.
        if (problems.Count == 0)
        {
            problems.AddRange(await CheckIntegrityAsync(uia, exe, screenshots, log));
            problems.AddRange(await CheckEnhancedSecurityAsync(uia, exe, profile, accentBefore, log));
        }

        // Last, whatever happened above, the registrations are removed as an uninstall removes them.
        problems.AddRange(CheckUninstallCleanup(exe, log));
        problems.AddRange(RestoreBrowserParentCheck(profile, log));

        if (problems.Count > 0)
        {
            foreach (string p in problems)
            {
                Console.WriteLine("E2E FAILED: " + p);
            }

            return 1;
        }

        Console.WriteLine($"E2E OK (Windows, real Xrypt.exe): every step passed, clean shutdown. Main {Short(scenario!.MainAddress)}, decoy {Short(scenario.DecoyAddress)}, tx {scenario.SentTxId}");
        if (installWalletRpc)
        {
            Console.WriteLine("monero-wallet-rpc came from the installer of the app: " + scenario.InstallResult);
        }
        return 0;
    }

    /// <summary>Turns the native host's parent check back on in the settings.json this run wrote (the app keeps the value
    /// on every save), so the profile the run leaves behind has the check of a normal install.</summary>
    private static IEnumerable<string> RestoreBrowserParentCheck(string profile, Action<string> log)
    {
        string path = Path.Combine(profile, "settings.json");
        try
        {
            if (!File.Exists(path))
            {
                return [];
            }

            var settings = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(path))!.AsObject();
            settings["BrowserParentCheck"] = true;
            File.WriteAllText(path, settings.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
            log("settings.json: BrowserParentCheck turned back on");
            return [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or InvalidOperationException)
        {
            return [$"settings.json: BrowserParentCheck could not be turned back on ({ex.GetType().Name}); turn it on by hand"];
        }
    }

    /// <summary>Checks the result of "Download &amp; install": one version folder under the install root with
    /// monero-wallet-rpc.exe and its install record, no download left behind, and the settings of the app pointing at that
    /// binary, which every wallet in the run used.</summary>
    private static IEnumerable<string> CheckInstalledWalletRpc(string installRoot, string profile)
    {
        string[] versions = Directory.Exists(installRoot) ? Directory.GetDirectories(installRoot, "v*") : [];
        if (versions.Length != 1)
        {
            yield return $"expected one installed version under {installRoot}, found {versions.Length}";
            yield break;
        }

        string binary = Path.Combine(versions[0], "monero-wallet-rpc.exe");
        if (!File.Exists(binary) || !File.Exists(Path.Combine(versions[0], "install.json")))
        {
            yield return $"the install in {versions[0]} is incomplete";
        }

        if (Directory.GetDirectories(installRoot, ".staging-*").Length > 0)
        {
            yield return "the installer left its download folder behind";
        }

        using var settings = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(profile, "settings.json")));
        string? configured = settings.RootElement.TryGetProperty("WalletRpcBinaryPath", out var p) ? p.GetString() : null;
        if (!string.Equals(configured, binary, StringComparison.OrdinalIgnoreCase))
        {
            yield return $"settings.json points at \"{configured}\", not the installed monero-wallet-rpc";
        }

        Console.WriteLine($"  installed: {binary}");
    }

    /// <summary>Maximizes the window with its own button when the screen of a hosted runner is smaller than the window
    /// (1024x768 by default), so the test never runs on half a window.</summary>
    private static async Task FitOnScreenAsync(Window window, UiaDriver driver, Action<string> log)
    {
        System.Drawing.Rectangle r = window.BoundingRectangle;
        if (r.Right <= GetSystemMetrics(0) && r.Bottom <= GetSystemMetrics(1) && r.Left >= 0 && r.Top >= 0)
        {
            return;
        }

        await driver.ClickAsync("Shell.Maximize");
        await Task.Delay(1000);
        log($"  maximized to fit the screen: {window.BoundingRectangle}");
    }

    /// <summary>
    /// Checks that the title bar of the app acts as the title bar of the system (the TitleBar role of Avalonia), using the
    /// real mouse instead of UI Automation. Dragging it moves the window, a double-click maximizes and restores, and its
    /// buttons take clicks (Maximize twice, Minimize; Settings and Close get theirs in the scenario). The window ends
    /// where it started.
    /// </summary>
    private static async Task<List<string>> CheckTitleBarAsync(Window window, Action<string> log)
    {
        log("> The title bar with the mouse: drag, double-click, Maximize and Minimize");
        var problems = new List<string>();
        IntPtr hwnd = window.Properties.NativeWindowHandle.ValueOrDefault;
        if (IsZoomed(hwnd))
        {
            log("  maximized to fit the screen: drag and double-click not checked");
        }
        else
        {
            // An empty stretch of the bar, halfway across the window and halfway down the 46 px bar.
            Rectangle start = window.BoundingRectangle;
            Point grip = TitleBarPoint(window);
            Point dropped = new(grip.X + 80, grip.Y + 60);
            await DragAsync(grip, dropped);
            Rectangle moved = window.BoundingRectangle;
            if (Math.Abs(moved.Left - start.Left - 80) > 4 || Math.Abs(moved.Top - start.Top - 60) > 4)
            {
                problems.Add($"dragging the title bar by (80, 60) moved the window from {start.Location} to {moved.Location}");
            }

            await DragAsync(dropped, grip);

            Mouse.DoubleClick(TitleBarPoint(window));
            await Task.Delay(1000);
            bool maximized = IsZoomed(hwnd);
            Mouse.DoubleClick(TitleBarPoint(window));
            await Task.Delay(1000);
            bool restored = !IsZoomed(hwnd);
            if (!maximized || !restored)
            {
                problems.Add($"double-clicking the title bar: maximized {maximized}, then restored {restored}");
            }
        }

        bool wasMaximized = IsZoomed(hwnd);
        for (int click = 1; click <= 2; click++)
        {
            string? missed = await ClickTitleBarButtonAsync(window, "Shell.Maximize");
            bool expected = click == 1 ? !wasMaximized : wasMaximized;
            if (missed is not null || IsZoomed(hwnd) != expected)
            {
                problems.Add(missed ?? $"mouse click {click} on the title bar's Maximize button left the window {(IsZoomed(hwnd) ? "maximized" : "not maximized")}");
                break;
            }
        }

        string? notFound = await ClickTitleBarButtonAsync(window, "Shell.Minimize");
        bool minimized = IsIconic(hwnd);
        ShowWindow(hwnd, 9); // SW_RESTORE
        await Task.Delay(1000);
        if (notFound is not null || !minimized || IsIconic(hwnd))
        {
            problems.Add(notFound ?? $"a mouse click on the title bar's Minimize button: minimized {minimized}, restored after {!IsIconic(hwnd)}");
        }

        if (problems.Count == 0)
        {
            log($"  dragged, maximized and restored by a double-click and by its button, minimized by its button; back at {window.BoundingRectangle}");
        }

        return problems;
    }

    /// <summary>Clicks for real in the middle of a title bar button, and returns a message when there is no such button.</summary>
    private static async Task<string?> ClickTitleBarButtonAsync(Window window, string id)
    {
        Rectangle button = window.FindFirstDescendant(cf => cf.ByAutomationId(id))?.BoundingRectangle ?? Rectangle.Empty;
        if (button.IsEmpty)
        {
            return $"no {id} button on screen";
        }

        Mouse.Click(new Point(button.Left + (button.Width / 2), button.Top + (button.Height / 2)));
        await Task.Delay(1000);
        return null;
    }

    private static Point TitleBarPoint(Window window)
    {
        Rectangle r = window.BoundingRectangle;
        return new Point(r.Left + (r.Width / 2), r.Top + 23);
    }

    /// <summary>Presses, moves in small steps and releases the left button, as a hand does.</summary>
    private static async Task DragAsync(Point from, Point to)
    {
        Mouse.MoveTo(from);
        Mouse.Down(MouseButton.Left);
        await Task.Delay(200);
        for (int step = 1; step <= 10; step++)
        {
            Mouse.MoveTo(new Point(from.X + ((to.X - from.X) * step / 10), from.Y + ((to.Y - from.Y) * step / 10)));
            await Task.Delay(30);
        }

        Mouse.Up(MouseButton.Left);
        await Task.Delay(800);
    }

    private static bool WaitForExit(int pid, TimeSpan timeout)
    {
        try
        {
            using Process p = Process.GetProcessById(pid);
            return p.WaitForExit(timeout);
        }
        catch (ArgumentException)
        {
            return true; // already gone
        }
    }

    /// <summary>Lists the session folders of monero-wallet-rpc (MoneroProcessManager: %TEMP%\xrypt_*).</summary>
    private static IEnumerable<string> SessionFolders() =>
        Directory.EnumerateDirectories(Path.GetTempPath(), "xrypt_*");

    private static string Short(string address) => address.Length > 12 ? address[..6] + "…" + address[^6..] : address;

    [DllImport("user32.dll")]
    private static extern bool SetProcessDpiAwarenessContext(IntPtr value);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int index);

    [DllImport("user32.dll")]
    private static extern bool IsZoomed(IntPtr window);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(IntPtr window);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr window, int command);
}
