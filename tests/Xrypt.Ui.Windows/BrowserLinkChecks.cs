using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Text.Json;
using FlaUI.Core;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Capturing;
using FlaUI.Core.Input;
using FlaUI.UIA3;
using Microsoft.Win32;

namespace Xrypt.Ui;

/// <summary>
/// Checks what only Windows and the real executable can show: connecting Chrome and Firefox (the registry and the host
/// manifest), monero: links opened by Windows itself, the integrity check noticing a connection repointed behind the back of the
/// app, and Enhanced Security (memory closed to other programs, no accessibility tree, absent from screen captures,
/// injected clicks ignored, no start on a hidden desktop).
/// </summary>
internal static partial class Program
{
    private const string HostName = "xrypt.bridge";
    private const string ChromeKey = @"Software\Google\Chrome\NativeMessagingHosts\" + HostName;
    private const string FirefoxKey = @"Software\Mozilla\NativeMessagingHosts\" + HostName;
    private const string LinkCommandKey = @"Software\Classes\monero\shell\open\command";

    /// <summary>Starts Xrypt.exe as Chrome starts its native host.</summary>
    private static ProcessStartInfo HostStart(string exe)
    {
        var start = new ProcessStartInfo(exe);
        start.ArgumentList.Add(NativeHostClient.ChromeOrigin);
        start.ArgumentList.Add("--parent-window=0");
        return start;
    }

    /// <summary>Connects the browsers that the browser link steps need. Settings connects Chrome and Firefox, and the first contact
    /// of the extension only asks the user ("A browser extension wants to connect"), which is then allowed.</summary>
    private static async Task ConnectBrowsersAsync(UiaDriver driver, string exe)
    {
        await driver.ClickAsync("Shell.Settings");
        await driver.ClickAsync("Settings.Section.Companion"); // the connections sit in the Browser link group
        await driver.ClickAsync("Settings.ConnectChrome");
        await driver.ClickAsync("Settings.ConnectFirefox");
        await driver.ClickAsync("Settings.Close");

        string first = await NativeHostClient.AskAsync(HostStart(exe), """{"v":1,"id":"win0","type":"status"}""", TimeSpan.FromSeconds(60));
        if (!first.Contains("\"code\":\"busy\"", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("the first contact of the extension was not held for the user: " + first);
        }

        await driver.WaitForAsync("Shell.AllowExtension", TimeSpan.FromSeconds(10), enabled: true); // once the click hold ends
        await driver.ScreenshotAsync("91-pair-extension");
        await driver.ClickAsync("Shell.AllowExtension");
    }

    /// <summary>Checks the running, locked app. Settings open behind the password of the vault, the connections made in Settings
    /// are registered as they should be, the app opens monero: links, and a link Windows opens arrives in the running app.</summary>
    private static async Task<List<string>> CheckConnectionsAsync(UiaDriver driver, string exe, Action<string> log)
    {
        var problems = new List<string>();
        log("> Settings: the connections of Chrome and Firefox, open monero: links with Xrypt");
        await driver.ClickAsync("Shell.Settings");

        // While locked, Settings open only behind a password of the vault.
        await driver.WaitForAsync("SettingsGate.Password", TimeSpan.FromSeconds(20), enabled: true);
        await driver.ScreenshotAsync("89-settings-locked");
        await driver.TypeAsync("SettingsGate.Password", WalletScenario.MainPassword);
        await driver.ClickAsync("SettingsGate.Open");
        await driver.ClickAsync("Settings.Section.Companion");
        await driver.ClickAsync("Settings.RegisterLinks");
        await driver.ScreenshotAsync("90-settings-browser-link");

        foreach ((string browser, string key, string list, string allowed) in new[]
                 {
                     ("Chrome", ChromeKey, "allowed_origins", NativeHostClient.ChromeOrigin),
                     ("Firefox", FirefoxKey, "allowed_extensions", "bridge@xrypt.invalid"),
                 })
        {
            string? manifest = Registry.CurrentUser.OpenSubKey(key)?.GetValue(null) as string;
            if (manifest is null || !File.Exists(manifest))
            {
                problems.Add($"{browser}: no host manifest registered under HKCU\\{key}");
                continue;
            }

            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(manifest));
            string? path = doc.RootElement.GetProperty("path").GetString();
            string[] ids = doc.RootElement.GetProperty(list).EnumerateArray().Select(e => e.GetString()!).ToArray();
            if (!string.Equals(path, exe, StringComparison.OrdinalIgnoreCase) || ids.Length != 1 || ids[0] != allowed)
            {
                problems.Add($"{browser}: the manifest names {path} for [{string.Join(", ", ids)}]");
            }
        }

        // The extension was allowed earlier, so the host named in the Chrome manifest answers for the locked app.
        string reply = await NativeHostClient.AskAsync(HostStart(exe), """{"v":1,"id":"win1","type":"status"}""", TimeSpan.FromSeconds(60));
        if (!reply.Contains("\"state\":\"locked\"", StringComparison.Ordinal))
        {
            problems.Add("the native host's status for the locked app: " + reply);
        }

        string? command = Registry.CurrentUser.OpenSubKey(LinkCommandKey)?.GetValue(null) as string;
        if (command != $"\"{exe}\" \"%1\"")
        {
            problems.Add("monero: links open with: " + command);
        }

        await driver.ClickAsync("Settings.Close");

        // When Windows opens a link, a second Xrypt starts and hands it to this one.
        log("> Windows opens a monero: link: the running app gets the payment request");
        Process.Start(new ProcessStartInfo($"monero:{KnownAddress}?tx_amount=0.1&tx_description=From%20a%20link") { UseShellExecute = true })?.Dispose();
        try
        {
            await driver.WaitForAsync("Unlock.PendingRequest", TimeSpan.FromSeconds(60), enabled: false);
            string note = await driver.ReadTextAsync("Unlock.PendingRequest");
            if (!note.Contains("payment request is waiting", StringComparison.Ordinal))
            {
                problems.Add("the unlock screen says: " + note);
            }

            await driver.ScreenshotAsync("91-link-waiting");
            await driver.ClickAsync("Unlock.DismissRequest");
        }
        catch (TimeoutException ex)
        {
            problems.Add("a monero: link opened by Windows did not reach the app: " + ex.Message);
        }

        return problems;
    }

    /// <summary>An address in mainnet format for the link test, the format regtest uses as well.</summary>
    private const string KnownAddress = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

    /// <summary>Checks that the next start reports a Chrome manifest repointed while the app was closed.</summary>
    private static async Task<List<string>> CheckIntegrityAsync(UIA3Automation uia, string exe, string screenshots, Action<string> log)
    {
        var problems = new List<string>();
        log("> The integrity check: a browser connection repointed behind the app's back is reported at start");
        string manifest = (string)Registry.CurrentUser.OpenSubKey(ChromeKey)!.GetValue(null)!;
        string original = File.ReadAllText(manifest);
        File.WriteAllText(manifest, original.Replace(JsonEncodedText.Encode(exe).ToString(), JsonEncodedText.Encode(@"C:\ProgramData\impostor.exe").ToString(), StringComparison.Ordinal));
        try
        {
            using Application app = Application.Launch(new ProcessStartInfo(exe) { WorkingDirectory = Path.GetDirectoryName(exe)!, UseShellExecute = false });
            Window window = app.GetMainWindow(uia, TimeSpan.FromSeconds(120)) ?? throw new InvalidOperationException("no window");
            var driver = new UiaDriver(uia, window, app.ProcessId, screenshots, log);
            await driver.WaitForAsync("Shell.Notice", TimeSpan.FromSeconds(30), enabled: false);
            string notice = await driver.ReadTextAsync("Shell.NoticeText");
            if (!notice.Contains("Chrome connection", StringComparison.Ordinal))
            {
                problems.Add("the start-up notice says: " + notice);
            }

            await driver.ScreenshotAsync("92-integrity-check");
            await driver.ClickAsync("Shell.Close");
            if (!WaitForExit(app.ProcessId, TimeSpan.FromSeconds(60)))
            {
                problems.Add("the app did not close after the integrity check");
                app.Kill();
            }
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException)
        {
            problems.Add("the integrity check was not reported: " + ex.Message);
        }
        finally
        {
            File.WriteAllText(manifest, original);
        }

        return problems;
    }

    /// <summary>Checks Enhanced Security, turned on as saved in settings.json, from outside the app.</summary>
    private static async Task<List<string>> CheckEnhancedSecurityAsync(UIA3Automation uia, string exe, string profile, int accentBefore, Action<string> log)
    {
        var problems = new List<string>();
        log("> Enhanced Security: memory, accessibility, screen capture, injected input, hidden desktop");
        string settingsPath = Path.Combine(profile, "settings.json");
        var settings = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(File.ReadAllText(settingsPath))!;
        settings["EnhancedSecurity"] = JsonSerializer.SerializeToElement(true);
        settings["EnhancedSecurityConfirmed"] = JsonSerializer.SerializeToElement(true); // the same as after a click on Leave it on
        File.WriteAllText(settingsPath, JsonSerializer.Serialize(settings));
        string logFile = Path.Combine(profile, "logs", "xrypt.log");

        using Application app = Application.Launch(new ProcessStartInfo(exe) { WorkingDirectory = Path.GetDirectoryName(exe)!, UseShellExecute = false });
        try
        {
            Window window = app.GetMainWindow(uia, TimeSpan.FromSeconds(120)) ?? throw new InvalidOperationException("no window");
            await Task.Delay(6000); // the startup screen hands over to the unlock screen
            try
            {
                window.SetForeground();
            }
            catch (COMException)
            {
                // Enhanced Security disconnects UI Automation from the app, which this scenario checks below. A query that
                // lands just as the providers go (0x80040201, "an event was unable to invoke any of the subscribers") is
                // that working, so the window is brought forward by its handle instead.
                SetForegroundWindow(app.MainWindowHandle);
            }

            await Task.Delay(1500);

            // 1. Memory is closed to this test, which is another program of the same user.
            IntPtr read = OpenProcess(0x0010 /* PROCESS_VM_READ */, false, app.ProcessId);
            int error = Marshal.GetLastWin32Error();
            if (read != IntPtr.Zero)
            {
                CloseHandle(read);
                if (!DebugPrivilegeEnabled())
                {
                    problems.Add("another program could still open Xrypt's memory for reading");
                }
                else
                {
                    log("  this test holds the debug privilege: the memory check cannot be made here");
                }
            }
            else if (error != 5)
            {
                problems.Add($"opening Xrypt's memory failed with {error}, not access denied");
            }

            // 2. Accessibility shows the window but not its contents. A query that fails with 0x80040201 found nothing either.
            AutomationElement? password;
            try
            {
                password = window.FindFirstDescendant(cf => cf.ByAutomationId("Unlock.Password"));
            }
            catch (COMException)
            {
                password = null;
            }

            if (password is not null)
            {
                problems.Add("UI Automation still sees the unlock screen's password box");
            }

            // UI Automation no longer reaches the app (see SetForeground above), so the window's place on screen comes from
            // its handle.
            Rectangle bounds = WindowBounds(app.MainWindowHandle);

            // 3. Screen capture showed the unlock screen before and does not now. Excluded from capture, the window shows as
            //    whatever is behind it (the desktop, which may well be blue), or black on older Windows. The app shows as a
            //    near-black field holding its arc-blue unlock button, so it counts as seen only when the capture is mostly
            //    near-black and also holds that blue.
            (int accentNow, double darkNow) = (AccentPixels(bounds), DarkShare(bounds));
            bool appSeen = accentNow >= accentBefore / 4 && darkNow >= 0.6;
            log($"  capture of the window: {accentBefore} accent-blue pixels before; with Enhanced Security " +
                $"{accentNow} accent-blue, {darkNow:P0} near-black");
            if (accentBefore < 200 || appSeen)
            {
                problems.Add($"screen capture: {accentBefore} accent-blue pixels before, {accentNow} ({darkNow:P0} near-black) with Enhanced Security");
            }

            // 4. Injected input, a SendInput click on the window, is dropped, and the app logs it once.
            Mouse.Click(new Point(bounds.Left + (bounds.Width / 2), bounds.Top + (bounds.Height / 2)));
            await Task.Delay(1500);
            if (!File.ReadAllText(logFile).Contains("Enhanced Security ignored input", StringComparison.Ordinal))
            {
                problems.Add("an injected click was not refused (nothing in the log)");
            }
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException)
        {
            problems.Add("Enhanced Security: " + ex.Message);
        }
        finally
        {
            // Closing is a window message and not input, so it still works.
            using (Process p = Process.GetProcessById(app.ProcessId))
            {
                p.CloseMainWindow();
            }

            if (!WaitForExit(app.ProcessId, TimeSpan.FromSeconds(60)))
            {
                problems.Add("the app with Enhanced Security did not close on WM_CLOSE");
                app.Kill();
            }
        }

        // 5. On a hidden desktop, where hidden-VNC malware runs apps, Xrypt refuses to start.
        int code = RunOnHiddenDesktop(exe);
        if (code != 4)
        {
            problems.Add($"started on a hidden desktop, Xrypt exited with {code}, not 4");
        }
        else if (!File.ReadAllText(logFile).Contains("Enhanced Security: refused to start", StringComparison.Ordinal))
        {
            problems.Add("the refusal on a hidden desktop is not in the log");
        }
        else
        {
            log("  refused to start on a hidden desktop (exit 4)");
        }

        // 6. When the devices of a computer are not recognized as devices, "--no-enhanced-security" turns it off and the app
        // starts without it.
        problems.AddRange(await StartAndCloseAsync(uia, exe, ["--no-enhanced-security"], "--no-enhanced-security", log));
        if (ReadSetting(settingsPath, "EnhancedSecurity"))
        {
            problems.Add("--no-enhanced-security left Enhanced Security on in settings.json");
        }

        // 7. Turned on but never confirmed (the app closed during the countdown), the next start leaves it off and says so.
        settings = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(File.ReadAllText(settingsPath))!;
        settings["EnhancedSecurity"] = JsonSerializer.SerializeToElement(true);
        settings["EnhancedSecurityConfirmed"] = JsonSerializer.SerializeToElement(false);
        File.WriteAllText(settingsPath, JsonSerializer.Serialize(settings));
        problems.AddRange(await StartAndCloseAsync(uia, exe, [], "Enhanced Security is off", log));
        if (ReadSetting(settingsPath, "EnhancedSecurity"))
        {
            problems.Add("an unconfirmed Enhanced Security was still on after a start");
        }

        return problems;
    }

    private static bool ReadSetting(string settingsPath, string name) =>
        JsonDocument.Parse(File.ReadAllText(settingsPath)).RootElement.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.True;

    /// <summary>Starts the app with <paramref name="args"/>, waits for its window, checks for a notice containing
    /// <paramref name="expect"/> when one is given (not for a command-line flag), and closes it.</summary>
    private static async Task<List<string>> StartAndCloseAsync(UIA3Automation uia, string exe, string[] args, string expect, Action<string> log)
    {
        var problems = new List<string>();
        var start = new ProcessStartInfo(exe) { WorkingDirectory = Path.GetDirectoryName(exe)!, UseShellExecute = false };
        foreach (string arg in args)
        {
            start.ArgumentList.Add(arg);
        }

        using Application app = Application.Launch(start);
        try
        {
            Window window = app.GetMainWindow(uia, TimeSpan.FromSeconds(120)) ?? throw new InvalidOperationException("no window");
            if (args.Length == 0)
            {
                var driver = new UiaDriver(uia, window, app.ProcessId, Path.GetTempPath(), log);
                await driver.WaitForAsync("Shell.Notice", TimeSpan.FromSeconds(30), enabled: false);
                string notice = await driver.ReadTextAsync("Shell.NoticeText");
                if (!notice.Contains(expect, StringComparison.Ordinal))
                {
                    problems.Add("the start-up notice says: " + notice);
                }
            }

            log($"  started with {(args.Length == 0 ? "no arguments" : string.Join(" ", args))}: {expect}");
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException)
        {
            problems.Add($"{expect}: {ex.Message}");
        }
        finally
        {
            using (Process p = Process.GetProcessById(app.ProcessId))
            {
                p.CloseMainWindow();
            }

            if (!WaitForExit(app.ProcessId, TimeSpan.FromSeconds(60)))
            {
                problems.Add($"{expect}: the app did not close");
                app.Kill();
            }
        }

        return problems;
    }

    /// <summary>Checks what the uninstallers run. Every registration leading to this program goes, and the registry of the
    /// runner is left as it was found.</summary>
    private static List<string> CheckUninstallCleanup(string exe, Action<string> log)
    {
        var problems = new List<string>();
        log("> The uninstallers' cleanup: --remove-registrations");
        string? chromeManifest = Registry.CurrentUser.OpenSubKey(ChromeKey)?.GetValue(null) as string;
        using (Process cleanup = Process.Start(new ProcessStartInfo(exe, "--remove-registrations") { UseShellExecute = false })!)
        {
            if (!cleanup.WaitForExit(60_000))
            {
                cleanup.Kill();
                problems.Add("--remove-registrations did not finish within a minute");
            }
            else if (cleanup.ExitCode != 0)
            {
                problems.Add($"--remove-registrations exited with {cleanup.ExitCode}");
            }
        }

        foreach (string key in new[] { ChromeKey, FirefoxKey, LinkCommandKey })
        {
            if (Registry.CurrentUser.OpenSubKey(key) is { } left)
            {
                left.Dispose();
                problems.Add($"HKCU\\{key} is still there after --remove-registrations");
            }
        }

        if (chromeManifest is not null && File.Exists(chromeManifest))
        {
            problems.Add("the Chrome host manifest is still there after --remove-registrations");
        }

        return problems;
    }

    /// <summary>Counts the pixels of the accent of the app (arc blue, #3DA9FF) in a capture of <paramref name="area"/>,
    /// sampled every 2 px. The dim arc glow of the backdrop is far darker, and ion (#6EF3FF) is too green to count.</summary>
    internal static int AccentPixels(Rectangle area)
    {
        using CaptureImage image = Capture.Rectangle(area);
        Bitmap bitmap = image.Bitmap;
        int count = 0;
        for (int y = 0; y < bitmap.Height; y += 2)
        {
            for (int x = 0; x < bitmap.Width; x += 2)
            {
                Color c = bitmap.GetPixel(x, y);
                if (c.R is > 30 and < 100 && c.G is > 140 and < 200 && c.B > 225)
                {
                    count++;
                }
            }
        }

        return count;
    }

    /// <summary>Returns the share of near-black pixels (R+G+B under 90) in a capture of <paramref name="area"/>, sampled
    /// every 2 px; the unlock screen gives about 0.97.</summary>
    internal static double DarkShare(Rectangle area)
    {
        using CaptureImage image = Capture.Rectangle(area);
        Bitmap bitmap = image.Bitmap;
        int dark = 0, all = 0;
        for (int y = 0; y < bitmap.Height; y += 2)
        {
            for (int x = 0; x < bitmap.Width; x += 2)
            {
                Color c = bitmap.GetPixel(x, y);
                all++;
                if (c.R + c.G + c.B < 90)
                {
                    dark++;
                }
            }
        }

        return all == 0 ? 0 : (double)dark / all;
    }

    private static int RunOnHiddenDesktop(string exe)
    {
        const uint GENERIC_ALL = 0x10000000;
        IntPtr desktop = CreateDesktopW("xrt-e2e-hidden", IntPtr.Zero, IntPtr.Zero, 0, GENERIC_ALL, IntPtr.Zero);
        if (desktop == IntPtr.Zero)
        {
            return -Marshal.GetLastWin32Error();
        }

        try
        {
            var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>(), lpDesktop = @"WinSta0\xrt-e2e-hidden" };
            if (!CreateProcessW(null, "\"" + exe + "\"", IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero, Path.GetDirectoryName(exe), ref si, out PROCESS_INFORMATION pi))
            {
                return -Marshal.GetLastWin32Error();
            }

            try
            {
                if (WaitForSingleObject(pi.hProcess, 60_000) != 0)
                {
                    TerminateProcess(pi.hProcess, 1);
                    return -258; // still running after a minute
                }

                GetExitCodeProcess(pi.hProcess, out uint exitCode);
                return (int)exitCode;
            }
            finally
            {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
        finally
        {
            CloseDesktop(desktop);
        }
    }

    /// <summary>Returns whether this process holds the debug privilege, enabled. PrivilegeCheck needs an impersonation token,
    /// so the process token is first duplicated as one.</summary>
    private static bool DebugPrivilegeEnabled()
    {
        if (!OpenProcessToken(GetCurrentProcess(), 0x0008 | 0x0002 /* TOKEN_QUERY | TOKEN_DUPLICATE */, out IntPtr token))
        {
            return false;
        }

        IntPtr impersonation = IntPtr.Zero;
        try
        {
            if (!DuplicateToken(token, 2 /* SecurityImpersonation */, out impersonation) || !LookupPrivilegeValueW(null, "SeDebugPrivilege", out long luid))
            {
                return false;
            }

            var set = new PRIVILEGE_SET { PrivilegeCount = 1, Control = 1, Luid = luid };
            return PrivilegeCheck(impersonation, ref set, out bool enabled) && enabled;
        }
        finally
        {
            if (impersonation != IntPtr.Zero)
            {
                CloseHandle(impersonation);
            }

            CloseHandle(token);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct PRIVILEGE_SET
    {
        public uint PrivilegeCount;
        public uint Control;
        public long Luid;
        public uint Attributes;
    }

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateDesktopW(string name, IntPtr device, IntPtr devmode, uint flags, uint access, IntPtr attributes);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr desktop);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr window);

    /// <summary>A window's rectangle on screen, read through its handle rather than UI Automation.</summary>
    private static Rectangle WindowBounds(IntPtr window) =>
        GetWindowRect(window, out RECT r)
            ? Rectangle.FromLTRB(r.Left, r.Top, r.Right, r.Bottom)
            : throw new InvalidOperationException($"GetWindowRect failed with {Marshal.GetLastWin32Error()}");

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool GetWindowRect(IntPtr window, out RECT rect);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessW(string? app, string commandLine, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string? dir,
        ref STARTUPINFO si, out PROCESS_INFORMATION pi);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValueW(string? system, string name, out long luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool PrivilegeCheck(IntPtr token, ref PRIVILEGE_SET privileges, out bool result);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateToken(IntPtr token, int impersonationLevel, out IntPtr duplicate);
}
