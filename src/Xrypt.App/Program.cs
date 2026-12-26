using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Avalonia;
using Avalonia.Dialogs;
using Xrypt.App.Browser;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Files;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.App;

internal static class Program
{
    // Held for the lifetime of the process and released by the OS on exit.
    private static Mutex? _singleInstanceMutex;

    // The lock on the data folder (see InstanceLock), held like the mutex. The mutex covers one session only.
    private static FileStream? _instanceLock;

    private const string SingleInstanceName = @"Local\Xrypt.Instance";

    /// <summary>The lock file in the data folder held by the one native host that starts the app (see
    /// NativeHost.OneStartAtATime).</summary>
    private const string HostStartGuardFile = "host-start.lock";

    /// <summary>Signaled by a second launch so the running instance brings its window forward
    /// (Windows only, because .NET does not support named events on other platforms).</summary>
    internal const string ActivateEventName = @"Local\Xrypt.Wake";

    /// <summary>Gets the monero: link this launch was started with (the system opening a link in
    /// Xrypt), which the app places in the Send tab once a wallet is open.</summary>
    internal static string? LaunchLink { get; private set; }

    /// <summary>Gets whether Enhanced Security protects this run (it was on and confirmed at
    /// start).</summary>
    internal static bool EnhancedAtStart { get; private set; }

    /// <summary>Gets whether Enhanced Security was on but never confirmed, so this run started without
    /// it.</summary>
    internal static bool EnhancedNotConfirmed { get; private set; }

    /// <summary>Gets whether this run was started with --no-enhanced-security, which switched Enhanced Security
    /// off.</summary>
    internal static bool EnhancedOffFromCommandLine { get; private set; }

    /// <summary>Gets whether the settings file was unreadable, so this run started with the
    /// defaults.</summary>
    internal static bool SettingsWereDamaged { get; private set; }

    /// <summary>Gets the options the Avalonia Windows backend was started with; Enhanced Security
    /// switched on later sets <see cref="Win32PlatformOptions.OverlayPopups"/> on this same
    /// instance.</summary>
    internal static Win32PlatformOptions PlatformOptions { get; } = new();

    [STAThread]
    public static int Main(string[] args)
    {
        // First of all, before settings or anything else is read: with Enhanced Security on Linux this is the second start,
        // and something that got into the first one may have opened this process to every program of the account.
        ProcessHardening.TakeBackTracing();

        // A browser starting Xrypt as the native messaging host of the Browser link extension: no window
        // and no vault, only messages passed to the running app (see NativeHost). Started this way by
        // anything other than the Browser link extension, it stops here.
        CompanionCaller? caller = NativeHost.TryIdentifyCaller(args, out bool hostLaunch);
        if (hostLaunch)
        {
            return caller is { } browser ? RunNativeHost(browser) : 3;
        }

        // The channel of the Browser link in a process of its own, which the program starts under Enhanced Security on
        // Linux: no window and no vault, only messages passed on (see CompanionRelay).
        if (OperatingSystem.IsLinux() && args is [CompanionRelay.Argument, var socket])
        {
            Log.Initialize(Path.Combine(AppServices.DefaultDataDirectory(), "logs"));
            return CompanionRelay.RunAsync(CompanionEndpoint.ForDataDirectory(AppServices.DefaultDataDirectory()), Environment.ProcessPath,
                socket).GetAwaiter().GetResult();
        }

        // Before anything secret is in memory: no core dump of this process or of the programs it starts (see
        // CrashDumps, which also says why the process stays dumpable on Linux without Enhanced Security).
        bool dumpsSuppressed = CrashDumps.Suppress();

        // With --remove-registrations, the program removes the browser connections and the monero: link handler
        // that point to it (and only those), so nothing is left pointing to a deleted file.
        if (args is ["--remove-registrations"])
        {
            return RemoveRegistrations();
        }

        // The integrity check's reference is this program's file as read now, before settings and the window load,
        // so the time in which a swapped file could become the reference is as short as it can be.
        ViewModels.MainWindowViewModel.FingerprintOwnBinary();

        // Loading the settings reports whether the file was damaged (the next save clears that
        // state).
        AppSettings settings = AppServices.Instance.Settings;
        SettingsWereDamaged = AppSettings.RecoveredFromCorruptFile;
        if (!dumpsSuppressed)
        {
            Log.Initialize(AppServices.Instance.LogsDirectory);
            Log.Warn("Core dumps could not be turned off for this process.");
        }

        // The way back when Enhanced Security does not recognize the keyboard or mouse of this computer
        // as devices: "Xrypt.exe --no-enhanced-security" switches it off and then starts normally. Not
        // while a copy is running, because that copy would write its own setting back when it closes.
        if (args is ["--no-enhanced-security"])
        {
            if (IsAppRunning())
            {
                Tell("Xrypt is still running. Close it first (from the taskbar, or in Task Manager if it does not respond), then start it again with --no-enhanced-security.");
                return 2;
            }

            DisableEnhancedSecurity();
            EnhancedOffFromCommandLine = true; // shown on screen, so it is never off without anyone knowing
            args = [];
        }

        string? launchLink = args.Length == 1 && MoneroUri.IsUri(args[0]) ? CompanionProtocol.CleanPaymentUri(args[0]) : null;
        bool unconfirmed = settings.EnhancedSecurity && !settings.EnhancedSecurityConfirmed;
        bool enhanced = settings.EnhancedSecurity && settings.EnhancedSecurityConfirmed && EnhancedSecurity.IsSupported;
        if (enhanced)
        {
            // Hidden VNC malware starts apps on a desktop of its own, out of the user's sight.
            if (!EnhancedSecurity.OnInteractiveDesktop(out string where))
            {
                Log.Initialize(AppServices.Instance.LogsDirectory);
                Log.Warn($"Enhanced Security: refused to start on the desktop \"{where}\", which is not the visible one.");
                return 4;
            }

            Log.Initialize(AppServices.Instance.LogsDirectory); // so a failing protection is recorded
            if (OperatingSystem.IsLinux())
            {
                ProcessHardening.CloseDiagnosticsPort(); // starts the program again in this process, once
            }
            else
            {
                EnhancedSecurity.HardenProcess(); // before anything secret is in memory
            }
        }

        // Two instances would race on wallets.dat and settings.json, start two wallet-rpc children and
        // defeat the sweep of orphaned temporary folders, so the first instance wins. The mutex is per session,
        // so a copy started in another session (another terminal, setsid, a second Windows session) is caught by
        // the lock on the data folder instead.
        _singleInstanceMutex = new Mutex(initiallyOwned: true, SingleInstanceName, out bool createdNew);
        bool isLockFileRefused = false;
        if (createdNew && !InstanceLock.TryTake(AppServices.Instance.DataDirectory, out _instanceLock, out isLockFileRefused))
        {
            createdNew = false;
        }

        if (isLockFileRefused)
        {
            // The data folder can be written but its lock file cannot be opened (another account's file, or an access
            // list of its own). Running without the lock could let a second copy write the same vault, so the program
            // stops and says what to do.
            Log.Initialize(AppServices.Instance.LogsDirectory);
            Log.Warn("The lock file in the data folder cannot be opened, so the program did not start.");
            Tell("Xrypt cannot open the file instance.lock in its data folder, so it cannot make sure that no other copy " +
                 "of Xrypt uses the same wallets. If no other copy is running, delete that file and start Xrypt again. " +
                 "The data folder is " + AppServices.Instance.DataDirectory);
            return 5;
        }

        if (!createdNew)
        {
            Log.Initialize(AppServices.Instance.LogsDirectory);
            Log.Warn("Another Xrypt instance is running; asking it to come to the front.");
            if (!HandToRunningInstance(launchLink)
                && OperatingSystem.IsWindows() && EventWaitHandle.TryOpenExisting(ActivateEventName, out EventWaitHandle? activate))
            {
                using (activate)
                {
                    activate.Set();
                }
            }

            return 2;
        }

        // Again now that the lock is held: the copy that ended a moment ago may have held it when the data folder was
        // made ready (AppServices.PrepareDataFolder).
        VaultStore.RecoverInterruptedSwap(AppServices.Instance.VaultPath);
        if (unconfirmed)
        {
            // Switched on last time but never confirmed: the app was closed during the countdown,
            // possibly because nothing could be clicked. This run starts without it and says so.
            settings.EnhancedSecurity = false;
            TrySaveSettings();
            EnhancedNotConfirmed = true;
        }

        if (enhanced && OperatingSystem.IsLinux())
        {
            // Only now, because the copy that runs already has to see the program file of a second launch.
            LinuxEnhancedSecurity.Start(AppServices.Instance.CompanionEndpoint);
        }

        LaunchLink = launchLink;
        EnhancedAtStart = enhanced;
        try
        {
            BuildAvaloniaApp(overlayPopups: enhanced).StartWithClassicDesktopLifetime(args);
            return 0;
        }
        catch (Exception ex)
        {
            // Last-resort handler, because without it an exception on the UI thread ends the
            // process with nothing in the log. It never rethrows secrets. Log writes only the type,
            // and so does stderr, which a desktop session may keep in its journal; a message can
            // hold a path or the text of a backend error.
            Log.Initialize(AppServices.Instance.LogsDirectory);
            Log.Error("Fatal: the application crashed", ex);
            Console.Error.WriteLine($"Xrypt stopped with an error: {ex.GetType().Name}");
            Console.Error.WriteLine("The details are in the log folder: " + AppServices.Instance.LogsDirectory);
            return 1;
        }
        finally
        {
            GC.KeepAlive(_singleInstanceMutex);
            GC.KeepAlive(_instanceLock);
        }
    }

    public static AppBuilder BuildAvaloniaApp() => BuildAvaloniaApp(overlayPopups: false);

    /// <param name="overlayPopups">Whether menus, lists and tooltips are drawn inside the main window
    /// rather than in windows of their own (with Enhanced Security they then share its protection from
    /// screen capture and from input that did not come from a device).</param>
    private static AppBuilder BuildAvaloniaApp(bool overlayPopups)
    {
        PlatformOptions.OverlayPopups = overlayPopups;
        AppBuilder builder = AppBuilder.Configure<WalletApp>()
            .UsePlatformDetect()
            .With(PlatformOptions)
            .WithInterFont()
            .LogToTrace();

        // File dialogs a closed process can use, see LinuxEnhancedSecurity.
        return OperatingSystem.IsLinux() && ProcessHardening.Enabled ? builder.UseManagedSystemDialogs() : builder;
    }

    /// <summary>Runs the native messaging host: messages from the browser arrive on standard input and replies go to
    /// standard output, each passed through the Browser link endpoint of the running app. It never shows a crash
    /// dialog in front of the browser; any failure ends the host, and the extension reports that it could not
    /// connect.</summary>
    internal static int RunNativeHost(CompanionCaller caller)
    {
        try
        {
            // The extension id on the command line is text any program can pass, so the program that started this host
            // must be a browser as well, unless settings.json turns the check off (only the browser link tests do).
            if (!BrowserParent.Admits(caller, Path.Combine(AppServices.DefaultDataDirectory(), "settings.json")))
            {
                // Fail closed. A browser updated while it runs (Linux: its program reads "(deleted)") is refused too, but
                // the user is told why, once in the log and in every reply, which carries nothing from the app.
                if (BrowserParent.ParentWasReplaced(caller))
                {
                    NoteProgramReplaced();
                    using Stream refusedInput = Console.OpenStandardInput();
                    using Stream refusedOutput = Console.OpenStandardOutput();
                    NativeHost.RefuseAllAsync(refusedInput, refusedOutput,
                        new CompanionError(CompanionErrors.Failed, NativeHost.ProgramReplacedSentence)).GetAwaiter().GetResult();
                }

                return 3;
            }

            var endpoint = CompanionEndpoint.ForDataDirectory(AppServices.DefaultDataDirectory());
            var host = new NativeHost(caller,
                (line, ct) => CompanionClient.SendAsync(endpoint, line, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(60), ct),
                NativeHost.OneStartAtATime(() => AppServices.ExecutablePath is { } exe && BackgroundStarter.Launch(exe),
                    Path.Combine(AppServices.DefaultDataDirectory(), HostStartGuardFile)),
                appRunning: IsAppRunning,
                programReplaced: NoteProgramReplaced);
            using Stream input = Console.OpenStandardInput();
            using Stream output = Console.OpenStandardOutput();
            return host.RunAsync(input, output).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("The Xrypt browser host stopped: " + ex.GetType().Name);
            return 1;
        }
    }

    /// <summary>Writes, once per host, to the app's log and to the browser's log of the host (standard error) that Xrypt or
    /// the browser was updated while running, so the refused Browser link has a stated cause. No path or secret.</summary>
    private static void NoteProgramReplaced()
    {
        Console.Error.WriteLine("Xrypt browser host: " + NativeHost.ProgramReplacedSentence);
        Log.Initialize(Path.Combine(AppServices.DefaultDataDirectory(), "logs"));
        Log.WarnOnce("browser-link-program-replaced", "Browser link: " + NativeHost.ProgramReplacedSentence);
    }

    /// <summary>Returns whether a copy of the app holds the single-instance lock (it may still be starting or be
    /// busy), in this session or, through the lock on the data folder, in another.</summary>
    private static bool IsAppRunning()
    {
        try
        {
            if (Mutex.TryOpenExisting(SingleInstanceName, out Mutex? running))
            {
                running.Dispose();
                return true;
            }

            return InstanceLock.IsHeld(AppServices.DefaultDataDirectory());
        }
        catch (UnauthorizedAccessException)
        {
            return true; // it exists, but this process may not be allowed to open it
        }
        catch (Exception ex) when (ex is IOException or WaitHandleCannotBeOpenedException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    /// <summary>Removes each registration that points to this program separately, so one that cannot
    /// be read or removed does not block the others and an uninstall never fails on this.</summary>
    private static int RemoveRegistrations()
    {
        if (AppServices.ExecutablePath is not { } exe)
        {
            return 0;
        }

        string local = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify), "Xrypt");
        BrowserPaths paths = BrowserPaths.ForCurrentUser(local);
        IUserRegistry? registry = OperatingSystem.IsWindows() ? new WindowsUserRegistry() : null;
        foreach (CompanionBrowser browser in Enum.GetValues<CompanionBrowser>())
        {
            Step("the " + browser + " connection", () =>
            {
                if (BrowserRegistration.Status(browser, exe, paths, registry) == RegistrationState.Registered)
                {
                    BrowserRegistration.Unregister(browser, paths, registry);
                }
            });
        }

        Step("the monero: link handler", () => MoneroLinkRegistration.Unregister(exe, paths, registry)); // only when it belongs to this program
        return 0;

        static void Step(string what, Action step)
        {
            try
            {
                step();
            }
            catch (Exception ex)
            {
                Log.Initialize(Path.Combine(AppServices.DefaultDataDirectory(), "logs")); // only when there is something to report
                Log.Warn($"Uninstall: could not remove {what}: {ex.GetType().Name}");
            }
        }
    }

    /// <summary>Switches Enhanced Security off in the settings for a start that could not otherwise be
    /// operated (only when no copy is running).</summary>
    private static void DisableEnhancedSecurity()
    {
        AppSettings settings = AppServices.Instance.Settings;
        settings.EnhancedSecurity = false;
        settings.EnhancedSecurityConfirmed = false;
        TrySaveSettings();
        Log.Initialize(AppServices.Instance.LogsDirectory);
        Log.Info("Enhanced Security switched off from the command line.");
    }

    private static void TrySaveSettings()
    {
        try
        {
            AppServices.Instance.SaveSettings();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Initialize(AppServices.Instance.LogsDirectory);
            Log.Error("Saving settings failed", ex);
        }
    }

    /// <summary>Hands a second launch to the copy already running: the link it was started with, or only a
    /// request to come forward. That copy may still be starting and gets a few seconds to listen. Returns
    /// false when the copy did not accept it; its window is then brought forward instead and explains
    /// why.</summary>
    private static bool HandToRunningInstance(string? link)
    {
        try
        {
            var request = new CompanionRequest(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)),
                link is null ? CompanionRequestType.Show : CompanionRequestType.Pay, CompanionCaller.Link, link ?? string.Empty);
            byte[]? reply = CompanionClient.SendAsync(AppServices.Instance.CompanionEndpoint, CompanionProtocol.Serialize(request),
                TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(15)).GetAwaiter().GetResult();
            return reply is not null && Took(reply);
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>Returns whether the running copy answered ok (a refusal counts as not
    /// accepted).</summary>
    private static bool Took(byte[] reply)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(reply);
            return doc.RootElement.ValueKind == JsonValueKind.Object
                   && doc.RootElement.TryGetProperty("ok", out JsonElement ok) && ok.ValueKind == JsonValueKind.True;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>Shows a message to someone who started Xrypt from a shortcut or a command line: a
    /// dialog on Windows, where an app has no console, and standard error elsewhere.</summary>
    private static void Tell(string message)
    {
        if (OperatingSystem.IsWindows())
        {
            MessageBoxW(IntPtr.Zero, message, "Xrypt", MB_ICONWARNING);
        }
        else
        {
            Console.Error.WriteLine(message);
        }
    }

    private const uint MB_ICONWARNING = 0x30;

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr owner, string text, string caption, uint type);
}
