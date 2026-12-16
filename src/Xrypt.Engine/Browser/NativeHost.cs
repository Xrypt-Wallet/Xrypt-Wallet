using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;

namespace Xrypt.Engine.Browser;

/// <summary>
/// Runs Xrypt as the native messaging host that a browser starts for the browser link extension. The host
/// reads messages from standard input, validates each, forwards it to the running app over the local
/// channel, and writes back the reply rebuilt from the fields that request type answers with. It holds no
/// wallet and opens nothing, because every decision belongs to the app. A payment request or "show" starts
/// the app first when it is not running.
/// </summary>
public sealed class NativeHost
{
    private readonly CompanionCaller _caller;
    private readonly Func<byte[], CancellationToken, Task<byte[]?>> _forward;
    private readonly Func<bool> _launchApp;
    private readonly Func<bool> _appRunning;
    private readonly TimeSpan _startWait;
    private readonly Action? _programReplaced;

    /// <summary>What the extension shows when the program on the other end was updated while it ran (Linux, where the
    /// old process reads "(deleted)" and is refused, fail closed).</summary>
    public const string ProgramReplacedSentence = "Xrypt or the browser was updated since it started. Restart it to use the Browser link.";

    /// <param name="caller">The browser that started this host (see <see cref="TryIdentifyCaller"/>).</param>
    /// <param name="forward">Sends a request line to the app and returns null when no app is listening.</param>
    /// <param name="launchApp">Starts the app and returns false when the start fails.</param>
    /// <param name="startWait">How long a newly started app has to begin listening.</param>
    /// <param name="appRunning">Whether a copy of the app is running, possibly still starting or busy. Such a
    /// copy is waited for and not started a second time.</param>
    /// <param name="programReplaced">Called when the app on the channel runs a program file an update replaced, for the
    /// caller to log; the reply then gives <see cref="ProgramReplacedSentence"/>.</param>
    public NativeHost(CompanionCaller caller, Func<byte[], CancellationToken, Task<byte[]?>> forward, Func<bool> launchApp, TimeSpan? startWait = null, Func<bool>? appRunning = null,
        Action? programReplaced = null)
    {
        _programReplaced = programReplaced;
        _caller = caller;
        _forward = forward ?? throw new ArgumentNullException(nameof(forward));
        _launchApp = launchApp ?? throw new ArgumentNullException(nameof(launchApp));
        _appRunning = appRunning ?? (() => false);
        _startWait = startWait ?? TimeSpan.FromSeconds(25);
    }

    /// <summary>
    /// Identifies the allowed extension behind a native messaging host launch, and reports whether the
    /// arguments look like such a launch at all. Chrome passes the caller origin ("chrome-extension://&lt;id&gt;/",
    /// followed on Windows by "--parent-window=&lt;handle&gt;"); Firefox passes the host manifest path and the
    /// extension id. Any other command line returns null, including a browser launch for a foreign extension.
    /// The browser already checks the manifest list, and this is a second check.
    /// </summary>
    public static CompanionCaller? TryIdentifyCaller(IReadOnlyList<string> args, out bool looksLikeHostLaunch)
    {
        ArgumentNullException.ThrowIfNull(args);
        looksLikeHostLaunch = false;
        if (args.Count is >= 1 and <= 2 && args[0].StartsWith("chrome-extension://", StringComparison.Ordinal))
        {
            looksLikeHostLaunch = true;
            if (args.Count == 2 && !args[1].StartsWith("--parent-window=", StringComparison.Ordinal))
            {
                return null;
            }

            string origin = args[0];
            return BrowserRegistration.ChromeExtensionIds.Any(id => string.Equals(origin, "chrome-extension://" + id + "/", StringComparison.Ordinal))
                ? CompanionCaller.Chrome
                : null;
        }

        if (args.Count == 2 && args[0].EndsWith(".json", StringComparison.OrdinalIgnoreCase) && args[1].Contains('@', StringComparison.Ordinal))
        {
            looksLikeHostLaunch = true;
            return BrowserRegistration.FirefoxExtensionIds.Contains(args[1], StringComparer.Ordinal) ? CompanionCaller.Firefox : null;
        }

        return null;
    }

    /// <summary>Serves messages until the browser closes standard input or stops reading replies, and returns
    /// the process exit code.</summary>
    public async Task<int> RunAsync(Stream input, Stream output, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        var arrivals = new Queue<long>();
        try
        {
            while (!ct.IsCancellationRequested)
            {
                byte[]? message;
                try
                {
                    message = await NativeMessaging.ReadAsync(input, ct).ConfigureAwait(false);
                }
                catch (InvalidDataException)
                {
                    // The framing cannot be recovered, so the host answers once and stops.
                    await NativeMessaging.WriteAsync(output, CompanionProtocol.Fail(string.Empty, new CompanionError(CompanionErrors.TooLarge, "The message exceeds the size limit or ends too early.")), ct).ConfigureAwait(false);
                    return 1;
                }

                if (message is null)
                {
                    return 0;
                }

                long now = Environment.TickCount64;
                while (arrivals.TryPeek(out long oldest) && now - oldest >= 60_000)
                {
                    arrivals.Dequeue();
                }

                if (arrivals.Count >= 20)
                {
                    byte[] refused = CompanionProtocol.Fail(CompanionProtocol.TryReadId(message),
                        new CompanionError(CompanionErrors.TooMany, "Too many requests. Try again in a minute."));
                    await NativeMessaging.WriteAsync(output, refused, ct).ConfigureAwait(false);
                    return 0;
                }

                arrivals.Enqueue(now);
                byte[] reply = await HandleAsync(message, ct).ConfigureAwait(false);
                await NativeMessaging.WriteAsync(output, reply, ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            return 1; // the browser closed the popup and its pipes before the answer, so no one is left to answer
        }

        return 0;
    }

    /// <summary>Turns one browser message into its reply. The method does not throw; any failure becomes a
    /// refusal with a fixed sentence, so no exception text reaches the browser.</summary>
    public async Task<byte[]> HandleAsync(byte[] message, CancellationToken ct = default)
    {
        CompanionRequest? request = CompanionProtocol.Parse(message, _caller, out CompanionError? error);
        if (request is null)
        {
            return CompanionProtocol.Fail(CompanionProtocol.TryReadId(message), error!);
        }

        byte[] line = CompanionProtocol.Serialize(request);
        try
        {
            byte[]? reply = await _forward(line, ct).ConfigureAwait(false);
            bool running = reply is null && _appRunning();
            if (reply is null && request.Type is CompanionRequestType.Pay or CompanionRequestType.Show)
            {
                reply = await StartAppAndForwardAsync(line, launch: !running, ct).ConfigureAwait(false);
            }

            if (reply is null)
            {
                return CompanionProtocol.Fail(request.Id, running || _appRunning()
                    ? new CompanionError(CompanionErrors.NotReady, "Xrypt is busy or still starting. Try again shortly.")
                    : new CompanionError(CompanionErrors.NotRunning, "Xrypt is not running."));
            }

            return CompanionProtocol.RebuildReply(reply, request)
                   ?? CompanionProtocol.Fail(request.Id, new CompanionError(CompanionErrors.Failed, "Xrypt sent a reply the Browser link cannot read."));
        }
        catch (CompanionProgramReplacedException)
        {
            _programReplaced?.Invoke();
            return CompanionProtocol.Fail(request.Id, new CompanionError(CompanionErrors.Failed, ProgramReplacedSentence));
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return CompanionProtocol.Fail(request.Id, new CompanionError(CompanionErrors.Failed, "Xrypt did not answer. Try again, and restart Xrypt if the problem continues."));
        }
    }

    /// <summary>Answers every message with <paramref name="error"/> and forwards nothing, for a host whose parent failed
    /// the check only because an update replaced the browser's program file: the refusal stands, and the extension can
    /// say why. Stops after <paramref name="limit"/> messages or when the browser closes standard input.</summary>
    public static async Task RefuseAllAsync(Stream input, Stream output, CompanionError error, int limit = 20, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        try
        {
            for (int i = 0; i < limit; i++)
            {
                byte[]? message = await NativeMessaging.ReadAsync(input, ct).ConfigureAwait(false);
                if (message is null)
                {
                    return;
                }

                await NativeMessaging.WriteAsync(output, CompanionProtocol.Fail(CompanionProtocol.TryReadId(message), error), ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or ObjectDisposedException or OperationCanceledException)
        {
            // nothing more to answer
        }
    }

    /// <summary>
    /// Wraps the start of the app so that of the many hosts a browser can start at once (the extension starts one per
    /// message), one starts the app and the others wait for it. The first to open the lock file
    /// <paramref name="guardPath"/> exclusively starts the app and keeps the file open until its process ends; a host that
    /// finds it open starts nothing and reports a start under way, so it waits for the app like the first. The lock
    /// belongs to the open file, not to a thread, so a pool thread that ends cannot leave it abandoned for a second
    /// start, and the system closes it when the process ends however it ends. A start that fails lets go at once, so the
    /// next host tries again. Where the lock file cannot be made at all (no data folder yet), the host starts the app.
    /// </summary>
    public static Func<bool> OneStartAtATime(Func<bool> launchApp, string guardPath)
    {
        ArgumentNullException.ThrowIfNull(launchApp);
        ArgumentException.ThrowIfNullOrWhiteSpace(guardPath);
        return () =>
        {
            FileStream? guard;
            try
            {
                guard = Files.RestrictedFiles.OpenWrite(guardPath, FileMode.OpenOrCreate);
            }
            catch (Exception ex) when (ex is DirectoryNotFoundException or UnauthorizedAccessException)
            {
                return launchApp(); // nothing to lock with, so this host starts the app itself
            }
            catch (IOException)
            {
                return true; // another host holds it: a start is under way
            }

            lock (HeldGuards)
            {
                HeldGuards.Add(guard); // held, and kept from the collector, until this process ends
            }

            bool started = launchApp();
            if (!started)
            {
                lock (HeldGuards)
                {
                    HeldGuards.Remove(guard);
                }

                guard.Dispose(); // a failed start holds nothing back
            }

            return started;
        };
    }

    private static readonly List<FileStream> HeldGuards = [];

    /// <summary>Starts the app unless a copy is already running, then forwards the request once the app listens.</summary>
    private async Task<byte[]?> StartAppAndForwardAsync(byte[] line, bool launch, CancellationToken ct)
    {
        if (launch && !_launchApp())
        {
            return null;
        }

        long until = Environment.TickCount64 + (long)_startWait.TotalMilliseconds;
        while (Environment.TickCount64 < until)
        {
            await Task.Delay(250, ct).ConfigureAwait(false);
            if (await _forward(line, ct).ConfigureAwait(false) is { } reply)
            {
                return reply;
            }
        }

        return null;
    }
}

/// <summary>
/// Checks the program that started the native host. The extension id on the command line is text any program can pass,
/// so the host also looks at its parent process: on Windows a browser program (chrome.exe, msedge.exe or brave.exe for
/// Chrome, firefox.exe for Firefox) whose Authenticode signature is valid and names the browser's maker, and whose
/// signed version resource carries that file name, looking past
/// the cmd.exe through which Chrome starts a host; on Linux and macOS the file name of the parent's program
/// (<see cref="BrowserNames"/>). A parent whose program file was replaced since it started is refused.
/// Residual: on Linux and macOS a program of the same user can name its own file "chrome" or "firefox" and pass, since
/// the name is all that is checked there; on Windows a program of the same user can start the host with a browser named
/// as its parent (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS), so the check is defence in depth, like the settings switch;
/// on every system a same-user program can start the real browser with an
/// extension of its own that claims the id (Firefox lets an unpacked add-on choose its id). The app's own pairing
/// question remains the control that a person answers.
/// </summary>
public static class BrowserParent
{
    /// <summary>The system whose browser names apply (<see cref="BrowserNames"/>).</summary>
    internal enum BrowserSystem
    {
        Windows,
        Linux,
        MacOS,
    }

    /// <summary>The name of the boolean in settings.json that turns the check off (AppSettings.BrowserParentCheck).</summary>
    public const string SettingName = "BrowserParentCheck";

    /// <summary>Returns whether the native host may serve <paramref name="caller"/>: the check is off in the settings file at
    /// <paramref name="settingsPath"/>, or the parent of this process passes <see cref="IsVerified"/>.</summary>
    public static bool Admits(CompanionCaller caller, string settingsPath) =>
        !IsRequired(settingsPath) || IsVerified(caller);

    /// <summary>Returns whether the check applies. Only a settings file whose top level holds
    /// <c>"BrowserParentCheck": false</c> (a JSON false, not text) turns it off; a missing, unreadable, oversized or
    /// damaged file, a missing value and a value of any other type keep it on.</summary>
    public static bool IsRequired(string settingsPath)
    {
        try
        {
            using var document = System.Text.Json.JsonDocument.Parse(Files.RestrictedFiles.ReadBoundedText(settingsPath, 4 * 1024 * 1024));
            return !(document.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object
                     && document.RootElement.TryGetProperty(SettingName, out System.Text.Json.JsonElement value)
                     && value.ValueKind == System.Text.Json.JsonValueKind.False);
        }
        catch (Exception)
        {
            return true; // fail closed, whatever went wrong
        }
    }

    /// <summary>Returns whether the parent of this process is a browser that may speak for <paramref name="caller"/>.
    /// Anything that cannot be read counts as no.</summary>
    public static bool IsVerified(CompanionCaller caller)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                return WindowsParentProgram() is { } program && IsVerifiedProgram(caller, program);
            }

            if (OperatingSystem.IsLinux())
            {
                return ParentFromStat(File.ReadAllText("/proc/self/stat")) is { } parent
                       && IsBrowserProgram(caller, UnixPeer.LinuxProgramOf(parent), BrowserSystem.Linux);
            }

            if (OperatingSystem.IsMacOS())
            {
                return IsBrowserProgram(caller, UnixPeer.MacProgramOf(getppid()), BrowserSystem.MacOS);
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DllNotFoundException or EntryPointNotFoundException
                                       or System.Security.Cryptography.CryptographicException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    /// <summary>Returns whether the parent is a browser for <paramref name="caller"/> by name whose program file was replaced
    /// since it started (Linux, where an updated browser still running reads "&lt;path&gt; (deleted)"). Such a parent
    /// stays refused; this only tells the user why.</summary>
    public static bool ParentWasReplaced(CompanionCaller caller)
    {
        try
        {
            return OperatingSystem.IsLinux()
                   && ParentFromStat(File.ReadAllText("/proc/self/stat")) is { } parent
                   && IsBrowserProgram(caller, UnixPeer.ReplacedProgramFromLink(new FileInfo($"/proc/{parent}/exe").LinkTarget), BrowserSystem.Linux);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>Applies the Windows rule to a parent's program file: a browser's name, its maker's valid signature, and
    /// the same name in its signed version resource.</summary>
    [SupportedOSPlatform("windows")]
    internal static bool IsVerifiedProgram(CompanionCaller caller, string program) =>
        IsBrowserProgram(caller, program, BrowserSystem.Windows)
        && VendorOf(Path.GetFileName(program)) is { } vendor && IsSignedBy(program, vendor, Path.GetFileName(program));

    /// <summary>Returns the program file names that may start the host for <paramref name="caller"/> on
    /// <paramref name="system"/>. On Windows the names are compared without case. On Linux, snap Firefox starts hosts
    /// through xdg-desktop-portal. The lists in SECURITY.md and docs/BROWSER-LINK.md are these.</summary>
    internal static string[] BrowserNames(CompanionCaller caller, BrowserSystem system) => (caller, system) switch
    {
        (CompanionCaller.Chrome, BrowserSystem.Windows) => ["chrome.exe", "msedge.exe", "brave.exe"],
        (CompanionCaller.Firefox, BrowserSystem.Windows) => ["firefox.exe"],
        (CompanionCaller.Chrome, BrowserSystem.Linux) =>
        [
            "chrome", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
            "microsoft-edge", "microsoft-edge-stable", "msedge", "brave", "brave-browser",
        ],
        (CompanionCaller.Firefox, BrowserSystem.Linux) => ["firefox", "firefox-bin", "firefox-esr", "xdg-desktop-portal"],
        (CompanionCaller.Chrome, BrowserSystem.MacOS) => ["Google Chrome", "Microsoft Edge", "Brave Browser", "Chromium"],
        (CompanionCaller.Firefox, BrowserSystem.MacOS) => ["firefox", "firefox-bin"],
        _ => [],
    };

    /// <summary>Returns whether a program file is one of the browsers that may start the host for <paramref name="caller"/>,
    /// by its file name (<see cref="BrowserNames"/>).</summary>
    internal static bool IsBrowserProgram(CompanionCaller caller, string? program, BrowserSystem system)
    {
        if (string.IsNullOrEmpty(program))
        {
            return false;
        }

        bool windows = system == BrowserSystem.Windows;
        // Split by hand, so a Windows path reads the same when the rule is checked on another system.
        string name = windows ? program[(program.LastIndexOfAny(['\\', '/']) + 1)..].ToLowerInvariant() : program[(program.LastIndexOf('/') + 1)..];
        return BrowserNames(caller, system).Contains(name, StringComparer.Ordinal);
    }

    /// <summary>Returns the organization that signs a browser program on Windows, by its file name.</summary>
    internal static string? VendorOf(string fileName) => fileName.ToLowerInvariant() switch
    {
        "chrome.exe" => "Google LLC",
        "msedge.exe" => "Microsoft Corporation",
        "brave.exe" => "Brave Software, Inc.",
        "firefox.exe" => "Mozilla Corporation",
        _ => null,
    };

    /// <summary>Returns the parent process id from the text of /proc/&lt;pid&gt;/stat, whose second field (the name in
    /// parentheses) may itself hold spaces and parentheses.</summary>
    internal static int? ParentFromStat(string stat)
    {
        int close = stat.LastIndexOf(')');
        if (close < 0)
        {
            return null;
        }

        string[] rest = stat[(close + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return rest.Length >= 2 && int.TryParse(rest[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int parent) && parent > 1
            ? parent
            : null;
    }

    /// <summary>Returns whether a file carries a valid embedded Authenticode signature (no revocation lookup, nothing
    /// fetched) whose signer certificate names <paramref name="organization"/> as its O, and whether the file's own
    /// version resource, which the signature covers, names it <paramref name="originalName"/>. The second check keeps any
    /// other program of the same maker (dotnet.exe is Microsoft's too) from passing for the browser under its name.</summary>
    [SupportedOSPlatform("windows")]
    internal static bool IsSignedBy(string path, string organization, string originalName)
    {
        if (!VerifyEmbeddedSignature(path)
            || !string.Equals(System.Diagnostics.FileVersionInfo.GetVersionInfo(path).OriginalFilename, originalName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

#pragma warning disable SYSLIB0057 // reads the signer of a signed file; X509CertificateLoader has no equivalent
        using var signer = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
        return signer.SubjectName.EnumerateRelativeDistinguishedNames()
            .Any(rdn => rdn.GetSingleElementType().Value == "2.5.4.10" && rdn.GetSingleElementValue() == organization);
    }

    /// <summary>Returns the program of the parent process, looking past the cmd.exe that Chrome starts hosts through. A
    /// parent that started after its child is a reused process id, so it counts as unknown.</summary>
    [SupportedOSPlatform("windows")]
    private static string? WindowsParentProgram() =>
        ParentProgram(Environment.ProcessId, new ProcessTable(ParentId, ProgramAndStart), Path.Combine(Environment.SystemDirectory, "cmd.exe"));

    /// <summary>What the parent walk reads about a process: the id of its parent, and its program with its start time.
    /// The live table is Windows'; a test passes one of its own.</summary>
    internal sealed record ProcessTable(Func<int, int?> ParentId, Func<int, (string Program, long Started)?> ProgramAndStart);

    /// <summary>Walks up from <paramref name="self"/> at most two steps: the parent, or past one <paramref name="comspec"/>
    /// (Chrome's cmd.exe) its parent. Each step needs a parent that started no later than its child (a later one holds a
    /// reused id), and anything unreadable ends the walk with null, as does a second cmd.exe.</summary>
    internal static string? ParentProgram(int self, ProcessTable table, string comspec)
    {
        int child = self;
        for (int step = 0; step < 2; step++)
        {
            if (table.ParentId(child) is not { } parent || table.ProgramAndStart(parent) is not { } up
                || table.ProgramAndStart(child) is not { } own || up.Started > own.Started)
            {
                return null;
            }

            if (!string.Equals(up.Program, comspec, StringComparison.OrdinalIgnoreCase))
            {
                return up.Program;
            }

            child = parent;
        }

        return null;
    }

    [SupportedOSPlatform("windows")]
    internal static int? ParentId(int pid)
    {
        IntPtr process = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
        if (process == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var info = new ProcessBasicInformation();
            return NtQueryInformationProcess(process, 0, ref info, Marshal.SizeOf<ProcessBasicInformation>(), out _) == 0
                ? (int)info.InheritedFromUniqueProcessId.ToInt64()
                : null;
        }
        finally
        {
            CloseHandle(process);
        }
    }

    [SupportedOSPlatform("windows")]
    internal static (string Program, long Started)? ProgramAndStart(int pid)
    {
        IntPtr process = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
        if (process == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var path = new char[1024];
            uint size = (uint)path.Length;
            return QueryFullProcessImageNameW(process, 0, path, ref size) && GetProcessTimes(process, out long created, out _, out _, out _)
                ? (new string(path, 0, (int)size), created)
                : null;
        }
        finally
        {
            CloseHandle(process);
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool VerifyEmbeddedSignature(string path)
    {
        IntPtr fileInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(new WinTrustFileInfo { Size = (uint)Marshal.SizeOf<WinTrustFileInfo>(), FilePath = path }, fileInfo, false);
            var data = new WinTrustData
            {
                Size = (uint)Marshal.SizeOf<WinTrustData>(),
                UiChoice = 2,          // WTD_UI_NONE
                RevocationChecks = 0,  // WTD_REVOKE_NONE
                UnionChoice = 1,       // WTD_CHOICE_FILE
                File = fileInfo,
                ProviderFlags = 0x10 | 0x1000, // WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            Guid action = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
            return WinVerifyTrust(IntPtr.Zero, ref action, ref data) == 0;
        }
        finally
        {
            Marshal.DestroyStructure<WinTrustFileInfo>(fileInfo);
            Marshal.FreeHGlobal(fileInfo);
        }
    }

    private const uint ProcessQueryLimitedInformation = 0x1000;

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public IntPtr ExitStatus;
        public IntPtr PebBaseAddress;
        public IntPtr AffinityMask;
        public IntPtr BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string FilePath;
        public IntPtr FileHandle;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint Size;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr File;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr process, int informationClass, ref ProcessBasicInformation information, int length, out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, [Out] char[] exeName, ref uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(IntPtr process, out long creation, out long exit, out long kernel, out long user);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref WinTrustData data);

    [DllImport("libc")]
    private static extern int getppid();
}
