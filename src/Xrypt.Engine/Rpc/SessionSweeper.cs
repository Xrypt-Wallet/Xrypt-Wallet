using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using Xrypt.Engine.Files;

namespace Xrypt.Engine.Rpc;

/// <summary>
/// Guards the session folders (xrypt_*) that monero-wallet-rpc works in: where they are created, whether a folder
/// found at startup really belongs to this account, and whether the session that created it is still running. The
/// startup sweep shreds what it accepts, so another local user must not be able to steer it by planting a link or a
/// lookalike folder in a shared directory such as /tmp.
/// </summary>
internal static class SessionSweeper
{
    /// <summary>The name of the file in each session folder that records the program and child PIDs and their start times.</summary>
    internal const string PidFileName = "session.pid";

    /// <summary>Returns the PID file text. The program PID and start time let a still-running host built on this
    /// library be recognized even though its process name differs, and the child PID and start time keep a PID the
    /// system has since reused from being mistaken for the child. On Linux the kernel's own start marks follow
    /// (<see cref="KernelStart"/>), which decide when they are there.</summary>
    internal static string PidFileContents(int appPid, Process child)
    {
        string kernel = KernelStart(Environment.ProcessId) is { } app && KernelStart(child.Id) is { } backend
            ? $" appkernel={app} childkernel={backend}"
            : string.Empty;
        return string.Create(CultureInfo.InvariantCulture, $"app={appPid} appstart={OwnStartSeconds} child={child.Id} start={StartTicks(child)}{kernel}\n");
    }

    /// <summary>Returns on Linux when process <paramref name="pid"/> started, as the kernel counts it: the id of this boot
    /// and the clock ticks since it. .NET works out a start time from the wall clock, so after the clock is set a second
    /// process reads another one, and a running program would look like one that is gone. Null on other systems and when it
    /// cannot be read.</summary>
    internal static string? KernelStart(int pid)
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        try
        {
            string stat = File.ReadAllText($"/proc/{pid}/stat");
            string[] fields = stat[(stat.LastIndexOf(')') + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries); // from the third field on
            string boot = File.ReadAllText("/proc/sys/kernel/random/boot_id").Trim();
            return fields.Length > 19 && boot.Length > 0 ? $"{boot}/{fields[19]}" : null; // starttime is field 22
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Gets the start time of this process in Unix seconds, or 0 when it cannot be read.</summary>
    internal static long OwnStartSeconds => OwnStart.Value;

    private static readonly Lazy<long> OwnStart = new(() => StartSecondsOf(Process.GetCurrentProcess()));

    private static long StartTicks(Process process)
    {
        try
        {
            return process.StartTime.ToUniversalTime().Ticks;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            return 0;
        }
    }

    private static long StartSecondsOf(Process process)
    {
        try
        {
            return new DateTimeOffset(process.StartTime.ToUniversalTime()).ToUnixTimeSeconds();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            return 0;
        }
    }

    private const UnixFileMode GroupOtherAny =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    private static readonly string[] StatPaths = ["/usr/bin/stat", "/bin/stat"];
    private static readonly string[] SetprivPaths = ["/usr/bin/setpriv", "/bin/setpriv"];
    private static readonly string[] SetprivProbeArgs = ["--pdeathsig", "SIGKILL", "--", "{self}", "--version"];

    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint GetEuid();

    /// <summary>
    /// Creates <paramref name="name"/> under <paramref name="root"/> on Windows with an access list that admits only
    /// this user and SYSTEM and inherits nothing, applied in the same call that creates the folder, and then confirms
    /// the result.
    /// </summary>
    /// <exception cref="IOException">Thrown when the folder already exists or is not private after creation.</exception>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static string CreateOwnerOnlyFolder(string root, string name)
    {
        using var currentIdentity = System.Security.Principal.WindowsIdentity.GetCurrent();
        var account = currentIdentity.User
                 ?? throw new IOException("The current account could not be identified, so no private folder is available for the wallet files.");
        var system = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
        var security = new System.Security.AccessControl.DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (System.Security.Principal.SecurityIdentifier grantee in new[] { account, system })
        {
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                grantee,
                System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                System.Security.AccessControl.PropagationFlags.None,
                System.Security.AccessControl.AccessControlType.Allow));
        }

        string folder = Path.Combine(root, name);
        if (Directory.Exists(folder) || File.Exists(folder))
        {
            throw new IOException("A session folder by that name already exists.");
        }

        new DirectoryInfo(folder).Create(security);
        if (!Provisioning.ReleaseVerifier.IsPrivateWindowsFolder(folder))
        {
            try { Directory.Delete(folder, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* the folder is empty and the next sweep removes it */ }
            throw new IOException("The wallet session folder could not be restricted to this account.");
        }

        return folder;
    }

    /// <summary>
    /// Returns the folder that session directories are created in. On Linux this is the per-user runtime directory
    /// ($XDG_RUNTIME_DIR, usually /run/user/&lt;uid&gt;, which is private and memory-backed) when it is usable, and
    /// the shared temp folder otherwise.
    /// </summary>
    internal static string SessionRoot()
    {
        if (OperatingSystem.IsLinux())
        {
            string? runtime = Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR");
            if (!string.IsNullOrWhiteSpace(runtime) && Path.IsPathFullyQualified(runtime) && IsPrivateOwnDirectory(runtime))
            {
                return runtime;
            }
        }

        return Path.GetTempPath();
    }

    /// <summary>Returns every folder that may hold a session directory: the current root and, when different, the temp folder.</summary>
    internal static IReadOnlyList<string> SweepRoots()
    {
        var roots = new List<string> { SessionRoot() };
        string temp = Path.GetTempPath();
        if (!roots.Contains(temp, StringComparer.Ordinal))
        {
            roots.Add(temp);
        }

        return roots;
    }

    /// <summary>
    /// Returns true for a session directory the sweep may touch: a real directory (no symlink or reparse point)
    /// that on Windows no other account can modify and on Unix is owned by this user with no group or other access.
    /// The check fails closed, so anything that cannot be confirmed returns false.
    /// </summary>
    internal static bool IsSafeSessionDir(string dir)
    {
        try
        {
            var info = new DirectoryInfo(dir);
            if (!info.Exists || Files.SecureDelete.IsLink(info))
            {
                return false;
            }

            // On Windows the folder has to belong to this user (or an administrator) with no other account able to
            // change its contents; on Unix it has to be owned by this user and closed to group and others. In a
            // shared temp folder anyone could plant a lookalike, and the sweep shreds whatever it accepts.
            return OperatingSystem.IsWindows() ? Provisioning.ReleaseVerifier.IsPrivateWindowsFolder(dir) : IsPrivateOwnDirectory(dir);
        }
        catch
        {
            return false;
        }
    }

    private static bool IsPrivateOwnDirectory(string dir)
    {
        try
        {
            if (OperatingSystem.IsWindows() || Files.SecureDelete.IsLink(new DirectoryInfo(dir)))
            {
                return false;
            }

            return (File.GetUnixFileMode(dir) & GroupOtherAny) == 0 && OwnerUid(dir) == GetEuid();
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Returns the owner uid of a path through the system stat(1), which avoids depending on a struct layout
    /// that varies across libc and architecture combinations, or null when it cannot be determined.</summary>
    internal static uint? OwnerUidOf(string path) => OwnerUid(path);

    /// <summary>Returns the effective user id of this account (Unix).</summary>
    internal static uint EffectiveUid() => GetEuid();

    /// <summary>Returns the effective group id of this account (Unix).</summary>
    internal static uint EffectiveGid() => GetEgid();

    [DllImport("libc", EntryPoint = "getegid")]
    private static extern uint GetEgid();

    /// <summary>Gets whether the system stat(1) is the BSD one (macOS, FreeBSD), which takes its format after <c>-f</c>.</summary>
    private static bool IsBsdStat => OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD();

    /// <summary>Returns the stat(1) option and format, <c>-c</c> for GNU or <c>-f</c> for BSD.</summary>
    internal static (string Option, string Format) StatArguments(string gnuFormat, string bsdFormat, bool bsd) =>
        bsd ? ("-f", bsdFormat) : ("-c", gnuFormat);

    private static uint? OwnerUid(string path) =>
        Stat("%u", "%u", path) is { } output && uint.TryParse(output, NumberStyles.None, CultureInfo.InvariantCulture, out uint uid)
            ? uid
            : null;

    /// <summary>Returns the trimmed stat(1) output for <paramref name="path"/> itself, without following a link. Linux
    /// gets <paramref name="gnuFormat"/> with <c>-c</c>; macOS and FreeBSD get <paramref name="bsdFormat"/> with
    /// <c>-f</c>, since BSD stat does not know <c>-c</c>. Returns null when stat is missing or fails.</summary>
    internal static string? Stat(string gnuFormat, string bsdFormat, string path)
    {
        string? stat = StatPaths.FirstOrDefault(File.Exists);
        if (stat is null)
        {
            return null;
        }

        var psi = new ProcessStartInfo
        {
            FileName = stat,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        (string option, string format) = StatArguments(gnuFormat, bsdFormat, IsBsdStat);
        psi.ArgumentList.Add(option);
        psi.ArgumentList.Add(format);
        psi.ArgumentList.Add("--");
        psi.ArgumentList.Add(path);

        using Process? statProcess = Process.Start(psi);
        if (statProcess is null)
        {
            return null;
        }

        // Both streams drain while the process runs, so the timed wait is the only limit and a hung stat is killed.
        Task<string> output = statProcess.StandardOutput.ReadToEndAsync();
        Task<string> error = statProcess.StandardError.ReadToEndAsync();
        if (!statProcess.WaitForExit(5000))
        {
            try
            {
                statProcess.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
                // the process exited by itself in the meantime
            }

            return null;
        }

        Task.WaitAll(output, error);
        return statProcess.ExitCode == 0 ? output.Result.Trim() : null;
    }

    /// <summary>The state of a session as the PIDs recorded in its folder describe it.</summary>
    internal enum SessionState
    {
        /// <summary>The record is missing or unusable, so the caller relies on the age guard.</summary>
        Unknown,

        /// <summary>The program that created the folder is still running (another instance), so the folder is left alone.</summary>
        OwnerAlive,

        /// <summary>The program has exited (an orphan from a crash), though its child may still run.</summary>
        Orphaned,
    }

    /// <summary>
    /// Reads <see cref="PidFileName"/>. When the owning program has exited but wallet-rpc still runs (a killed parent
    /// on a platform without a job object), the child is killed first so that its open wallet does not outlive the
    /// program and the folder can be shredded.
    /// </summary>
    internal static SessionState Inspect(string dir)
    {
        int appPid, childPid;
        long startTicks, appStart;
        string appKernel, childKernel;
        try
        {
            string[] parts = RestrictedFiles.ReadBoundedText(Path.Combine(dir, PidFileName), 4096).Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            appPid = ParsePid(parts, "app=");
            childPid = ParsePid(parts, "child=");
            startTicks = ParseNumber(parts, "start=");
            appStart = ParseNumber(parts, "appstart=");
            appKernel = ParseText(parts, "appkernel=");
            childKernel = ParseText(parts, "childkernel=");
        }
        catch
        {
            return SessionState.Unknown;
        }

        if (appPid <= 0 || childPid <= 0)
        {
            return SessionState.Unknown;
        }

        // Another host on this computer (a test run, another tool built on this library, a copy in a second user
        // session) has its own process name, so the owner is identified by the start time recorded as appstart rather
        // than by name. A record without appstart is matched by process name instead.
        if (appPid == Environment.ProcessId
            || (appKernel.Length > 0 && OperatingSystem.IsLinux() ? IsRunningSince(appPid, appKernel)
                : appStart > 0 ? IsRunningSince(appPid, appStart)
                : IsRunning(appPid, Process.GetCurrentProcess().ProcessName)))
        {
            return SessionState.OwnerAlive;
        }

        KillIfWalletRpc(childPid, startTicks, childKernel);
        return SessionState.Orphaned;
    }

    private static int ParsePid(string[] parts, string prefix)
    {
        string? field = parts.FirstOrDefault(p => p.StartsWith(prefix, StringComparison.Ordinal));
        return field is not null && int.TryParse(field[prefix.Length..], NumberStyles.None, CultureInfo.InvariantCulture, out int pid) ? pid : 0;
    }

    private static string ParseText(string[] parts, string prefix) =>
        parts.FirstOrDefault(p => p.StartsWith(prefix, StringComparison.Ordinal))?[prefix.Length..] ?? string.Empty;

    private static long ParseNumber(string[] parts, string prefix)
    {
        string? field = parts.FirstOrDefault(p => p.StartsWith(prefix, StringComparison.Ordinal));
        return field is not null && long.TryParse(field[prefix.Length..], NumberStyles.None, CultureInfo.InvariantCulture, out long value) ? value : 0;
    }

    /// <summary>The largest difference allowed between two readings of the same process start time (see <see cref="KillIfWalletRpc"/>).</summary>
    private const long StartToleranceSeconds = 2;

    /// <summary>Returns true when process <paramref name="pid"/> exists and started at the recorded time; a reused PID
    /// starts later. When the process cannot be inspected it is treated as running, because the sweep does not kill or
    /// shred on a guess.</summary>
    internal static bool IsRunningSince(int pid, long startSeconds)
    {
        try
        {
            using Process process = Process.GetProcessById(pid);
            if (process.HasExited)
            {
                return false;
            }

            long actual = StartSecondsOf(process);
            return actual == 0 || Math.Abs(actual - startSeconds) <= StartToleranceSeconds;
        }
        catch (ArgumentException)
        {
            return false; // no such process
        }
        catch
        {
            return true;
        }
    }

    /// <summary>Works like <see cref="IsRunningSince(int, long)"/> with the kernel's start mark (<see cref="KernelStart"/>),
    /// which has to be the same one.</summary>
    internal static bool IsRunningSince(int pid, string kernelStart)
    {
        try
        {
            using Process process = Process.GetProcessById(pid);
            return !process.HasExited && (KernelStart(pid) is not { } actual || actual == kernelStart);
        }
        catch (ArgumentException)
        {
            return false; // no such process
        }
        catch
        {
            return true;
        }
    }

    /// <summary>Returns true when the process exists and still has the expected name, which a reused PID usually does not.</summary>
    private static bool IsRunning(int pid, string expectedName)
    {
        try
        {
            using Process process = Process.GetProcessById(pid);
            return !process.HasExited && string.Equals(process.ProcessName, expectedName, StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }

    private static void KillIfWalletRpc(int pid, long recordedStartTicks, string kernelStart)
    {
        try
        {
            using Process process = Process.GetProcessById(pid);
            // Linux truncates process names to 15 characters ("monero-wallet-r"), so the stable prefix is compared.
            // With a recorded start time, only a process that started at that moment qualifies, because PIDs are
            // reused and the user's own monero-wallet-gui must not be killed for inheriting a dead child's PID. A
            // record without a start time is judged by name alone. A backend started closed runs from memory, and its name
            // is then the number of a descriptor (ClosedBackend), which counts only with a start time. Linux derives the start time from a boot time each
            // process computes from the clock, so a later reading can differ slightly and is allowed the same
            // two-second tolerance as the program's own start time, unless the kernel's start mark was recorded.
            bool isSameProcess = kernelStart.Length > 0 && OperatingSystem.IsLinux()
                ? KernelStart(pid) == kernelStart
                : recordedStartTicks == 0
                  || Math.Abs(StartTicks(process) - recordedStartTicks) <= TimeSpan.TicksPerSecond * StartToleranceSeconds;
            bool isBackend = process.ProcessName.StartsWith("monero-wallet", StringComparison.OrdinalIgnoreCase)
                             || (OperatingSystem.IsLinux() && recordedStartTicks != 0 && process.ProcessName.All(char.IsAsciiDigit));
            if (!process.HasExited && isSameProcess && isBackend)
            {
                process.Kill();
                process.WaitForExit(5000);
            }
        }
        catch
        {
            // the process is gone already, or it is not this account's to kill
        }
    }

    private static readonly Lazy<string?> Setpriv = new(ProbeSetpriv);

    /// <summary>Gets the absolute path of a working util-linux <c>setpriv</c> on Linux, or null. With
    /// <c>--pdeathsig SIGKILL</c> it lets the kernel kill wallet-rpc whenever the program dies.</summary>
    internal static string? SetprivPath => Setpriv.Value;

    private static string? ProbeSetpriv() =>
        OperatingSystem.IsLinux() && SetprivPaths.FirstOrDefault(File.Exists) is { } path && SetprivWorks(path, timeoutMs: 5000)
            ? path
            : null;

    /// <summary>Returns true when the setpriv at <paramref name="path"/> runs a program under the death signal and exits
    /// within <paramref name="timeoutMs"/>. Both streams drain while it runs, so the timed wait is the only limit; the
    /// first wallet-rpc or tor launch calls this and must not hang on a setpriv that never exits, which is killed.</summary>
    internal static bool SetprivWorks(string path, int timeoutMs)
    {
        try
        {
            var psi = new ProcessStartInfo { FileName = path, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
            foreach (string argument in SetprivProbeArgs)
            {
                psi.ArgumentList.Add(argument == "{self}" ? path : argument);
            }

            using Process? probe = Process.Start(psi);
            if (probe is null)
            {
                return false;
            }

            Task<string> output = probe.StandardOutput.ReadToEndAsync();
            Task<string> error = probe.StandardError.ReadToEndAsync();
            if (!probe.WaitForExit(timeoutMs))
            {
                try
                {
                    probe.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                    // the process exited by itself in the meantime
                }

                return false;
            }

            Task.WaitAll(output, error);
            return probe.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Starts <paramref name="psi"/>. On Linux with a working <c>setpriv</c>, the child runs as
    /// <c>setpriv --pdeathsig SIGKILL -- &lt;binary&gt; ...</c> from a dedicated thread that stays alive until the
    /// returned handle is set, so the kernel kills the child however this process ends. Without <c>setpriv</c>, or on
    /// other platforms, the child starts directly. <paramref name="copies"/> holds the copy of setpriv to run instead of
    /// the system's own, and the files the child inherits (<see cref="ClosedBackend"/>).
    /// </summary>
    internal static async Task<(Process Process, ManualResetEventSlim? ParentThreadRelease)> StartWithParentDeathSignalAsync(
        ProcessStartInfo psi, string threadName, string failureSubject, ClosedBackend.Copies? copies = null)
    {
        Process Start() => (OperatingSystem.IsLinux() && copies is not null ? StartWith(psi, copies.Inherited) : Process.Start(psi))
                           ?? throw new InvalidOperationException($"{failureSubject} did not start.");

        if (((OperatingSystem.IsLinux() ? copies?.Setpriv : null) ?? SetprivPath) is not { } setpriv)
        {
            return (Start(), null);
        }

        string binary = psi.FileName;
        psi.FileName = setpriv;
        psi.ArgumentList.Insert(0, binary);
        psi.ArgumentList.Insert(0, "--");
        psi.ArgumentList.Insert(0, "SIGKILL");
        psi.ArgumentList.Insert(0, "--pdeathsig");

        var started = new TaskCompletionSource<Process>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new ManualResetEventSlim(false);
        var parent = new Thread(() =>
        {
            try
            {
                started.SetResult(Start());
            }
            catch (Exception ex)
            {
                started.SetException(ex);
                return;
            }

            release.Wait(); // the forking thread anchors the death signal, so it must stay alive
        })
        {
            IsBackground = true,
            Name = threadName,
        };
        parent.Start();
        try
        {
            return (await started.Task.ConfigureAwait(false), release);
        }
        catch
        {
            release.Set();
            throw;
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    private static Process? StartWith(ProcessStartInfo psi, IReadOnlyList<Memory.SealedFile> inherited)
    {
        try
        {
            foreach (Memory.SealedFile file in inherited)
            {
                file.SetInherited(true);
            }

            return Process.Start(psi); // returns after the exec
        }
        finally
        {
            foreach (Memory.SealedFile file in inherited)
            {
                file.SetInherited(false);
            }
        }
    }
}
