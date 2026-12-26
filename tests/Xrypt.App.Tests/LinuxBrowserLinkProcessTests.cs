using System.Diagnostics;
using System.Runtime.InteropServices;
using Xunit;

namespace Xrypt.App.Tests;

/// <summary>
/// Covers the Browser link's peer and parent checks on Linux with real processes and a real socket. The stand-in
/// program (tests/Xrypt.PeerStub) is "installed" in a folder of its own, installed a second time elsewhere, has its
/// program file replaced as an update does, and is started by copies of /bin/sh named like browsers.
/// </summary>
public sealed class LinuxBrowserLinkProcessTests : IDisposable
{
    private const string Program = "Xrypt.PeerStub";

    private readonly string _dir = Directory.CreateTempSubdirectory("xrtpeer_").FullName;
    private readonly string _data;
    private readonly List<Process> _started = [];

    public LinuxBrowserLinkProcessTests() => _data = Directory.CreateDirectory(Path.Combine(_dir, "d")).FullName;

    public void Dispose()
    {
        foreach (Process process in _started)
        {
            try
            {
                process.StandardInput.Close(); // ends a server
                if (!process.WaitForExit(10_000))
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch (Exception ex) when (ex is IOException or InvalidOperationException)
            {
                // it had already ended
            }

            process.Dispose();
        }

        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    // ------------------------------------------------------------------ the two ends of the channel

    // Each refusal below comes after the same server was seen to answer its own program, so a channel that answers no one
    // fails the test as much as one that answers everyone.

    [LinuxFact]
    public async Task TheProgramsOwnFileIsAcceptedAtBothEnds()
    {
        string app = Install("app");
        await Serve(app);
        Assert.Equal("answered", await Handoff(app)); // the program accepts its server, the server accepts it
        Assert.Equal("answered", await Intrude(app)); // the server alone accepts a caller from its own file
    }

    [LinuxFact]
    public async Task TheServerDoesNotAnswerACopyFromElsewhere()
    {
        string app = Install("app");
        string copy = Install("copy");
        await Serve(app);
        Assert.Equal("answered", await Intrude(app));
        Assert.Equal("closed", await Intrude(copy));
    }

    [LinuxFact]
    public async Task TheProgramRefusesAServerRunByACopyFromElsewhere()
    {
        string app = Install("app");
        string copy = Install("copy");
        await Serve(copy);
        Assert.Equal("answered", await Handoff(copy));
        Assert.Equal("refused", await Handoff(app));
    }

    [LinuxFact]
    public async Task TheServerDoesNotAnswerACallerWhoseFileWasReplacedSinceItStarted()
    {
        string app = Install("app");
        await Serve(app);
        Assert.Equal("answered", await Handoff(app));
        Process old = Start(app, "intrude", _data);
        Assert.Equal("started", await Word(old));

        Replace(app);
        await old.StandardInput.WriteLineAsync("go");

        Assert.Equal("closed", await Word(old));
        Assert.Equal("answered", await Intrude(app)); // the new file at that path is served, so the old one was refused
    }

    [LinuxFact]
    public async Task TheProgramRefusesAServerWhoseFileWasReplacedSinceItStarted()
    {
        string app = Install("app");
        await Serve(app);
        Assert.Equal("answered", await Handoff(app));

        Replace(app);

        Assert.Equal("replaced", await Handoff(app)); // and says why, so the user restarts Xrypt
    }

    // ------------------------------------------------------------------ the same under Enhanced Security

    [LinuxFact]
    public async Task UnderEnhancedSecurityBothEndsStillAcceptTheProgramsOwnFileAndNoOther()
    {
        string app = Install("app");
        string copy = Install("copy");
        await ServeClosed(app);
        Assert.Equal("answered", await Handoff(app));
        Assert.Equal("answered", await Intrude(app));
        Assert.Equal("closed", await Intrude(copy));
        Assert.Equal("refused", await Handoff(copy));

        Process old = Start(app, "intrude", _data);
        Assert.Equal("started", await Word(old));
        Replace(app);
        await old.StandardInput.WriteLineAsync("go");
        Assert.Equal("closed", await Word(old));
        Assert.Equal("replaced", await Handoff(app));
    }

    /// <summary>Why there is a relay: a closed program that answers itself is refused by its own second launch.</summary>
    [LinuxUserFact]
    public async Task AClosedProgramThatAnswersItselfIsNotRecognized()
    {
        string app = Install("app");
        Assert.Equal("ready", await Word(Start(app, "closed", _data)));
        Assert.Equal("refused", await Handoff(app));
    }

    [LinuxUserFact]
    public async Task UnderEnhancedSecurityOtherProgramsOfTheUserCannotReadTheProgram()
    {
        string app = Install("app");
        Process open = Start(app, "serve", _data);
        Assert.Equal("ready", await Word(open));
        Assert.True(CanOpenMemory(open.Id)); // this test started it, which the kernel lets read it under any ptrace_scope
        Assert.True(CanListDescriptors(open.Id));
        open.StandardInput.Close();
        await open.WaitForExitAsync();

        (Process closed, _) = await ServeClosed(app);
        Assert.False(CanOpenMemory(closed.Id));
        Assert.False(CanListDescriptors(closed.Id));
    }

    [LinuxFact]
    public async Task TheRelayServesOnlyAParentThatRunsFromItsOwnFile()
    {
        string app = Install("app");
        Process relay = Start(app, "relay", _data, "9"); // started by this test, another program
        await relay.WaitForExitAsync();
        Assert.Equal(3, relay.ExitCode);
    }

    /// <summary>A pipe between the two could be opened again by any program of the user, past the check of the callers.</summary>
    [LinuxFact]
    public async Task TheRelayTalksToTheProgramOverASocketThatNobodyElseCanOpen()
    {
        string app = Install("app");
        (_, int relay) = await ServeClosed(app);
        string number = File.ReadAllText($"/proc/{relay}/cmdline").TrimEnd('\0').Split('\0')[^1];
        string channel = $"/proc/{relay}/fd/{number}";
        Assert.StartsWith("socket:", File.ResolveLinkTarget(channel, returnFinalTarget: false)!.Name);
        Assert.ThrowsAny<IOException>(() => File.Open(channel, FileMode.Open, FileAccess.Write, FileShare.ReadWrite).Dispose());
    }

    [LinuxFact]
    public async Task TheRelayPassesOnTheLongestLink()
    {
        string app = Install("app");
        await ServeClosed(app);
        Assert.Equal("answered", await Word(Start(app, "handoff-longest", _data)));
    }

    [LinuxFact]
    public async Task TheRelayEndsWithTheProgramAndTheProgramNoticesWhenItEnds()
    {
        string app = Install("app");
        (Process first, int relay) = await ServeClosed(app);
        first.Kill();
        Assert.True(await Wait.UntilAsync(() => !Directory.Exists($"/proc/{relay}")), "the relay outlived the program");

        (Process second, relay) = await ServeClosed(app);
        Assert.Equal("answered", await Handoff(app)); // over the socket the killed relay left behind
        using (Process running = Process.GetProcessById(relay))
        {
            running.Kill();
        }

        Assert.Equal("stopped", await Word(second));
    }

    [LinuxFact]
    public async Task TheProgramStartsItselfAgainWithoutTheDiagnosticsPort()
    {
        string temp = Directory.CreateDirectory(Path.Combine(_dir, "t")).FullName; // where the runtime puts its sockets
        Process process = Start(Install("app"), start => (start.Environment["TMPDIR"], start.Environment["XRYPT_STUB"]) = (temp, "k\u00e9pt"),
            "reexec", "a b", "", "\u00e9");
        Assert.Equal($"first {process.Id}", await Word(process));
        Assert.Equal($"second {process.Id} a b||\u00e9 k\u00e9pt", await Word(process)); // same process, arguments and environment
        Assert.Empty(Directory.GetFiles(temp)); // neither a new port nor what the first start left
    }

    // ------------------------------------------------------------------ what gets into a program that closes itself

    /// <summary>What got into the first start through its diagnostics port can let every program trace the process, and the
    /// kernel keeps that for the start after it.</summary>
    [LinuxPtraceScopeFact]
    public Task StartingAgainTakesBackWhatTheFirstStartWasMadeToAllow() => NobodyElseGetsInto("exec");

    [LinuxPtraceScopeFact]
    public Task TheNewStartTakesBackWhatItWasGivenBeforeItRan() => NobodyElseGetsInto("start");

    private async Task NobodyElseGetsInto(string way)
    {
        Process process = Start(Install("app"), "let-in", way);
        Assert.Equal("first", await Word(process));
        Assert.Equal("open", await ReadByAnother(process.Id));
        await process.StandardInput.WriteLineAsync("go");
        Assert.Equal("second", await Word(process));
        Assert.Equal("refused", await ReadByAnother(process.Id));
    }

    /// <summary>The account that made a namespace may do everything in it, so the kernel's mark does not close a program in a
    /// rootless container to the programs outside.</summary>
    [LinuxNamespaceFact]
    public async Task InAContainerOfTheUserTheProgramDoesNotCallItselfClosed()
    {
        string app = Install("app");
        Process outside = Start(app, "closed-state");
        Assert.Equal("closed=True contained=False", await Word(outside));
        Assert.False(CanReadMemory(outside.Id));

        Process inside = Start("unshare", "--user", "--map-current-user", app, "closed-state");
        Assert.Equal("closed=False contained=True", await Word(inside));
        Assert.True(CanReadMemory(inside.Id));
    }

    /// <summary>Where /proc hides processes, nobody can tell whether a backend is closed and whether something traces it.</summary>
    [LinuxNamespaceFact]
    public async Task ABackendThatProcHidesIsToldFromOneThatIsOpen()
    {
        string app = Install("app");
        Assert.Equal("Closed", await Look("0"));
        Assert.Equal("Hidden", await Look("1"));
        Assert.Equal("Hidden", await Look("2"));

        Task<string> Look(string hidepid) => Word(Start("unshare", [.. LinuxNamespaceFactAttribute.Unshare, "sh", "-c",
            "mount -t proc -o \"hidepid=$1\" proc /proc && exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all \"$2\" hidden-backend",
            "sh", hidepid, app]));
    }

    // ------------------------------------------------------------------ the program that started the native host

    [LinuxFact]
    public async Task TheHostAcceptsAParentThatRunsABrowserNameAndNoOther()
    {
        string app = Install("app");
        Assert.Equal("chrome=False firefox=True replaced=False", await StartedBy(Browser("firefox"), app));
        Assert.Equal("chrome=True firefox=False replaced=False", await StartedBy(Browser("chromium"), app));
        Assert.Equal("chrome=False firefox=False replaced=False", await StartedBy(Browser("firefox-helper"), app));
    }

    [LinuxFact]
    public async Task TheHostRefusesABrowserWhoseFileWasReplacedSinceItStarted()
    {
        string app = Install("app");
        string browser = Browser("firefox");
        Process shell = Start(browser, "-c", "echo started; read go; \"$1\" parent; exit $?", "sh", app);
        Assert.Equal("started", await Word(shell));

        Replace(browser);
        await shell.StandardInput.WriteLineAsync("go");

        Assert.Equal("chrome=False firefox=False replaced=True", await Word(shell));
    }

    // ------------------------------------------------------------------ helpers

    /// <summary>Puts the stand-in program in a new folder: its own program file, and links to everything it loads.</summary>
    private string Install(string folder)
    {
        string built = AppContext.BaseDirectory;
        string to = Directory.CreateDirectory(Path.Combine(_dir, folder)).FullName;
        foreach (string file in Directory.GetFiles(built).Where(f => Path.GetFileName(f) != Program))
        {
            File.CreateSymbolicLink(Path.Combine(to, Path.GetFileName(file)), file);
        }

        string runtimes = Path.Combine(built, "runtimes");
        foreach (string file in Directory.Exists(runtimes) ? Directory.GetFiles(runtimes, "*", SearchOption.AllDirectories) : [])
        {
            string link = Path.Combine(to, Path.GetRelativePath(built, file));
            Directory.CreateDirectory(Path.GetDirectoryName(link)!);
            File.CreateSymbolicLink(link, file);
        }

        string program = Path.Combine(to, Program);
        File.Copy(Path.Combine(built, Program), program); // a copy keeps the execute permission
        return program;
    }

    /// <summary>Returns a copy of the shell under <paramref name="name"/>, which stands in for a browser of that name.</summary>
    private string Browser(string name)
    {
        string path = Path.Combine(Directory.CreateDirectory(Path.Combine(_dir, "browsers")).FullName, name);
        File.Copy("/bin/sh", path);
        return path;
    }

    /// <summary>Replaces a program file as an update does: the new file is written beside it and renamed over it.</summary>
    private static void Replace(string program)
    {
        string next = program + ".new";
        File.Copy(program, next);
        File.Move(next, program, overwrite: true);
    }

    private Process Start(string program, params string[] args) => Start(program, _ => { }, args);

    private Process Start(string program, Action<ProcessStartInfo> change, params string[] args)
    {
        var start = new ProcessStartInfo(program)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string arg in args)
        {
            start.ArgumentList.Add(arg);
        }

        // The installed copies run on the .NET these tests run on (<root>/shared/Microsoft.NETCore.App/<version>/).
        start.Environment["DOTNET_ROOT"] = Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "..", "..", ".."));
        start.Environment.Remove("DOTNET_ROOT_X64");
        start.Environment.Remove("DOTNET_ROOT_ARM64");
        change(start);
        Process process = Process.Start(start)!;
        _started.Add(process);
        return process;
    }

    /// <summary>Returns the next line a process writes, or what it left on standard error when it ended without one.</summary>
    private static async Task<string> Word(Process process)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        return await process.StandardOutput.ReadLineAsync(limit.Token)
               ?? "nothing: " + await process.StandardError.ReadToEndAsync(limit.Token);
    }

    private async Task Serve(string program) => Assert.Equal("ready", await Word(Start(program, "serve", _data)));

    /// <summary>Starts the program as it runs under Enhanced Security. Returns it and the process id of its relay.</summary>
    private async Task<(Process Program, int Relay)> ServeClosed(string program)
    {
        Process process = Start(program, "serve-closed", _data);
        Assert.Equal("ready", await Word(process));
        return (process, int.Parse(await Word(process), System.Globalization.CultureInfo.InvariantCulture));
    }

    /// <summary>Returns whether a program that did not start process <paramref name="pid"/> can open its memory.</summary>
    private Task<string> ReadByAnother(int pid) => Word(Start("/bin/sh", "-c",
        "if (: < \"/proc/$1/mem\") 2> /dev/null; then echo open; else echo refused; fi", "sh", pid.ToString(System.Globalization.CultureInfo.InvariantCulture)));

    private static bool CanOpenMemory(int pid) => Can(() => File.OpenRead($"/proc/{pid}/mem").Dispose());

    /// <summary>Returns whether the kernel lets this test read process <paramref name="pid"/> without its files below
    /// <c>/proc</c>, which belong to somebody else when the process is closed. It asks for a byte that is nowhere.</summary>
    private static bool CanReadMemory(int pid)
    {
        const int BadAddress = 14; // EFAULT comes after the question whether the caller may
        IntPtr here = Marshal.AllocHGlobal(1);
        try
        {
            return process_vm_readv(pid, new IoVec(here, 1), 1, new IoVec(8, 1), 1, 0) >= 0 || Marshal.GetLastPInvokeError() == BadAddress;
        }
        finally
        {
            Marshal.FreeHGlobal(here);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct IoVec(nint Start, nuint Length);

    [DllImport("libc", SetLastError = true)]
    private static extern nint process_vm_readv(int pid, in IoVec here, nuint hereCount, in IoVec there, nuint thereCount, nuint flags);

    private static bool CanListDescriptors(int pid) => Can(() => Directory.GetFileSystemEntries($"/proc/{pid}/fd"));

    private static bool Can(Action read)
    {
        try
        {
            read();
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return false;
        }
    }

    private Task<string> Handoff(string program) => Word(Start(program, "handoff", _data));

    private async Task<string> Intrude(string program)
    {
        Process process = Start(program, "intrude", _data);
        Assert.Equal("started", await Word(process));
        await process.StandardInput.WriteLineAsync("go");
        return await Word(process);
    }

    private Task<string> StartedBy(string browser, string program) => Word(Start(browser, "-c", "\"$1\" parent; exit $?", "sh", program));
}
