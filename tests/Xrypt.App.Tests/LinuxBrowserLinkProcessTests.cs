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

    private Process Start(string program, params string[] args)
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
