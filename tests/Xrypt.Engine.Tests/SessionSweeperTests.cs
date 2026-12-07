using System.Diagnostics;
using Xrypt.Engine.Files;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that the startup sweep, which shreds what it finds in a shared temp folder, cannot be steered through
/// links or lookalike folders, and that shredding never follows a link out of its folder.</summary>
public class SessionSweeperTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrthygiene_").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private const int TextFileBusy = 26; // ETXTBSY, Linux and macOS

    /// <summary>Starts a freshly copied program. It cannot be executed while a process another test is starting still
    /// holds it open between fork and exec ("Text file busy"); the condition clears after a moment, as in
    /// SessionHardeningTests.</summary>
    private static Process StartRetryingBusy(string program, string argument)
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                return Process.Start(program, argument);
            }
            catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == TextFileBusy && attempt < 40)
            {
                Thread.Sleep(25);
            }
        }
    }

    [Fact]
    public void ShredDoesNotFollowLinkInsideFolder()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // creating a symlink needs a privilege on this system
        }

        string outside = Path.Combine(_dir, "precious.txt");
        File.WriteAllText(outside, "keep me");
        string session = Directory.CreateDirectory(Path.Combine(_dir, "session")).FullName;
        File.WriteAllText(Path.Combine(session, "own.txt"), "shred me");
        File.CreateSymbolicLink(Path.Combine(session, "link.txt"), outside);

        Assert.True(SecureDelete.Directory(session));
        Assert.Equal("keep me", File.ReadAllText(outside));
    }

    [Fact]
    public void ShredRemovesReadOnlyFile()
    {
        // Windows would refuse to open such a file for writing or delete it; on other systems the folder permissions decide.
        string file = Path.Combine(_dir, "readonly.keys");
        File.WriteAllText(file, "secret keys");
        File.SetAttributes(file, FileAttributes.ReadOnly);
        SecureDelete.File(file);
        Assert.False(File.Exists(file));
    }

    [Theory]
    [InlineData(false, "-c", "%u gnu")]
    [InlineData(true, "-f", "%u bsd")] // on macOS and FreeBSD, BSD stat takes its format after -f
    public void StatArgumentsMatchStatFlavor(bool bsd, string option, string format) =>
        Assert.Equal((option, format), SessionSweeper.StatArguments("%u gnu", "%u bsd", bsd));

    [Fact]
    public async Task UnreadableCacheZeroesKeys()
    {
        byte[]? keys = null;
        Task<byte[]> Read(string path, CancellationToken ct)
        {
            if (path.EndsWith(".keys", StringComparison.Ordinal))
            {
                keys = [1, 2, 3, 4, 5, 6, 7, 8];
                return Task.FromResult(keys);
            }

            throw new IOException("the cache is gone");
        }

        await Assert.ThrowsAsync<IOException>(() => MoneroWalletService.ReadWalletFilesAsync(_dir, "addr", Read, CancellationToken.None));
        Assert.NotNull(keys);
        Assert.All(keys!, b => Assert.Equal(0, b));
    }

    [Fact]
    public void SymlinkedSessionFolderIsRemovedAsLink()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string target = Directory.CreateDirectory(Path.Combine(_dir, "target")).FullName;
        File.WriteAllText(Path.Combine(target, "file.txt"), "keep me");
        string link = Path.Combine(_dir, "xrypt_link");
        Directory.CreateSymbolicLink(link, target);

        Assert.False(SessionSweeper.IsSafeSessionDir(link));
        SecureDelete.Directory(link);
        Assert.False(Directory.Exists(link));
        Assert.Equal("keep me", File.ReadAllText(Path.Combine(target, "file.txt")));
    }

    [Fact]
    public void SharedPermissionFolderIsNotSafe()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string own = Directory.CreateDirectory(Path.Combine(_dir, "xrypt_own")).FullName;
        File.SetUnixFileMode(own, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        Assert.True(SessionSweeper.IsSafeSessionDir(own));

        File.SetUnixFileMode(own, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.OtherWrite);
        Assert.False(SessionSweeper.IsSafeSessionDir(own));
    }

    [Fact]
    public void RunningOwnerMarksSessionAlive()
    {
        string session = Directory.CreateDirectory(Path.Combine(_dir, "xrypt_pid")).FullName;
        File.WriteAllText(Path.Combine(session, SessionSweeper.PidFileName), $"app={Environment.ProcessId} child=1\n");
        Assert.Equal(SessionSweeper.SessionState.OwnerAlive, SessionSweeper.Inspect(session));

        File.WriteAllText(Path.Combine(session, SessionSweeper.PidFileName), "garbage");
        Assert.Equal(SessionSweeper.SessionState.Unknown, SessionSweeper.Inspect(session));
    }

    /// <summary>Checks that the recorded child start time tells the child from a process that reused its PID within a
    /// tolerance. On Linux each process derives start times from its own reading of the boot time, so two readings
    /// differ slightly, and an exact comparison would never end a wallet-rpc left behind by a crash.</summary>
    [Fact]
    public void OrphanWalletRpcEndsWithinStartTolerance()
    {
        if (!OperatingSystem.IsLinux() || !File.Exists("/bin/sleep"))
        {
            return; // Linux names a process after its file, so a copy of sleep stands in for wallet-rpc
        }

        string standIn = Path.Combine(_dir, "monero-wallet-rpc");
        File.Copy("/bin/sleep", standIn);
        File.SetUnixFileMode(standIn, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        using Process child = StartRetryingBusy(standIn, "60");
        try
        {
            long start = child.StartTime.ToUniversalTime().Ticks;
            string session = Directory.CreateDirectory(Path.Combine(_dir, "xrypt_orphan")).FullName;
            string record = Path.Combine(session, SessionSweeper.PidFileName);

            // No process holds the program PID (it crashed). A start time an hour off is another process and is left alone.
            File.WriteAllText(record, $"app={int.MaxValue} child={child.Id} start={start + TimeSpan.TicksPerHour}\n");
            Assert.Equal(SessionSweeper.SessionState.Orphaned, SessionSweeper.Inspect(session));
            Assert.False(child.WaitForExit(500));

            // A start time one second off, as a later run may read it after a clock step, is the child and is ended.
            File.WriteAllText(record, $"app={int.MaxValue} child={child.Id} start={start + TimeSpan.TicksPerSecond}\n");
            Assert.Equal(SessionSweeper.SessionState.Orphaned, SessionSweeper.Inspect(session));
            Assert.True(child.WaitForExit(10_000));
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill();
                child.WaitForExit(5000);
            }
        }
    }

    /// <summary>Checks that the setpriv probe gives up on a setpriv that never exits, so it cannot hold up the first wallet
    /// start, while a working setpriv still passes.</summary>
    [Fact]
    public void HangingSetprivTimesOut()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        const UnixFileMode Runnable = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        string hangs = Path.Combine(_dir, "setpriv-hangs");
        File.WriteAllText(hangs, "#!/bin/sh\nsleep 30\n");
        File.SetUnixFileMode(hangs, Runnable);
        string works = Path.Combine(_dir, "setpriv-works");
        File.WriteAllText(works, "#!/bin/sh\necho 'setpriv from util-linux 2.39'\n");
        File.SetUnixFileMode(works, Runnable);

        var watch = Stopwatch.StartNew();
        Assert.False(SessionSweeper.SetprivWorks(hangs, timeoutMs: 1000));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(15), $"took {watch.Elapsed}");
        Assert.True(SessionSweeper.SetprivWorks(works, timeoutMs: 5000));
    }

    [Theory]
    [InlineData("Monero 'Fluorine Fermi' (v0.18.4.3-release)", "0.18.4.3")]
    [InlineData("Monero 'Oxygen Orion' (v0.17.3.2-release)", "0.17.3.2")]
    public void TryParseVersionReadsVersionLine(string line, string expected) =>
        Assert.Equal(Version.Parse(expected), MoneroDiagnostics.TryParseVersion(line));

    [Fact]
    public void TryParseVersionReturnsNullForGarbage() =>
        Assert.Null(MoneroDiagnostics.TryParseVersion("custom build"));

    [Fact]
    public void ModifiedInstalledBinaryIsRejected()
    {
        WalletRpcInstaller.RegisterManagedRoot(_dir); // treated as the installer folder
        string bin = Path.Combine(_dir, "monero-wallet-rpc");
        File.WriteAllText(bin, "genuine");
        string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(bin)));
        File.WriteAllText(Path.Combine(_dir, "install.json"), $"{{\"binarySha256\":\"{hash.ToLowerInvariant()}\"}}");
        WalletRpcInstaller.EnsureMatchesManifest(bin); // does not throw

        File.WriteAllText(bin, "tampered");
        Assert.Throws<InvalidOperationException>(() => WalletRpcInstaller.EnsureMatchesManifest(bin));
    }

    [Fact]
    public void ManifestMarksBinaryAsInstallerManaged()
    {
        string bin = Path.Combine(_dir, "monero-wallet-rpc");
        File.WriteAllText(bin, "mine");
        Assert.False(WalletRpcInstaller.IsInstallerManaged(bin));

        File.WriteAllText(Path.Combine(_dir, "install.json"), "{}");
        Assert.False(WalletRpcInstaller.IsInstallerManaged(bin)); // outside every folder the installer writes to

        WalletRpcInstaller.RegisterManagedRoot(_dir);
        Assert.True(WalletRpcInstaller.IsInstallerManaged(bin));
    }

    [Fact]
    public void BinaryWithoutManifestPasses()
    {
        string bin = Path.Combine(_dir, "monero-wallet-rpc");
        File.WriteAllText(bin, "mine");
        WalletRpcInstaller.EnsureMatchesManifest(bin);
    }
}
