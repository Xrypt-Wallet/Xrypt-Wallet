using System.Diagnostics;
using System.Globalization;
using Xrypt.Engine.Provisioning;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Covers the Unix location check for a program the user brought: group write counts as harmless only
/// in a private group no other account belongs to and with no access list behind the group bits (OH3-01), a folder
/// on a network mount is refused (OH3-02), and a path with two leading slashes is an ordinary path there (V3-01).</summary>
public sealed class OH301LocationCheckTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrtoh301_").FullName;

    public void Dispose()
    {
        ReleaseVerifier.UnixGroupForTesting.Value = null;
        ReleaseVerifier.UnixGroupSharedForTesting.Value = null;
        ReleaseVerifier.UnixAccessListForTesting.Value = null;
        ReleaseVerifier.UnixNetworkForTesting.Value = null;
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private const UnixFileMode Rwx = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    /// <summary>Makes a folder only its owner and its group may write, holding a tool, with the folder's group
    /// standing in as this account's own private group.</summary>
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private (string Own, string Tool) GroupWritableFolder()
    {
        string own = Directory.CreateDirectory(Path.Combine(_dir, "own")).FullName;
        string tool = Path.Combine(own, "tool");
        File.WriteAllText(tool, "x");
        File.SetUnixFileMode(tool, Rwx);
        File.SetUnixFileMode(own, Rwx | UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute);
        string ownGroup = Rpc.SessionSweeper.EffectiveGid().ToString(CultureInfo.InvariantCulture) + ":" + Environment.UserName;
        ReleaseVerifier.UnixGroupForTesting.Value = path => path == own ? ownGroup : null;
        return (own, tool);
    }

    [Fact]
    public void GroupWriteIsRefusedWhenAnotherAccountIsInTheUsersOwnGroup()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        (string own, string tool) = GroupWritableFolder();
        ReleaseVerifier.UnixAccessListForTesting.Value = _ => false;

        ReleaseVerifier.UnixGroupSharedForTesting.Value = _ => false;
        Assert.Null(ReleaseVerifier.UnsafeLocationReason(tool));

        // /etc/group "alice:x:1000:bob", or an account whose primary group is alice's: bob can rewrite the tool.
        ReleaseVerifier.UnixGroupSharedForTesting.Value = _ => true;
        Assert.Contains(own, ReleaseVerifier.UnsafeLocationReason(tool));
    }

    [Fact]
    public void GroupWriteIsRefusedWhenAnAccessListStandsBehindTheGroupBits()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        (string own, string tool) = GroupWritableFolder();
        ReleaseVerifier.UnixGroupSharedForTesting.Value = _ => false;

        ReleaseVerifier.UnixAccessListForTesting.Value = _ => false;
        Assert.Null(ReleaseVerifier.UnsafeLocationReason(tool));

        // setfacl -m u:other:rwx shows only as group write (the mask).
        ReleaseVerifier.UnixAccessListForTesting.Value = path => path == own;
        Assert.Contains(own, ReleaseVerifier.UnsafeLocationReason(tool));

        // The same on the file itself, which the private-group rule also waved through.
        File.SetUnixFileMode(tool, Rwx | UnixFileMode.GroupWrite);
        ReleaseVerifier.UnixGroupForTesting.Value = path => path == own || path == tool
            ? Rpc.SessionSweeper.EffectiveGid().ToString(CultureInfo.InvariantCulture) + ":" + Environment.UserName
            : null;
        ReleaseVerifier.UnixAccessListForTesting.Value = path => path == tool;
        Assert.Contains("file", ReleaseVerifier.UnsafeLocationReason(tool));
    }

    /// <summary>Reads a real access list written by setfacl, where the system has it (Linux).</summary>
    [Fact]
    public void ARealAccessListIsSeen()
    {
        string? setfacl = new[] { "/usr/bin/setfacl", "/bin/setfacl" }.FirstOrDefault(File.Exists);
        if (!OperatingSystem.IsLinux() || setfacl is null)
        {
            return;
        }

        (string own, string tool) = GroupWritableFolder();
        ReleaseVerifier.UnixGroupSharedForTesting.Value = _ => false;
        Assert.Null(ReleaseVerifier.UnsafeLocationReason(tool));

        using (Process p = Process.Start(new ProcessStartInfo(setfacl, ["-m", "u:nobody:rwx", own]) { UseShellExecute = false })!)
        {
            p.WaitForExit(10000);
            if (p.ExitCode != 0)
            {
                return; // the file system keeps no access lists
            }
        }

        Assert.Contains(own, ReleaseVerifier.UnsafeLocationReason(tool));
    }

    [Fact]
    public void AFolderOnANetworkMountIsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string own = Directory.CreateDirectory(Path.Combine(_dir, "nfs")).FullName;
        File.SetUnixFileMode(own, Rwx);
        string tool = Path.Combine(own, "tool");
        File.WriteAllText(tool, "x");
        File.SetUnixFileMode(tool, Rwx);
        Assert.Null(ReleaseVerifier.UnsafeLocationReason(tool));

        ReleaseVerifier.UnixNetworkForTesting.Value = dir => dir == own;
        Assert.Contains("network share", ReleaseVerifier.UnsafeLocationReason(tool));

        // Reached through a link from a local folder, the mount is still found.
        string local = Directory.CreateDirectory(Path.Combine(_dir, "local")).FullName;
        File.SetUnixFileMode(local, Rwx);
        string link = Path.Combine(local, "bin");
        Directory.CreateSymbolicLink(link, own);
        Assert.Contains("network share", ReleaseVerifier.UnsafeLocationReason(Path.Combine(link, "tool")));
    }

    [Fact]
    public void TheRealMountLookupAcceptsALocalFolder()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        // The temporary folder of a test run is local, so the real lookup accepts it.
        string own = Directory.CreateDirectory(Path.Combine(_dir, "real")).FullName;
        File.SetUnixFileMode(own, Rwx);
        string tool = Path.Combine(own, "tool");
        File.WriteAllText(tool, "x");
        File.SetUnixFileMode(tool, Rwx);
        DriveInfo? mount = DriveInfo.GetDrives()
            .Where(d => d.Name == "/" || own.StartsWith(d.Name.TrimEnd('/') + "/", StringComparison.Ordinal))
            .MaxBy(d => d.Name.Length);
        Assert.NotNull(mount);
        Assert.Equal(mount.DriveType is DriveType.Network, ReleaseVerifier.UnsafeLocationReason(tool) is { } r && r.Contains("network", StringComparison.Ordinal));
    }

    [Fact]
    public void TwoLeadingSlashesAreAnOrdinaryPathOnUnix()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string own = Directory.CreateDirectory(Path.Combine(_dir, "slashes")).FullName;
        File.SetUnixFileMode(own, Rwx);
        string tool = Path.Combine(own, "tool");
        File.WriteAllText(tool, "x");
        File.SetUnixFileMode(tool, Rwx);

        Assert.Equal(ReleaseVerifier.UnsafeLocationReason(tool), ReleaseVerifier.UnsafeLocationReason("/" + tool));
        Assert.DoesNotContain("network", ReleaseVerifier.UnsafeLocationReason("/" + tool) ?? string.Empty, StringComparison.Ordinal);
    }
}
