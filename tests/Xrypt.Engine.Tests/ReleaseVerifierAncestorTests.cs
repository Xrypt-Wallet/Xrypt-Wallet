using System.Diagnostics;
using System.Runtime.Versioning;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Covers the Unix rule that the owner of every folder above a program counts, not only the folder holding it,
/// since an account owning a higher folder can rename it away and put its own in place.</summary>
public sealed class ReleaseVerifierAncestorTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrtanc_").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private static void Chown(string path, uint uid, bool linkItself = false)
    {
        string[] args = linkItself ? ["-h", uid.ToString(), path] : [uid.ToString(), path];
        using Process p = Process.Start(new ProcessStartInfo("chown", args) { UseShellExecute = false })!;
        p.WaitForExit();
        Assert.Equal(0, p.ExitCode);
    }

    [Fact]
    public void AHigherFolderOwnedByAnotherAccountIsRefusedEvenIfClosed()
    {
        // Giving a folder to another account needs root, which the test bench provides.
        if (OperatingSystem.IsWindows() || SessionSweeper.EffectiveUid() != 0)
        {
            return;
        }

        string upper = Directory.CreateDirectory(Path.Combine(_dir, "upper")).FullName;
        string holder = Directory.CreateDirectory(Path.Combine(upper, "holder")).FullName;
        string tool = Path.Combine(holder, "tool");
        File.WriteAllText(tool, "x");
        foreach (string d in new[] { upper, holder })
        {
            File.SetUnixFileMode(d, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        Assert.Null(ReleaseVerifier.UnsafeLocationReason(tool));

        Chown(upper, 54321);
        string? reason = ReleaseVerifier.UnsafeLocationReason(tool);
        Assert.NotNull(reason);
        Assert.Contains(upper, reason);
    }

    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode Everyone = (UnixFileMode)0b111_111_111;

    /// <summary>Checks that for a folder that is a link, the folders above the link target decide who can swap it,
    /// so a writable folder above the target is caught even though the typed path does not pass through it.</summary>
    [Fact]
    public void ASymlinkDirectoryWhoseTargetHasAnUnsafeParentIsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // a Unix modes test; the Windows walk has its own test below
        }

        string safe = Directory.CreateDirectory(Path.Combine(_dir, "safe")).FullName;
        string parent = Directory.CreateDirectory(Path.Combine(_dir, "outside", "parent")).FullName;
        string leaf = Directory.CreateDirectory(Path.Combine(parent, "leaf")).FullName;
        File.SetUnixFileMode(safe, OwnerOnly);
        File.SetUnixFileMode(leaf, OwnerOnly);
        File.SetUnixFileMode(parent, Everyone); // not sticky, so anyone can rename leaf away and put their own folder there
        string bin = Path.Combine(safe, "bin");
        Directory.CreateSymbolicLink(bin, leaf);
        string tool = Path.Combine(bin, "tool");
        File.WriteAllText(tool, "x");
        File.SetUnixFileMode(tool, OwnerOnly);

        string? reason = ReleaseVerifier.UnsafeLocationReason(tool);
        Assert.NotNull(reason);
        Assert.Contains(parent, reason);

        // The same chain closed to others still passes, like a link into /usr or a home folder on another disk.
        File.SetUnixFileMode(parent, OwnerOnly);
        Assert.Null(ReleaseVerifier.UnsafeLocationReason(tool));

        // A link on the way to the target counts too: outside/via -> parent and bin -> outside/via/leaf.
        string outside = Path.Combine(_dir, "outside");
        string via = Path.Combine(outside, "via");
        Directory.CreateSymbolicLink(via, parent);
        Directory.Delete(bin);
        Directory.CreateSymbolicLink(bin, Path.Combine(via, "leaf"));
        Assert.Null(ReleaseVerifier.UnsafeLocationReason(tool));
        File.SetUnixFileMode(outside, Everyone); // the folder that holds the second link
        Assert.Contains(outside, ReleaseVerifier.UnsafeLocationReason(tool));
    }

    [Fact]
    public void ASymlinkToAFileInAFolderOthersCanWriteIsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string safe = Directory.CreateDirectory(Path.Combine(_dir, "safe")).FullName;
        string open = Directory.CreateDirectory(Path.Combine(_dir, "open")).FullName;
        File.SetUnixFileMode(safe, OwnerOnly);
        string real = Path.Combine(open, "tool");
        File.WriteAllText(real, "x");
        File.SetUnixFileMode(real, OwnerOnly);
        string link = Path.Combine(safe, "tool");
        File.CreateSymbolicLink(link, real);
        Assert.Null(ReleaseVerifier.UnsafeLocationReason(link));

        File.SetUnixFileMode(open, Everyone);
        Assert.Contains(open, ReleaseVerifier.UnsafeLocationReason(link));
    }

    /// <summary>The ".." of a link leaves the folder the link really lies in. Below a linked folder that is another place
    /// than the text of the path gives, and a harmless file there must not stand in for the one that runs.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ARelativeLinkBelowALinkedFolderIsCheckedWhereItLeads(bool decoy)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string bin = Private("real", "bin");
        string shared = Private("real", "shared");
        string home = Private("home");
        Private("home", "shared");
        string real = Path.Combine(shared, "tool");
        File.WriteAllText(real, "x");
        File.SetUnixFileMode(real, OwnerOnly);
        if (decoy)
        {
            string other = Path.Combine(home, "shared", "tool");
            File.WriteAllText(other, "x");
            File.SetUnixFileMode(other, OwnerOnly);
        }

        File.CreateSymbolicLink(Path.Combine(bin, "tool"), "../shared/tool");
        Directory.CreateSymbolicLink(Path.Combine(home, "monero"), bin);
        string use = Path.Combine(home, "monero", "tool");
        Assert.Null(ReleaseVerifier.UnsafeLocationReason(use));

        File.SetUnixFileMode(shared, Everyone);
        Assert.Contains(shared, ReleaseVerifier.UnsafeLocationReason(use));
    }

    /// <summary>A package manager's link beside its own folder (../Cellar/x/bin/tool) stays usable, while a target that goes
    /// into a link and out again, and a path written with "..", are refused rather than read as text.</summary>
    [Fact]
    public void AClimbThroughALinkIsRefusedAndAPlainOneIsNot()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string bin = Private("bin");
        string cellar = Private("cellar");
        string far = Private("far", "deep");
        string tool = Path.Combine(cellar, "tool");
        File.WriteAllText(tool, "x");
        File.SetUnixFileMode(tool, OwnerOnly);
        Directory.CreateSymbolicLink(Path.Combine(_dir, "jump"), far);

        string plain = Path.Combine(bin, "plain");
        File.CreateSymbolicLink(plain, "../cellar/../cellar/./tool");
        Assert.Null(ReleaseVerifier.UnsafeLocationReason(plain));

        string climbing = Path.Combine(bin, "climbing");
        File.CreateSymbolicLink(climbing, "../jump/../cellar/tool");
        Assert.NotNull(ReleaseVerifier.UnsafeLocationReason(climbing));

        Assert.Contains("'..'", ReleaseVerifier.UnsafeLocationReason(_dir + "/jump/../cellar/tool"), StringComparison.Ordinal);
    }

    [UnsupportedOSPlatform("windows")]
    private string Private(params string[] parts)
    {
        string dir = _dir;
        foreach (string part in parts)
        {
            dir = Directory.CreateDirectory(Path.Combine(dir, part)).FullName;
            File.SetUnixFileMode(dir, OwnerOnly);
        }

        return dir;
    }

    [Fact]
    public void ALoopOfLinksIsRefusedNotFollowedForever()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string a = Path.Combine(_dir, "a");
        string b = Path.Combine(_dir, "b");
        Directory.CreateSymbolicLink(a, b);
        Directory.CreateSymbolicLink(b, a);
        Assert.NotNull(ReleaseVerifier.UnsafeLocationReason(Path.Combine(a, "tool")));
    }

    /// <summary>Checks that the owner of a link in a sticky folder such as /tmp counts, since that owner can delete and
    /// recreate the link pointing anywhere, so a safe target now says nothing about the next one.</summary>
    [Fact]
    public void ALinkedFolderInAStickyFolderThatAnotherAccountOwnsIsRefused()
    {
        const string Sticky = "/tmp";
        if (OperatingSystem.IsWindows() || !IsStickyFolderOfRoot(Sticky))
        {
            return;
        }

        string safe = Directory.CreateDirectory(Path.Combine(_dir, "safe")).FullName;
        File.SetUnixFileMode(safe, OwnerOnly);
        File.WriteAllText(Path.Combine(safe, "tool"), "x");
        File.SetUnixFileMode(Path.Combine(safe, "tool"), OwnerOnly);
        string link = Path.Combine(Sticky, "xrtlink_" + Guid.NewGuid().ToString("N"));
        Directory.CreateSymbolicLink(link, safe);
        string tool = Path.Combine(link, "tool");
        try
        {
            Assert.Null(ReleaseVerifier.UnsafeLocationReason(tool)); // a link owned by this account, which no one else may remove there

            ReleaseVerifier.UnixOwnerForTesting.Value = path => path == link ? 54321 : SessionSweeper.OwnerUidOf(path);
            Assert.Contains(link, ReleaseVerifier.UnsafeLocationReason(tool));
            ReleaseVerifier.UnixOwnerForTesting.Value = null;

            // The same with a link that belongs to another account (the bench runs as root, which can hand it over).
            if (SessionSweeper.EffectiveUid() == 0)
            {
                Chown(link, 54321, linkItself: true);
                Assert.Contains(link, ReleaseVerifier.UnsafeLocationReason(tool));
            }
        }
        finally
        {
            ReleaseVerifier.UnixOwnerForTesting.Value = null;
            File.Delete(link); // removed, since the system stops following another account's link in /tmp
        }
    }

    /// <summary>Checks that a location is refused when stat cannot report a folder owner (no stat, or no answer). Modes
    /// alone are not enough, because an account owning a folder closed to others can still replace its contents.</summary>
    [Fact]
    public void ALocationWhoseOwnerCannotBeReadIsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string holder = Directory.CreateDirectory(Path.Combine(_dir, "holder")).FullName;
        File.SetUnixFileMode(holder, OwnerOnly);
        string tool = Path.Combine(holder, "tool");
        File.WriteAllText(tool, "x");
        File.SetUnixFileMode(tool, OwnerOnly);
        Assert.Null(ReleaseVerifier.UnsafeLocationReason(tool));

        try
        {
            ReleaseVerifier.UnixOwnerForTesting.Value = _ => null;
            Assert.NotNull(ReleaseVerifier.UnsafeLocationReason(tool));

            // One such folder on the way is enough.
            ReleaseVerifier.UnixOwnerForTesting.Value = path => path == _dir ? null : SessionSweeper.OwnerUidOf(path);
            Assert.NotNull(ReleaseVerifier.UnsafeLocationReason(tool));
        }
        finally
        {
            ReleaseVerifier.UnixOwnerForTesting.Value = null;
        }
    }

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static bool IsStickyFolderOfRoot(string dir) =>
        Directory.Exists(dir)
        && new DirectoryInfo(dir).LinkTarget is null
        && (File.GetUnixFileMode(dir) & UnixFileMode.StickyBit) != 0
        && SessionSweeper.OwnerUidOf(dir) == 0;

    /// <summary>Checks that on Windows a junction's own access list counts, read without following it. Reading by name
    /// would return the target's list, yet a junction another account made or may change can point anywhere.</summary>
    [Fact]
    public void OnWindowsAJunctionAnotherAccountCanRepointIsRefused()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string safe = Directory.CreateDirectory(Path.Combine(_dir, "safe")).FullName;
        string target = Directory.CreateDirectory(Path.Combine(_dir, "target")).FullName;
        MakePrivate(safe);
        MakePrivate(target);
        File.WriteAllText(Path.Combine(target, "tool.exe"), "x");
        string junction = Path.Combine(safe, "bin");
        Run("cmd.exe", "/d", "/c", "mklink", "/J", junction, target); // creating a junction needs no privilege
        try
        {
            // Only the junction is examined here. A higher folder may carry its own entry on some computers (a profile
            // shared with an app container), and the walk reads the junction first.
            string tool = Path.Combine(junction, "tool.exe");
            Assert.DoesNotContain(junction, ReleaseVerifier.UnsafeLocationReason(tool) ?? string.Empty, StringComparison.OrdinalIgnoreCase);

            // Authenticated Users may now write the junction's attributes and therefore its target. The folder it
            // leads to is unchanged (/L applies to the link itself).
            Run("icacls.exe", junction, "/L", "/grant", "*S-1-5-11:(WA)");
            string? reason = ReleaseVerifier.UnsafeLocationReason(tool);
            Assert.NotNull(reason);
            Assert.Contains(junction, reason, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(junction); // deletes only the junction, since a recursive delete would try to unmount it, which needs an administrator
        }
    }

    private static void Run(string program, params string[] args)
    {
        var psi = new ProcessStartInfo(program) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using Process p = Process.Start(psi)!;
        _ = p.StandardOutput.ReadToEndAsync();
        _ = p.StandardError.ReadToEndAsync();
        Assert.True(p.WaitForExit(30_000));
        Assert.Equal(0, p.ExitCode);
    }

    /// <summary>Checks the same rule on Windows, where the folders above a junction or folder link target must be
    /// checked as well.</summary>
    [Fact]
    public void OnWindowsALinkedFolderBelowAChangeableFolderIsRefused()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string safe = Directory.CreateDirectory(Path.Combine(_dir, "safe")).FullName;
        string parent = Directory.CreateDirectory(Path.Combine(_dir, "outside", "parent")).FullName;
        string leaf = Directory.CreateDirectory(Path.Combine(parent, "leaf")).FullName;
        MakePrivate(safe); // the link, the program folder and the program belong to this account alone
        MakePrivate(leaf);
        string bin = Path.Combine(safe, "bin");
        try
        {
            Directory.CreateSymbolicLink(bin, leaf);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // creating a link requires a privilege on Windows
        }

        string tool = Path.Combine(bin, "tool.exe");
        File.WriteAllText(tool, "x");

        LetAuthenticatedUsersModify(parent);
        string? reason = ReleaseVerifier.UnsafeLocationReason(tool);
        Assert.NotNull(reason);
        Assert.Contains(parent, reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void OnWindowsAJunctionChainWithAnUnsafeMiddleHopIsRefused()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string safe = Directory.CreateDirectory(Path.Combine(_dir, "safe")).FullName;
        string midParent = Directory.CreateDirectory(Path.Combine(_dir, "midparent")).FullName;
        string target = Directory.CreateDirectory(Path.Combine(_dir, "target")).FullName;
        MakePrivate(safe);
        MakePrivate(midParent);
        MakePrivate(target);
        File.WriteAllText(Path.Combine(target, "tool.exe"), "x");

        string j2 = Path.Combine(midParent, "j2");
        string j1 = Path.Combine(safe, "j1");
        Run("cmd.exe", "/d", "/c", "mklink", "/J", j2, target);
        Run("cmd.exe", "/d", "/c", "mklink", "/J", j1, j2);
        try
        {
            string tool = Path.Combine(j1, "tool.exe");
            Assert.DoesNotContain(j2, ReleaseVerifier.UnsafeLocationReason(tool) ?? string.Empty, StringComparison.OrdinalIgnoreCase);

            // Write-attributes is granted on the middle junction j2 alone, leaving the target untouched.
            Run("icacls.exe", j2, "/L", "/grant", "*S-1-5-11:(WA)");
            string? reason = ReleaseVerifier.UnsafeLocationReason(tool);
            Assert.NotNull(reason);
            Assert.Contains(j2, reason, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(j1))
            {
                Directory.Delete(j1);
            }

            if (Directory.Exists(j2))
            {
                Directory.Delete(j2);
            }
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void MakePrivate(string dir)
    {
        var security = new System.Security.AccessControl.DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var me = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
        var system = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
        foreach (System.Security.Principal.SecurityIdentifier who in new[] { me, system })
        {
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                who,
                System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                System.Security.AccessControl.PropagationFlags.None,
                System.Security.AccessControl.AccessControlType.Allow));
        }

        new DirectoryInfo(dir).SetAccessControl(security);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void LetAuthenticatedUsersModify(string dir)
    {
        var info = new DirectoryInfo(dir);
        System.Security.AccessControl.DirectorySecurity security = info.GetAccessControl();
        security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
            new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.AuthenticatedUserSid, null),
            System.Security.AccessControl.FileSystemRights.Modify,
            System.Security.AccessControl.InheritanceFlags.None,
            System.Security.AccessControl.PropagationFlags.None,
            System.Security.AccessControl.AccessControlType.Allow));
        info.SetAccessControl(security);
    }
}
