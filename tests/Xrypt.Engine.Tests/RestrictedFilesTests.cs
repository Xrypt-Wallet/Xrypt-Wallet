using Xrypt.Engine.Files;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that wallet material is owner-only on Linux and macOS whatever the umask (often 022, which leaves new files
/// readable by everyone), and that Windows files get a protected access list instead of an inherited one.
/// </summary>
[Collection(GlobalLogCollection.Name)]
public class RestrictedFilesTests : IDisposable
{
    private const UnixFileMode GroupOrOther =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    private const UnixFileMode Loose =
        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;

    private readonly string _dir = Directory.CreateTempSubdirectory("xrtperm_").FullName;

    [Fact]
    public void NewFileIsOwnerOnly()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string path = Path.Combine(_dir, "secret.txt");
        RestrictedFiles.WriteAllText(path, "seed words");
        Assert.Equal(RestrictedFiles.OwnerFile, File.GetUnixFileMode(path));
    }

    [Fact]
    public void LooseExistingFileIsNarrowedBeforeRewrite()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string path = Path.Combine(_dir, "picked-by-dialog.txt");
        File.WriteAllText(path, "");
        File.SetUnixFileMode(path, Loose); // as a save dialog may leave it
        RestrictedFiles.WriteAllText(path, "seed words");
        Assert.Equal(RestrictedFiles.OwnerFile, File.GetUnixFileMode(path));
        Assert.Equal("seed words", File.ReadAllText(path));
    }

    [Fact]
    public void FolderIsCreatedOrNarrowedTo0700()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string fresh = Path.Combine(_dir, "fresh");
        RestrictedFiles.EnsureDirectory(fresh);
        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(fresh));

        string old = Directory.CreateDirectory(Path.Combine(_dir, "old")).FullName;
        File.SetUnixFileMode(old, RestrictedFiles.OwnerDirectory | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        RestrictedFiles.EnsureDirectory(old);
        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(old));
    }

    /// <summary>chmod follows links, so a folder path that is a link must be left alone; otherwise the mode would land on
    /// the link target. Files and the startup sweep already skip links.</summary>
    [Fact]
    public void LinkedFolderTargetKeepsItsMode()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Windows has no modes, and creating a symbolic link needs a privilege
        }

        const UnixFileMode Open = RestrictedFiles.OwnerDirectory | UnixFileMode.GroupRead | UnixFileMode.GroupExecute
                                  | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
        string elsewhere = Directory.CreateDirectory(Path.Combine(_dir, "elsewhere")).FullName;
        File.SetUnixFileMode(elsewhere, Open);
        string link = Path.Combine(_dir, "data");
        Directory.CreateSymbolicLink(link, elsewhere);

        Assert.Equal(link, RestrictedFiles.EnsureDirectory(link));
        Assert.Equal(Open, File.GetUnixFileMode(elsewhere));
        Assert.True(Directory.Exists(link));
    }

    [Fact]
    public void StartupSweepNarrowsTreeWithoutFollowingLinks()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string data = Directory.CreateDirectory(Path.Combine(_dir, "Xrypt")).FullName;
        string logs = Directory.CreateDirectory(Path.Combine(data, "logs")).FullName;
        string vault = Path.Combine(data, "wallets.dat");
        string log = Path.Combine(logs, "xrypt.log");
        File.WriteAllText(vault, "v");
        File.WriteAllText(log, "l");
        File.SetUnixFileMode(vault, Loose);
        File.SetUnixFileMode(log, Loose);

        // On macOS the installed programs lie below the data folder and must still start.
        string program = Path.Combine(Directory.CreateDirectory(Path.Combine(data, "tor", "v1")).FullName, "tor");
        File.WriteAllText(program, "p");
        File.SetUnixFileMode(program, Loose | UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute);

        string outside = Path.Combine(_dir, "not-ours.txt");
        File.WriteAllText(outside, "x");
        File.SetUnixFileMode(outside, Loose);
        File.CreateSymbolicLink(Path.Combine(data, "link"), outside);

        RestrictedFiles.TightenTree(data);

        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(data));
        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(logs));
        Assert.Equal(RestrictedFiles.OwnerFile, File.GetUnixFileMode(vault));
        Assert.Equal(RestrictedFiles.OwnerFile, File.GetUnixFileMode(log));
        Assert.Equal(RestrictedFiles.OwnerFile | UnixFileMode.UserExecute, File.GetUnixFileMode(program));
        Assert.Equal(Loose, File.GetUnixFileMode(outside)); // the symbolic link target keeps its mode
    }

    [Fact]
    public void VaultFileIsOwnerOnly()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string path = Path.Combine(_dir, "wallets.dat");
        using var pw = PinnedSecret.FromPassword("main-password-123".ToCharArray());
        VaultStore.Create(path, pw, new WalletCredentials { Mnemonic = "real seed words" },
            argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));

        Assert.Equal(UnixFileMode.None, File.GetUnixFileMode(path) & GroupOrOther);
    }

    [Fact]
    public void LogFolderAndFileAreOwnerOnly()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string logs = Path.Combine(_dir, "logs");
        Log.Initialize(logs);
        Log.Info("permission test");
        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(logs));
        Assert.Equal(RestrictedFiles.OwnerFile, File.GetUnixFileMode(Path.Combine(logs, "xrypt.log")));
    }

    [Fact]
    public void WindowsFilesDropInheritedUsersAccess()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var usersSid = new System.Security.Principal.SecurityIdentifier(
            System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null);
        string looseDir = Path.Combine(_dir, "loose-parent");
        DirectoryInfo dirInfo = Directory.CreateDirectory(looseDir);
        System.Security.AccessControl.DirectorySecurity dirSec =
            System.IO.FileSystemAclExtensions.GetAccessControl(dirInfo);
        dirSec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
            usersSid,
            System.Security.AccessControl.FileSystemRights.Modify,
            System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
            System.Security.AccessControl.PropagationFlags.None,
            System.Security.AccessControl.AccessControlType.Allow));
        System.IO.FileSystemAclExtensions.SetAccessControl(dirInfo, dirSec);

        // As a control, an ordinary write inherits BuiltinUsersSid from looseDir.
        string controlFile = Path.Combine(looseDir, "control.txt");
        File.WriteAllText(controlFile, "control");
        Assert.Contains(usersSid, AllowedSids(controlFile));

        // A new file written through RestrictedFiles gets a protected owner-only ACL.
        string newSecret = Path.Combine(looseDir, "new-secret.json");
        RestrictedFiles.WriteAllText(newSecret, "secret");
        AssertProtectedWithoutUsers(newSecret, usersSid);

        // An existing loose file is narrowed before it is overwritten.
        string existingLoose = Path.Combine(looseDir, "existing.bin");
        File.WriteAllBytes(existingLoose, [1, 2, 3]);
        Assert.Contains(usersSid, AllowedSids(existingLoose));
        RestrictedFiles.WriteAllBytes(existingLoose, [4, 5, 6]);
        AssertProtectedWithoutUsers(existingLoose, usersSid);
        Assert.Equal([4, 5, 6], File.ReadAllBytes(existingLoose));

        // AppendAllText creates protected logs and narrows existing loose ones.
        string newLog = Path.Combine(looseDir, "new.log");
        RestrictedFiles.AppendAllText(newLog, "line1\n");
        AssertProtectedWithoutUsers(newLog, usersSid);

        string looseLog = Path.Combine(looseDir, "loose.log");
        File.WriteAllText(looseLog, "old\n");
        Assert.Contains(usersSid, AllowedSids(looseLog));
        RestrictedFiles.AppendAllText(looseLog, "line2\n");
        AssertProtectedWithoutUsers(looseLog, usersSid);
        Assert.Equal("old\nline2\n", File.ReadAllText(looseLog));

        [System.Runtime.Versioning.SupportedOSPlatform("windows")]
        static System.Security.Principal.SecurityIdentifier?[] AllowedSids(string path)
        {
            System.Security.AccessControl.FileSecurity acl =
                System.IO.FileSystemAclExtensions.GetAccessControl(new FileInfo(path));
            var sids = new List<System.Security.Principal.SecurityIdentifier?>();
            foreach (System.Security.AccessControl.AuthorizationRule rule in
                acl.GetAccessRules(includeExplicit: true, includeInherited: true,
                    typeof(System.Security.Principal.SecurityIdentifier)))
            {
                sids.Add(rule.IdentityReference as System.Security.Principal.SecurityIdentifier);
            }

            return sids.ToArray();
        }

        [System.Runtime.Versioning.SupportedOSPlatform("windows")]
        static void AssertProtectedWithoutUsers(string path, System.Security.Principal.SecurityIdentifier usersSid)
        {
            System.Security.AccessControl.FileSecurity acl =
                System.IO.FileSystemAclExtensions.GetAccessControl(new FileInfo(path));
            Assert.True(acl.AreAccessRulesProtected);
            Assert.DoesNotContain(usersSid, AllowedSids(path));
        }
    }

    [Fact]
    public void WritesThroughSymlinkAreRefused()
    {
        string target = Path.Combine(_dir, "target.txt");
        File.WriteAllText(target, "untouched");
        string link = Path.Combine(_dir, "link.txt");
        try
        {
            File.CreateSymbolicLink(link, target);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PlatformNotSupportedException)
        {
            return;
        }

        Assert.Throws<IOException>(() => RestrictedFiles.OpenWrite(link));
        Assert.Throws<IOException>(() => RestrictedFiles.AppendAllText(link, "appended"));
        Assert.Equal("untouched", File.ReadAllText(target));
    }

    [SymlinkFact]
    public void ALinkSwappedInJustBeforeTheAppendOpenIsNotFollowed()
    {
        // D11: the link appears after every check the open path makes, right before the system call itself, so a
        // design that checks for a link and then opens by name would follow it here and fail.
        string log = Path.Combine(_dir, "raced.log");
        RestrictedFiles.AppendAllText(log, "first;");
        string target = Path.Combine(_dir, "raced-target.txt");
        File.WriteAllText(target, "untouched");

        // A dangling link at the name of a new log is refused, and its target is not created.
        string fresh = Path.Combine(_dir, "fresh.log");
        string missing = Path.Combine(_dir, "missing-target.txt");
        File.CreateSymbolicLink(fresh, missing);
        Assert.Throws<IOException>(() => RestrictedFiles.AppendAllText(fresh, "line;"));
        Assert.False(File.Exists(missing));

        bool swapped = false;
        RestrictedFiles.BeforeAppendOpenForTesting.Value = p =>
        {
            if (!swapped && p == log)
            {
                swapped = true;
                File.Delete(log);
                File.CreateSymbolicLink(log, target);
            }
        };
        try
        {
            Assert.Throws<IOException>(() => RestrictedFiles.AppendAllText(log, "second;"));
        }
        finally
        {
            RestrictedFiles.BeforeAppendOpenForTesting.Value = null;
        }

        Assert.True(swapped);
        Assert.Equal("untouched", File.ReadAllText(target));
    }

    [Fact]
    public void AppendsAddToTheEndAndARemovedLogIsCreatedAgain()
    {
        string log = Path.Combine(_dir, "rotated.log");
        File.WriteAllText(log, "old;");
        RestrictedFiles.AppendAllText(log, "a;");
        RestrictedFiles.AppendAllText(log, "b;");
        Assert.Equal("old;a;b;", File.ReadAllText(log));
        File.Delete(log);
        RestrictedFiles.AppendAllText(log, "c;");
        Assert.Equal("c;", File.ReadAllText(log));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(RestrictedFiles.OwnerFile, File.GetUnixFileMode(log));
        }
    }

    [Fact]
    public void LogReplacedBySymlinkAfterFirstAppendIsRefused()
    {
        string log = Path.Combine(_dir, "swapped.log");
        RestrictedFiles.AppendAllText(log, "first;");
        RestrictedFiles.AppendAllText(log, "second;"); // later lines take the fast append path
        Assert.Equal("first;second;", File.ReadAllText(log));

        string target = Path.Combine(_dir, "swap-target.txt");
        File.WriteAllText(target, "untouched");
        File.Delete(log);
        try
        {
            File.CreateSymbolicLink(log, target);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PlatformNotSupportedException)
        {
            return;
        }

        Assert.Throws<IOException>(() => RestrictedFiles.AppendAllText(log, "third;"));
        Assert.Equal("untouched", File.ReadAllText(target));
    }

    [Fact]
    public void RotatedLogIsRecreatedOwnerOnly()
    {
        string log = Path.Combine(_dir, "rotated.log");
        RestrictedFiles.AppendAllText(log, "one;");
        File.Delete(log); // as rotation does
        RestrictedFiles.AppendAllText(log, "two;");

        Assert.Equal("two;", File.ReadAllText(log));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(RestrictedFiles.OwnerFile, File.GetUnixFileMode(log));
        }
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* a leftover temporary folder is harmless */ }
    }
}

/// <summary>A fact that is reported as skipped, not passed, where this account cannot create a symbolic link (Windows
/// without Developer Mode or the privilege).</summary>
internal sealed class SymlinkFactAttribute : FactAttribute
{
    public SymlinkFactAttribute()
    {
        string probe = Path.Combine(Path.GetTempPath(), $"xrlinkprobe_{Guid.NewGuid():N}");
        try
        {
            File.CreateSymbolicLink(probe, probe + ".target");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PlatformNotSupportedException)
        {
            Skip = "This account cannot create symbolic links (on Windows, turn on Developer Mode), so the link test did not run.";
        }
        finally
        {
            try
            {
                File.Delete(probe);
            }
            catch (IOException)
            {
            }
        }
    }
}
