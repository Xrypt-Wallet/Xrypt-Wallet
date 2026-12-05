using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Xrypt.Engine.Files;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>C1: a plaintext seed backup is written only to a file that no other account can read. A file whose
/// permissions cannot be narrowed (another account's, or one whose access list this account may not change) is
/// refused and keeps its content, while a file system that keeps no permissions is written as before.</summary>
public class C1SeedBackupPrivateTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-c1-").FullName;

    private string BackupPath => Path.Combine(_dir, "seed-backup.txt");

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    [Fact]
    public void NewBackupIsOwnerOnly()
    {
        RestrictedFiles.WriteAllTextPrivate(BackupPath, "seed words");

        Assert.Equal("seed words", File.ReadAllText(BackupPath));
        AssertOwnerOnly(BackupPath);
    }

    [Fact]
    public void LooseFileOfThisAccountIsNarrowedAndWrittenWhole()
    {
        File.WriteAllText(BackupPath, "an earlier backup, longer than the new one");
        if (OperatingSystem.IsWindows())
        {
            LetUsersRead(BackupPath);
        }
        else
        {
            File.SetUnixFileMode(BackupPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        }

        RestrictedFiles.WriteAllTextPrivate(BackupPath, "seed words");

        Assert.Equal("seed words", File.ReadAllText(BackupPath));
        AssertOwnerOnly(BackupPath);
    }

    [Fact]
    public void FileOfAnotherAccountIsRefusedAndKeepsItsContent()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the Windows case is the next test
        }

        File.WriteAllText(BackupPath, "their notes");
        RestrictedFiles.ModesIgnoredForTesting.Value = true; // the mode cannot be changed by this account
        RestrictedFiles.UnixOwnerForTesting.Value = _ => Rpc.SessionSweeper.EffectiveUid() + 1;
        try
        {
            Assert.Throws<NotPrivateException>(() => RestrictedFiles.WriteAllTextPrivate(BackupPath, "seed words"));
        }
        finally
        {
            RestrictedFiles.ModesIgnoredForTesting.Value = false;
            RestrictedFiles.UnixOwnerForTesting.Value = null;
        }

        Assert.Equal("their notes", File.ReadAllText(BackupPath));
    }

    [Fact]
    public void FileWhoseAccessListCannotBeChangedIsRefusedOnWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        File.WriteAllText(BackupPath, "their notes");

        // OWNER RIGHTS (S-1-3-4) replaces the owner's standing right to change the list: this account can read and
        // overwrite the file but cannot decide who else reads it, and Users can read it.
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-3-4"), FileSystemRights.Read | FileSystemRights.Write, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.Read, AccessControlType.Allow));
        FileSystemAclExtensions.SetAccessControl(new FileInfo(BackupPath), security);

        Exception refused = Assert.ThrowsAny<Exception>(() => RestrictedFiles.WriteAllTextPrivate(BackupPath, "seed words"));

        Assert.True(refused is UnauthorizedAccessException or NotPrivateException, refused.GetType().Name);
        Assert.Equal("their notes", File.ReadAllText(BackupPath));
    }

    [Fact]
    public void UnreadableOwnerIsRefusedAndTheNewFileRemoved()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        RestrictedFiles.ModesIgnoredForTesting.Value = true;
        RestrictedFiles.UnixOwnerForTesting.Value = _ => null;
        try
        {
            Assert.Throws<NotPrivateException>(() => RestrictedFiles.WriteAllTextPrivate(BackupPath, "seed words"));
        }
        finally
        {
            RestrictedFiles.ModesIgnoredForTesting.Value = false;
            RestrictedFiles.UnixOwnerForTesting.Value = null;
        }

        Assert.False(File.Exists(BackupPath));
    }

    [Fact]
    public void FileSystemWithoutModesIsWrittenForThisAccount()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        // A USB drive with FAT or exFAT, mounted for this account: no mode to set, and this account owns every file.
        RestrictedFiles.ModesIgnoredForTesting.Value = true;
        RestrictedFiles.UnixOwnerForTesting.Value = _ => Rpc.SessionSweeper.EffectiveUid();
        ModelessFileSystem.ForTesting.Value = _ => true;
        try
        {
            RestrictedFiles.WriteAllTextPrivate(BackupPath, "seed words");
        }
        finally
        {
            RestrictedFiles.ModesIgnoredForTesting.Value = false;
            RestrictedFiles.UnixOwnerForTesting.Value = null;
            ModelessFileSystem.ForTesting.Value = null;
        }

        Assert.Equal("seed words", File.ReadAllText(BackupPath));
    }

    [Fact]
    public void FileSystemThatOnlyRefusedTheModeIsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        // A network share or a mount that gives every file the same mode ignores the chmod without being unable to hold
        // modes, so another account may be able to read what is written there.
        File.WriteAllText(BackupPath, "an earlier backup");
        RestrictedFiles.ModesIgnoredForTesting.Value = true;
        RestrictedFiles.UnixOwnerForTesting.Value = _ => Rpc.SessionSweeper.EffectiveUid();
        ModelessFileSystem.ForTesting.Value = _ => false;
        try
        {
            Assert.Throws<NotPrivateException>(() => RestrictedFiles.WriteAllTextPrivate(BackupPath, "seed words"));
        }
        finally
        {
            RestrictedFiles.ModesIgnoredForTesting.Value = false;
            RestrictedFiles.UnixOwnerForTesting.Value = null;
            ModelessFileSystem.ForTesting.Value = null;
        }

        Assert.Equal("an earlier backup", File.ReadAllText(BackupPath));
    }

    [Fact]
    public void RootOverAnotherAccountsFileIsRefusedWhateverTheChmodDid()
    {
        if (OperatingSystem.IsWindows() || Rpc.SessionSweeper.EffectiveUid() != 0)
        {
            return; // only root can narrow a file that is not its own
        }

        File.WriteAllText(BackupPath, "their notes");
        RestrictedFiles.UnixOwnerForTesting.Value = _ => 1000; // the real owner keeps access whatever mode root sets
        try
        {
            Assert.Throws<NotPrivateException>(() => RestrictedFiles.WriteAllTextPrivate(BackupPath, "seed words"));
        }
        finally
        {
            RestrictedFiles.UnixOwnerForTesting.Value = null;
        }

        Assert.Equal("their notes", File.ReadAllText(BackupPath));
    }

    [Fact]
    public void MountTablesNameTheFileSystemOfAPath()
    {
        string[] linux =
        [
            "22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw",
            "98 22 8:17 / /media/me/USB\\040STICK rw,nosuid shared:50 - vfat /dev/sdb1 rw,uid=1000,fmask=0022",
            "99 22 0:55 / /mnt/share rw shared:60 - cifs //server/share rw",
        ];
        Assert.Equal("vfat", ModelessFileSystem.LinuxType(linux, "/media/me/USB STICK/seed.txt"));
        Assert.Equal("ext4", ModelessFileSystem.LinuxType(linux, "/home/me/seed.txt"));
        Assert.Equal("cifs", ModelessFileSystem.LinuxType(linux, "/mnt/share/a/seed.txt"));
        Assert.Equal("ext4", ModelessFileSystem.LinuxType(linux, "/media/me/USB STICKS/seed.txt")); // a longer name is another folder

        string[] mac =
        [
            "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)",
            "/dev/disk4s1 on /Volumes/USB DRIVE (msdos, local, nodev, nosuid, noowners)",
            "//me@server/share on /Volumes/share (smbfs, nodev, nosuid, mounted by me)",
        ];
        Assert.Equal("msdos", ModelessFileSystem.MacType(mac, "/Volumes/USB DRIVE/seed.txt"));
        Assert.Equal("apfs", ModelessFileSystem.MacType(mac, "/Users/me/seed.txt"));
        Assert.Equal("smbfs", ModelessFileSystem.MacType(mac, "/Volumes/share/seed.txt"));
    }

    private static void AssertOwnerOnly(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            AssertOwnerOnlyAccessList(path);
        }
        else
        {
            Assert.Equal(RestrictedFiles.OwnerFile, File.GetUnixFileMode(path));
        }
    }

    [SupportedOSPlatform("windows")]
    private static void AssertOwnerOnlyAccessList(string path)
    {
        FileSecurity acl = FileSystemAclExtensions.GetAccessControl(new FileInfo(path));
        Assert.True(acl.AreAccessRulesProtected);
        using WindowsIdentity me = WindowsIdentity.GetCurrent();
        string[] allowed = [me.User!.Value, "S-1-5-18", "S-1-5-32-544"];
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow)
            {
                Assert.Contains(rule.IdentityReference.Value, allowed);
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static void LetUsersRead(string path)
    {
        FileSecurity acl = FileSystemAclExtensions.GetAccessControl(new FileInfo(path));
        acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.Read, AccessControlType.Allow));
        FileSystemAclExtensions.SetAccessControl(new FileInfo(path), acl);
    }
}
