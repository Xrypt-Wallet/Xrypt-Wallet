using Xrypt.Engine.Files;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Detection of the folders a cloud service syncs, from fake roots and fake settings files for each system. No
/// real client's settings are read, and nothing here needs the network.</summary>
public class SyncedFoldersTests
{
    /// <summary>A computer that exists only in these dictionaries.</summary>
    private sealed class FakeSync : ISyncEnvironment
    {
        public SyncPlatform Platform { get; init; }

        public Dictionary<string, string> Vars { get; } = new(StringComparer.Ordinal);

        public Dictionary<string, string> Files { get; } = new(StringComparer.Ordinal);

        public HashSet<string> Dirs { get; } = new(StringComparer.Ordinal);

        public List<string> OneDriveAccounts { get; } = [];

        public List<(string Label, string Root)> VolumeList { get; } = [];

        /// <summary>Folder (or link) to where it really leads.</summary>
        public Dictionary<string, string> Links { get; } = new(StringComparer.Ordinal);

        public bool Throws { get; set; }

        public string? Variable(string name) => Vars.GetValueOrDefault(name);

        public string? ReadText(string path) => Throws ? throw new IOException("unreadable") : Files.GetValueOrDefault(path);

        public bool DirectoryExists(string path) => Throws ? throw new IOException("unreadable") : Dirs.Contains(path);

        public IReadOnlyList<string> SubDirectories(string path)
        {
            string sep = Platform == SyncPlatform.Windows ? "\\" : "/";
            return Dirs.Where(d => d.StartsWith(path + sep, StringComparison.Ordinal) && !d[(path.Length + 1)..].Contains(sep, StringComparison.Ordinal)).ToList();
        }

        public IReadOnlyList<string> OneDriveAccountFolders() => OneDriveAccounts;

        public IReadOnlyList<(string Label, string Root)> Volumes() => VolumeList;

        public string ResolveLinks(string path)
        {
            foreach ((string link, string target) in Links)
            {
                if (path.Equals(link, StringComparison.Ordinal) || path.StartsWith(link + "\\", StringComparison.Ordinal) || path.StartsWith(link + "/", StringComparison.Ordinal))
                {
                    return target + path[link.Length..];
                }
            }

            return path;
        }
    }

    private static FakeSync WindowsPc()
    {
        var pc = new FakeSync { Platform = SyncPlatform.Windows };
        pc.Vars["USERPROFILE"] = @"C:\Users\kim";
        pc.Vars["APPDATA"] = @"C:\Users\kim\AppData\Roaming";
        pc.Vars["LOCALAPPDATA"] = @"C:\Users\kim\AppData\Local";
        return pc;
    }

    private static FakeSync MacPc()
    {
        var pc = new FakeSync { Platform = SyncPlatform.MacOS };
        pc.Vars["HOME"] = "/Users/kim";
        return pc;
    }

    private static FakeSync LinuxPc()
    {
        var pc = new FakeSync { Platform = SyncPlatform.Linux };
        pc.Vars["HOME"] = "/home/kim";
        return pc;
    }

    // ------------------------------------------------------------------ Windows

    [Fact]
    public void WindowsOneDriveVariablesNameOneDrive()
    {
        foreach (string variable in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
        {
            FakeSync pc = WindowsPc();
            pc.Vars[variable] = @"C:\Users\kim\OneDrive - Contoso";
            SyncedFolder? found = SyncedFolders.Find(@"C:\Users\kim\OneDrive - Contoso\Desktop\wallet-backup.txt", pc);
            Assert.Equal("OneDrive", found?.Service);
        }
    }

    [Fact]
    public void WindowsOneDriveAccountFolderFromTheRegistryCounts()
    {
        FakeSync pc = WindowsPc();
        pc.OneDriveAccounts.Add(@"D:\Cloud\OneDrive");
        Assert.Equal("OneDrive", SyncedFolders.Find(@"D:\Cloud\OneDrive\Documents\a.txt", pc)?.Service);
        Assert.Null(SyncedFolders.Find(@"D:\Cloud\Other\a.txt", pc));
    }

    [Fact]
    public void WindowsDropboxPathsComeFromBothInfoFiles()
    {
        FakeSync pc = WindowsPc();
        pc.Files[@"C:\Users\kim\AppData\Roaming\Dropbox\info.json"] =
            """{"personal": {"path": "C:\\Users\\kim\\Dropbox", "host": 1, "is_team": false}, "business": {"path": "D:\\Work Dropbox"}}""";
        pc.Files[@"C:\Users\kim\AppData\Local\Dropbox\info.json"] = """{"personal": {"path": "E:\\Elsewhere\\Dropbox"}}""";
        Assert.Equal("Dropbox", SyncedFolders.Find(@"C:\Users\kim\Dropbox\x.txt", pc)?.Service);
        Assert.Equal("Dropbox", SyncedFolders.Find(@"D:\Work Dropbox\Team\x.txt", pc)?.Service);
        Assert.Equal("Dropbox", SyncedFolders.Find(@"E:\Elsewhere\Dropbox", pc)?.Service);
    }

    [Fact]
    public void WindowsICloudBoxAndGoogleDrive()
    {
        FakeSync pc = WindowsPc();
        pc.Dirs.Add(@"C:\Users\kim\iCloudDrive");
        pc.Dirs.Add(@"C:\Users\kim\Box");
        pc.VolumeList.Add(("Local Disk", @"C:\"));
        pc.VolumeList.Add(("Google Drive", @"G:\"));
        Assert.Equal("iCloud Drive", SyncedFolders.Find(@"C:\Users\kim\iCloudDrive\Notes\a.txt", pc)?.Service);
        Assert.Equal("Box", SyncedFolders.Find(@"C:\Users\kim\Box\a.txt", pc)?.Service);
        Assert.Equal("Google Drive", SyncedFolders.Find(@"G:\My Drive\a.txt", pc)?.Service);
        Assert.Null(SyncedFolders.Find(@"C:\Users\kim\Documents\a.txt", pc));
    }

    [Fact]
    public void WindowsPathsCompareByWholeFolderNamesWithoutCaseAndWithEitherSlash()
    {
        FakeSync pc = WindowsPc();
        pc.Vars["OneDrive"] = @"C:\Users\kim\OneDrive";
        Assert.NotNull(SyncedFolders.Find(@"c:/users/KIM/onedrive/Desktop/a.txt", pc));
        Assert.NotNull(SyncedFolders.Find(@"\\?\C:\Users\kim\OneDrive\a.txt", pc));
        Assert.NotNull(SyncedFolders.Find(@"C:\Users\kim\OneDrive", pc)); // the folder itself
        Assert.Null(SyncedFolders.Find(@"C:\Users\kim\OneDrive2\a.txt", pc)); // a sibling that shares the start of the name
        Assert.Null(SyncedFolders.Find(@"C:\Users\kim\OneDrive-old\a.txt", pc));
        Assert.Null(SyncedFolders.Find(@"Desktop\a.txt", pc)); // not absolute: inside nothing
    }

    [Fact]
    public void WindowsDesktopThatIsALinkIntoOneDriveCounts()
    {
        FakeSync pc = WindowsPc();
        pc.Vars["OneDrive"] = @"C:\Users\kim\OneDrive";
        pc.Links[@"C:\Users\kim\Desktop"] = @"C:\Users\kim\OneDrive\Desktop";
        Assert.Equal("OneDrive", SyncedFolders.Find(@"C:\Users\kim\Desktop\a.txt", pc)?.Service);
    }

    [Fact]
    public void WindowsLinkOutOfOneDriveStillAsksButItsTargetAloneIsNotSynced()
    {
        FakeSync pc = WindowsPc();
        pc.Vars["OneDrive"] = @"C:\Users\kim\OneDrive";
        pc.Links[@"C:\Users\kim\OneDrive\Local"] = @"D:\NotSynced";
        // The path as typed is inside the root, so the answer stays "synced" even though its link leads out: asking once
        // too often is the safe side.
        Assert.NotNull(SyncedFolders.Find(@"C:\Users\kim\OneDrive\Local\a.txt", pc));
        // The target path itself, reached directly, is not.
        Assert.Null(SyncedFolders.Find(@"D:\NotSynced\a.txt", pc));
    }

    [Fact]
    public void WindowsUnreadableSettingsOrGarbageNeverThrowAndSayNotSynced()
    {
        FakeSync pc = WindowsPc();
        pc.Files[@"C:\Users\kim\AppData\Roaming\Dropbox\info.json"] = "this is not json {";
        pc.Files[@"C:\Users\kim\AppData\Local\Dropbox\info.json"] = "[1,2,3]";
        Assert.Null(SyncedFolders.Find(@"C:\Users\kim\Dropbox\a.txt", pc));

        // Text that is no valid Unicode in one file does not hide what the next one says.
        pc.Files[@"C:\Users\kim\AppData\Roaming\Dropbox\info.json"] = """{"personal": {"path": "\ud800"}}""";
        pc.Files[@"C:\Users\kim\AppData\Local\Dropbox\info.json"] = """{"personal": {"path": "E:\\Dropbox"}}""";
        Assert.Equal("Dropbox", SyncedFolders.Find(@"E:\Dropbox\a.txt", pc)?.Service);

        pc.Throws = true;
        Assert.Null(SyncedFolders.Find(@"C:\Users\kim\Dropbox\a.txt", pc));
        Assert.Null(SyncedFolders.Find(string.Empty, pc));
        Assert.Null(SyncedFolders.Find("   ", pc));
    }

    // ------------------------------------------------------------------ macOS

    [Fact]
    public void MacICloudDriveAndFileProviderFolders()
    {
        FakeSync pc = MacPc();
        pc.Dirs.Add("/Users/kim/Library/Mobile Documents");
        pc.Dirs.Add("/Users/kim/Library/CloudStorage");
        pc.Dirs.Add("/Users/kim/Library/CloudStorage/OneDrive-Personal");
        pc.Dirs.Add("/Users/kim/Library/CloudStorage/Dropbox");
        pc.Dirs.Add("/Users/kim/Library/CloudStorage/GoogleDrive-kim@example.com");
        pc.Dirs.Add("/Users/kim/Library/CloudStorage/Box-Box");
        pc.Dirs.Add("/Users/kim/Library/CloudStorage/Mystery");
        Assert.Equal("iCloud Drive", SyncedFolders.Find("/Users/kim/Library/Mobile Documents/com~apple~CloudDocs/a.txt", pc)?.Service);
        Assert.Equal("OneDrive", SyncedFolders.Find("/Users/kim/Library/CloudStorage/OneDrive-Personal/a.txt", pc)?.Service);
        Assert.Equal("Dropbox", SyncedFolders.Find("/Users/kim/Library/CloudStorage/Dropbox/a.txt", pc)?.Service);
        Assert.Equal("Google Drive", SyncedFolders.Find("/Users/kim/Library/CloudStorage/GoogleDrive-kim@example.com/My Drive/a.txt", pc)?.Service);
        Assert.Equal("Box", SyncedFolders.Find("/Users/kim/Library/CloudStorage/Box-Box/a.txt", pc)?.Service);
        Assert.Equal("a cloud service", SyncedFolders.Find("/Users/kim/Library/CloudStorage/Mystery/a.txt", pc)?.Service);
    }

    [Fact]
    public void MacDesktopAndDocumentsAreSyncedOnlyWhenICloudKeepsThem()
    {
        FakeSync without = MacPc();
        without.Dirs.Add("/Users/kim/Library/Mobile Documents");
        Assert.Null(SyncedFolders.Find("/Users/kim/Desktop/a.txt", without));
        Assert.Null(SyncedFolders.Find("/Users/kim/Documents/a.txt", without));

        FakeSync with = MacPc();
        with.Dirs.Add("/Users/kim/Library/Mobile Documents");
        with.Dirs.Add("/Users/kim/Library/Mobile Documents/com~apple~CloudDocs/Desktop");
        with.Dirs.Add("/Users/kim/Library/Mobile Documents/com~apple~CloudDocs/Documents");
        Assert.Equal("iCloud Drive", SyncedFolders.Find("/Users/kim/Desktop/a.txt", with)?.Service);
        Assert.Equal("iCloud Drive", SyncedFolders.Find("/Users/kim/Documents/Notes/a.txt", with)?.Service);
        Assert.Null(SyncedFolders.Find("/Users/kim/Downloads/a.txt", with));
    }

    [Fact]
    public void MacPathsIgnoreCaseButKeepWholeFolderNames()
    {
        FakeSync pc = MacPc();
        pc.Dirs.Add("/Users/kim/Library/CloudStorage");
        pc.Dirs.Add("/Users/kim/Library/CloudStorage/Dropbox");
        Assert.NotNull(SyncedFolders.Find("/users/KIM/library/cloudstorage/dropbox/a.txt", pc));
        Assert.Null(SyncedFolders.Find("/Users/kim/Library/CloudStorage/Dropbox-old/a.txt", pc));
    }

    // ------------------------------------------------------------------ Linux

    [Fact]
    public void LinuxDropboxFromItsInfoFile()
    {
        FakeSync pc = LinuxPc();
        pc.Files["/home/kim/.dropbox/info.json"] = """{"personal": {"path": "/home/kim/Dropbox", "host": 7}}""";
        Assert.Equal("Dropbox", SyncedFolders.Find("/home/kim/Dropbox/a.txt", pc)?.Service);
        Assert.Null(SyncedFolders.Find("/home/kim/Dropbox2/a.txt", pc));
    }

    [Fact]
    public void LinuxNextcloudAndOwnCloudFoldersFromTheirConfigs()
    {
        FakeSync pc = LinuxPc();
        pc.Files["/home/kim/.config/Nextcloud/nextcloud.cfg"] =
            "[General]\nclientVersion=3.9\n\n[Accounts]\n0\\Folders\\1\\localPath=/home/kim/Nextcloud/\n0\\Folders\\1\\targetPath=/\n0\\Folders\\2\\localPath=/data/shared/\n";
        pc.Files["/home/kim/.config/ownCloud/owncloud.cfg"] = "[Accounts]\n0\\Folders\\1\\localPath=/home/kim/ownCloud\n";
        Assert.Equal("Nextcloud", SyncedFolders.Find("/home/kim/Nextcloud/Documents/a.txt", pc)?.Service);
        Assert.Equal("Nextcloud", SyncedFolders.Find("/data/shared/a.txt", pc)?.Service);
        Assert.Equal("ownCloud", SyncedFolders.Find("/home/kim/ownCloud/a.txt", pc)?.Service);
        Assert.Null(SyncedFolders.Find("/home/kim/Documents/a.txt", pc));
    }

    [Fact]
    public void LinuxConfigFolderFollowsXdgConfigHome()
    {
        FakeSync pc = LinuxPc();
        pc.Vars["XDG_CONFIG_HOME"] = "/home/kim/cfg";
        pc.Files["/home/kim/cfg/Nextcloud/nextcloud.cfg"] = "[Accounts]\n0\\Folders\\1\\localPath=/mnt/nc/\n";
        Assert.Equal("Nextcloud", SyncedFolders.Find("/mnt/nc/a.txt", pc)?.Service);
    }

    [Fact]
    public void LinuxMegaAndInsyncFoldersWhereTheyExist()
    {
        FakeSync pc = LinuxPc();
        Assert.Null(SyncedFolders.Find("/home/kim/MEGA/a.txt", pc));
        pc.Dirs.Add("/home/kim/MEGA");
        pc.Dirs.Add("/home/kim/Insync");
        Assert.Equal("MEGA", SyncedFolders.Find("/home/kim/MEGA/a.txt", pc)?.Service);
        Assert.Equal("Insync", SyncedFolders.Find("/home/kim/Insync/kim@example.com/a.txt", pc)?.Service);
    }

    [Fact]
    public void LinuxRcloneMountsFromMountinfo()
    {
        FakeSync pc = LinuxPc();
        pc.Files["/proc/self/mountinfo"] =
            "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n" +
            "97 22 0:55 / /mnt/my\\040cloud rw,nosuid,nodev,relatime shared:60 - fuse.rclone remote: rw,user_id=1000\n" +
            "98 22 0:56 / /mnt/usb rw,relatime shared:61 - vfat /dev/sdb1 rw\n";
        Assert.Equal("rclone", SyncedFolders.Find("/mnt/my cloud/Documents/a.txt", pc)?.Service);
        Assert.Null(SyncedFolders.Find("/mnt/usb/a.txt", pc));
        Assert.Null(SyncedFolders.Find("/home/kim/a.txt", pc)); // the root file system is not an rclone mount
    }

    [Fact]
    public void LinuxPathsAreCaseSensitive()
    {
        FakeSync pc = LinuxPc();
        pc.Files["/home/kim/.dropbox/info.json"] = """{"personal": {"path": "/home/kim/Dropbox"}}""";
        Assert.Null(SyncedFolders.Find("/home/kim/dropbox/a.txt", pc));
    }

    [Fact]
    public void LinuxLinkIntoANextcloudFolderCounts()
    {
        FakeSync pc = LinuxPc();
        pc.Files["/home/kim/.config/Nextcloud/nextcloud.cfg"] = "[Accounts]\n0\\Folders\\1\\localPath=/home/kim/Nextcloud/\n";
        pc.Links["/home/kim/Backups"] = "/home/kim/Nextcloud/Backups";
        Assert.Equal("Nextcloud", SyncedFolders.Find("/home/kim/Backups/a.txt", pc)?.Service);
    }

    // ------------------------------------------------------------------ shared

    [Fact]
    public void ANoisyOrEmptyComputerGivesNoRootsAndNoException()
    {
        foreach (SyncPlatform platform in Enum.GetValues<SyncPlatform>())
        {
            var pc = new FakeSync { Platform = platform };
            Assert.Empty(SyncedFolders.Roots(pc));
            Assert.Null(SyncedFolders.Find("/home/kim/a.txt", pc));
        }
    }

    [Fact]
    public void RcloneMountPointsReadsOnlyRcloneFileSystems()
    {
        string[] points = SyncedFolders.RcloneMountPoints(
            "1 2 0:1 / /a rw - fuse.rclone r: rw\n2 2 0:2 / /b rw - fuse.sshfs h: rw\n3 2 0:3 / /c\\040d rw - fuse.rclone r2: rw\ngarbage\n").ToArray();
        Assert.Equal(["/a", "/c d"], points);
    }

    [Fact]
    public void TheComputersOwnLookUpNeverThrowsForAnyPath()
    {
        // The real environment, on whatever computer runs the tests: only that it answers without throwing.
        foreach (string path in new[] { "/", "/nonexistent/dir/a.txt", @"C:\nonexistent\a.txt", "relative/a.txt", "a\0b" })
        {
            _ = SyncedFolders.Find(path);
        }
    }
}
