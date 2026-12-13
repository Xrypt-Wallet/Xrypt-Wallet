using System.Runtime.Versioning;
using System.Text;

namespace Xrypt.Engine.Files;

/// <summary>What <see cref="SyncedFolders"/> reads on a real computer: environment variables, a few small settings
/// files, the registry of the current user on Windows, the volume labels, and the links in a path. Every read that
/// fails answers "nothing there", never an exception.</summary>
public sealed class SyncEnvironment : ISyncEnvironment
{
    public static readonly SyncEnvironment Local = new();

    private const int MaxFileBytes = 1024 * 1024;
    private const int MaxSubDirectories = 64;
    private const int MaxLinkHops = 32;

    private SyncEnvironment()
    {
    }

    public SyncPlatform Platform =>
        OperatingSystem.IsWindows() ? SyncPlatform.Windows : OperatingSystem.IsMacOS() ? SyncPlatform.MacOS : SyncPlatform.Linux;

    public string? Variable(string name)
    {
        string? value = Environment.GetEnvironmentVariable(name);
        if (string.IsNullOrEmpty(value) && name is "HOME" or "USERPROFILE")
        {
            value = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        }

        return string.IsNullOrEmpty(value) ? null : value;
    }

    public string? ReadText(string path)
    {
        try
        {
            using var stream = new FileStream(path, new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.ReadWrite | FileShare.Delete,
            });

            // /proc files report no length, so the read is capped rather than sized.
            var buffer = new byte[MaxFileBytes];
            int total = 0;
            int read;
            while (total < buffer.Length && (read = stream.Read(buffer, total, buffer.Length - total)) > 0)
            {
                total += read;
            }

            return Encoding.UTF8.GetString(buffer, 0, total);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return null;
        }
    }

    public bool DirectoryExists(string path)
    {
        try
        {
            return Directory.Exists(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    public IReadOnlyList<string> SubDirectories(string path)
    {
        try
        {
            return Directory.EnumerateDirectories(path).Take(MaxSubDirectories).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return [];
        }
    }

    public IReadOnlyList<string> OneDriveAccountFolders()
    {
        if (!OperatingSystem.IsWindows())
        {
            return [];
        }

        try
        {
            return ReadOneDriveAccounts();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or InvalidOperationException)
        {
            return [];
        }
    }

    [SupportedOSPlatform("windows")]
    private static List<string> ReadOneDriveAccounts()
    {
        var folders = new List<string>();
        using Microsoft.Win32.RegistryKey? accounts = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\OneDrive\Accounts", writable: false);
        if (accounts is null)
        {
            return folders;
        }

        foreach (string name in accounts.GetSubKeyNames().Take(MaxSubDirectories))
        {
            using Microsoft.Win32.RegistryKey? account = accounts.OpenSubKey(name, writable: false);
            if (account?.GetValue("UserFolder") is string folder && folder.Length > 0)
            {
                folders.Add(folder);
            }
        }

        return folders;
    }

    public IReadOnlyList<(string Label, string Root)> Volumes()
    {
        var volumes = new List<(string, string)>();
        if (!OperatingSystem.IsWindows())
        {
            return volumes;
        }

        try
        {
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                try
                {
                    if (drive.IsReady && drive.VolumeLabel.Length > 0)
                    {
                        volumes.Add((drive.VolumeLabel, drive.RootDirectory.FullName));
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // a drive that does not answer is skipped
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // none
        }

        return volumes;
    }

    /// <summary>Resolves the links of <paramref name="path"/> one folder at a time from the top, so a link in the
    /// middle of the path (a Desktop that is a junction into OneDrive) is followed as well as one at the end. The part
    /// of the path that does not exist yet (the file being saved) is kept as it is.</summary>
    public string ResolveLinks(string path)
    {
        try
        {
            string full = Path.GetFullPath(path);
            string root = Path.GetPathRoot(full) ?? string.Empty;
            string[] parts = full[root.Length..].Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);
            string current = root;
            int hops = 0;
            for (int i = 0; i < parts.Length; i++)
            {
                string next = Path.Combine(current, parts[i]);
                FileSystemInfo info = Directory.Exists(next) ? new DirectoryInfo(next) : new FileInfo(next);
                FileSystemInfo? target = null;
                if (info.Exists && info.LinkTarget is not null && hops++ < MaxLinkHops)
                {
                    target = info.ResolveLinkTarget(returnFinalTarget: true);
                }

                current = target?.FullName ?? next;
            }

            return current;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return path;
        }
    }
}
