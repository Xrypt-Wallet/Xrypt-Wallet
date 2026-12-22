using System.Text.Json;
using System.Text.RegularExpressions;

namespace Xrypt.Engine.Files;

/// <summary>The system the paths belong to, which decides which sync clients are looked for and how paths are
/// compared.</summary>
public enum SyncPlatform
{
    Windows,
    MacOS,
    Linux,
}

/// <summary>A folder a cloud service keeps in sync: the service's name as the user knows it and the folder's own path.</summary>
public sealed record SyncedFolder(string Service, string Root);

/// <summary>What <see cref="SyncedFolders"/> reads from the computer. The system answers through
/// <see cref="SyncEnvironment.Local"/>; the tests answer from fake roots and fake settings files, so no real sync
/// client's settings are read there.</summary>
public interface ISyncEnvironment
{
    SyncPlatform Platform { get; }

    /// <summary>Returns an environment variable, or null when it is not set.</summary>
    string? Variable(string name);

    /// <summary>Returns the text of a file of at most 1 MiB, or null when it is missing or cannot be read.</summary>
    string? ReadText(string path);

    bool DirectoryExists(string path);

    /// <summary>Returns the full paths of the folders directly inside <paramref name="path"/>, or none.</summary>
    IReadOnlyList<string> SubDirectories(string path);

    /// <summary>Returns the folder of each OneDrive account (Windows: <c>UserFolder</c> under
    /// <c>HKCU\Software\Microsoft\OneDrive\Accounts</c>), or none.</summary>
    IReadOnlyList<string> OneDriveAccountFolders();

    /// <summary>Returns the mounted volumes that have a label, with their root (Windows), or none.</summary>
    IReadOnlyList<(string Label, string Root)> Volumes();

    /// <summary>Returns <paramref name="path"/> with every symbolic link, junction and mount alias in it replaced by
    /// its target, as far as the path exists, and the rest of it unchanged.</summary>
    string ResolveLinks(string path);
}

/// <summary>
/// Finds out, as well as can be told, whether a path lies in a folder that a cloud service keeps in sync (OneDrive,
/// Dropbox, iCloud Drive, Google Drive, Box, Nextcloud, ownCloud, MEGA, Insync, an rclone mount), so that saving a
/// seed backup there is never silent. The answer is a best effort: it reads only the environment, a few local settings
/// files and the mount list, uses no network and stores nothing, and a service it cannot see gives "not synced". It
/// never throws. All of it is pure over what <see cref="ISyncEnvironment"/> returns.
/// </summary>
public static partial class SyncedFolders
{
    /// <summary>Returns the sync folder that holds <paramref name="path"/> (links resolved on both sides), or null when
    /// none is found.</summary>
    public static SyncedFolder? Find(string path, ISyncEnvironment env)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return null;
            }

            bool windows = env.Platform == SyncPlatform.Windows;
            bool ignoreCase = env.Platform != SyncPlatform.Linux; // Windows and macOS file systems ignore case
            string resolved = SafeResolve(env, path);
            foreach (SyncedFolder root in Roots(env))
            {
                string resolvedRoot = SafeResolve(env, root.Root);
                if (IsInside(resolved, resolvedRoot, windows, ignoreCase) || IsInside(path, root.Root, windows, ignoreCase))
                {
                    return root;
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Not telling is the answer: the check is a help and never the end of a save.
        }

        return null;
    }

    /// <summary>Finds the sync folder of <paramref name="path"/> on this computer.</summary>
    public static SyncedFolder? Find(string path) => Find(path, SyncEnvironment.Local);

    /// <summary>Returns the folders this computer keeps in sync, as the services' own settings and the usual places
    /// show them. A source that is missing or cannot be read adds none.</summary>
    public static IReadOnlyList<SyncedFolder> Roots(ISyncEnvironment env)
    {
        var roots = new List<SyncedFolder>();
        try
        {
            switch (env.Platform)
            {
                case SyncPlatform.Windows:
                    WindowsRoots(env, roots);
                    break;
                case SyncPlatform.MacOS:
                    MacRoots(env, roots);
                    break;
                default:
                    LinuxRoots(env, roots);
                    break;
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // what was found before the failure stands
        }

        return roots;
    }

    // ------------------------------------------------------------------ Windows

    private static void WindowsRoots(ISyncEnvironment env, List<SyncedFolder> roots)
    {
        foreach (string variable in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
        {
            Add(roots, "OneDrive", env.Variable(variable));
        }

        foreach (string folder in env.OneDriveAccountFolders())
        {
            Add(roots, "OneDrive", folder);
        }

        foreach (string? dir in new[] { env.Variable("APPDATA"), env.Variable("LOCALAPPDATA") })
        {
            if (!string.IsNullOrEmpty(dir))
            {
                DropboxInfo(env, Join(env, dir, "Dropbox", "info.json"), roots);
            }
        }

        string? home = env.Variable("USERPROFILE");
        if (!string.IsNullOrEmpty(home))
        {
            AddIfThere(env, roots, "iCloud Drive", Join(env, home, "iCloudDrive"));
            AddIfThere(env, roots, "Box", Join(env, home, "Box"));
            AddIfThere(env, roots, "Google Drive", Join(env, home, "Google Drive"));
        }

        // Google Drive for desktop mounts "My Drive" as a drive of its own, with this volume label.
        foreach ((string label, string root) in env.Volumes())
        {
            if (string.Equals(label, "Google Drive", StringComparison.OrdinalIgnoreCase))
            {
                Add(roots, "Google Drive", root);
            }
        }
    }

    // ------------------------------------------------------------------ macOS

    private static void MacRoots(ISyncEnvironment env, List<SyncedFolder> roots)
    {
        string? home = env.Variable("HOME");
        if (string.IsNullOrEmpty(home))
        {
            return;
        }

        string icloud = Join(env, home, "Library", "Mobile Documents");
        AddIfThere(env, roots, "iCloud Drive", icloud);

        // With Desktop and Documents in iCloud on, the two folders are kept in sync where they are.
        string cloudDocs = Join(env, icloud, "com~apple~CloudDocs");
        foreach (string name in new[] { "Desktop", "Documents" })
        {
            if (env.DirectoryExists(Join(env, cloudDocs, name)))
            {
                Add(roots, "iCloud Drive", Join(env, home, name));
            }
        }

        // File Provider folders: one per account, named after the service.
        foreach (string folder in env.SubDirectories(Join(env, home, "Library", "CloudStorage")))
        {
            Add(roots, ServiceOfCloudStorage(LastSegment(folder)), folder);
        }

        DropboxInfo(env, Join(env, home, ".dropbox", "info.json"), roots);
        AddIfThere(env, roots, "OneDrive", Join(env, home, "OneDrive"));
        AddIfThere(env, roots, "Google Drive", Join(env, home, "Google Drive"));
        AddIfThere(env, roots, "MEGA", Join(env, home, "MEGA"));
    }

    /// <summary>Names the service of a <c>~/Library/CloudStorage</c> folder from its name (<c>OneDrive-Personal</c>,
    /// <c>Dropbox</c>, <c>GoogleDrive-name@example.com</c>, <c>Box-Box</c>).</summary>
    internal static string ServiceOfCloudStorage(string folderName)
    {
        if (folderName.StartsWith("OneDrive", StringComparison.OrdinalIgnoreCase))
        {
            return "OneDrive";
        }

        if (folderName.StartsWith("Dropbox", StringComparison.OrdinalIgnoreCase))
        {
            return "Dropbox";
        }

        if (folderName.StartsWith("GoogleDrive", StringComparison.OrdinalIgnoreCase))
        {
            return "Google Drive";
        }

        if (folderName.StartsWith("Box", StringComparison.OrdinalIgnoreCase))
        {
            return "Box";
        }

        if (folderName.StartsWith("iCloud", StringComparison.OrdinalIgnoreCase))
        {
            return "iCloud Drive";
        }

        return "a cloud service";
    }

    // ------------------------------------------------------------------ Linux

    private static void LinuxRoots(ISyncEnvironment env, List<SyncedFolder> roots)
    {
        string? home = env.Variable("HOME");
        if (!string.IsNullOrEmpty(home))
        {
            DropboxInfo(env, Join(env, home, ".dropbox", "info.json"), roots);

            string config = env.Variable("XDG_CONFIG_HOME") is { Length: > 0 } xdg ? xdg : Join(env, home, ".config");
            QtConfigFolders(env, Join(env, config, "Nextcloud", "nextcloud.cfg"), "Nextcloud", roots);
            QtConfigFolders(env, Join(env, config, "ownCloud", "owncloud.cfg"), "ownCloud", roots);

            // Clients whose settings are not readable as text: their usual folders.
            AddIfThere(env, roots, "MEGA", Join(env, home, "MEGA"));
            AddIfThere(env, roots, "MEGA", Join(env, home, "MEGAsync"));
            AddIfThere(env, roots, "Insync", Join(env, home, "Insync"));
            AddIfThere(env, roots, "OneDrive", Join(env, home, "OneDrive"));
            AddIfThere(env, roots, "Google Drive", Join(env, home, "Google Drive"));
        }

        if (env.ReadText("/proc/self/mountinfo") is { } mounts)
        {
            foreach (string mountPoint in RcloneMountPoints(mounts))
            {
                Add(roots, "rclone", mountPoint);
            }
        }
    }

    /// <summary>Returns the mount points of the <c>fuse.rclone</c> file systems in a <c>mountinfo</c> listing.</summary>
    internal static IEnumerable<string> RcloneMountPoints(string mountInfo)
    {
        foreach (string line in mountInfo.Split('\n'))
        {
            int dash = line.IndexOf(" - ", StringComparison.Ordinal);
            if (dash < 0)
            {
                continue;
            }

            string[] after = line[(dash + 3)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            string[] before = line[..dash].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (after.Length > 0 && before.Length > 4 && after[0].StartsWith("fuse.rclone", StringComparison.Ordinal))
            {
                yield return UnescapeMount(before[4]);
            }
        }
    }

    /// <summary>Undoes the octal escapes the kernel writes in a mount point (<c>\040</c> for a space).</summary>
    private static string UnescapeMount(string field) =>
        OctalEscape().Replace(field, m => ((char)Convert.ToInt32(m.Groups[1].Value, 8)).ToString());

    [GeneratedRegex(@"\\([0-7]{3})")]
    private static partial Regex OctalEscape();

    [GeneratedRegex(@"\\localPath=(.+?)\s*$", RegexOptions.Multiline)]
    private static partial Regex LocalPathLine();

    /// <summary>Reads the <c>localPath</c> of every folder in the Qt settings file of a Nextcloud or ownCloud
    /// client.</summary>
    private static void QtConfigFolders(ISyncEnvironment env, string file, string service, List<SyncedFolder> roots)
    {
        if (env.ReadText(file) is not { } text)
        {
            return;
        }

        foreach (Match m in LocalPathLine().Matches(text))
        {
            Add(roots, service, m.Groups[1].Value.Trim().Trim('"'));
        }
    }

    // ------------------------------------------------------------------ shared readers

    /// <summary>Reads Dropbox's <c>info.json</c>: one object per account kind (personal, business), each with a
    /// <c>path</c>.</summary>
    private static void DropboxInfo(ISyncEnvironment env, string file, List<SyncedFolder> roots)
    {
        if (env.ReadText(file) is not { } json)
        {
            return;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            foreach (JsonProperty account in doc.RootElement.EnumerateObject())
            {
                if (account.Value.ValueKind == JsonValueKind.Object
                    && account.Value.TryGetProperty("path", out JsonElement path)
                    && path.ValueKind == JsonValueKind.String)
                {
                    Add(roots, "Dropbox", path.GetString());
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            // a file that is not JSON names no folder
        }
    }

    private static void Add(List<SyncedFolder> roots, string service, string? path)
    {
        if (!string.IsNullOrWhiteSpace(path) && !roots.Any(r => r.Root == path && r.Service == service))
        {
            roots.Add(new SyncedFolder(service, path.Trim()));
        }
    }

    private static void AddIfThere(ISyncEnvironment env, List<SyncedFolder> roots, string service, string path)
    {
        if (env.DirectoryExists(path))
        {
            Add(roots, service, path);
        }
    }

    private static string SafeResolve(ISyncEnvironment env, string path)
    {
        try
        {
            return env.ResolveLinks(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return path;
        }
    }

    private static string Join(ISyncEnvironment env, params string[] parts)
    {
        char sep = env.Platform == SyncPlatform.Windows ? '\\' : '/';
        var sb = new System.Text.StringBuilder(parts[0].TrimEnd('\\', '/'));
        for (int i = 1; i < parts.Length; i++)
        {
            sb.Append(sep).Append(parts[i]);
        }

        return sb.ToString();
    }

    private static string LastSegment(string path)
    {
        string[] parts = path.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries);
        return parts.Length == 0 ? string.Empty : parts[^1];
    }

    // ------------------------------------------------------------------ paths

    /// <summary>Returns whether <paramref name="path"/> is <paramref name="root"/> or lies inside it, comparing whole
    /// folder names (so <c>/home/u/Dropbox2</c> is not inside <c>/home/u/Dropbox</c>), ignoring case on Windows and
    /// macOS. A path that is not absolute is inside nothing.</summary>
    internal static bool IsInside(string path, string root, bool windows, bool ignoreCase = true)
    {
        string[]? p = Segments(path, windows);
        string[]? r = Segments(root, windows);
        if (p is null || r is null || r.Length == 0 || r.Length > p.Length)
        {
            return false;
        }

        StringComparison cmp = ignoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        for (int i = 0; i < r.Length; i++)
        {
            if (!string.Equals(p[i], r[i], cmp))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Splits an absolute path into its folder names, or returns null for a path that is not absolute. A
    /// Windows path may use either slash, may start with <c>\\?\</c>, and may be a UNC path; the drive or the server
    /// and share lead the list.</summary>
    private static string[]? Segments(string path, bool windows)
    {
        string p = path.Trim();
        if (windows)
        {
            p = p.Replace('/', '\\');
            if (p.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            {
                p = @"\\" + p[8..];
            }
            else if (p.StartsWith(@"\\?\", StringComparison.Ordinal) || p.StartsWith(@"\\.\", StringComparison.Ordinal))
            {
                p = p[4..];
            }

            bool drive = p.Length >= 2 && char.IsAsciiLetter(p[0]) && p[1] == ':';
            bool unc = p.StartsWith(@"\\", StringComparison.Ordinal);
            if (!drive && !unc)
            {
                return null;
            }

            return p.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        }

        if (!p.StartsWith('/'))
        {
            return null;
        }

        return p.Split('/', StringSplitOptions.RemoveEmptyEntries);
    }
}
