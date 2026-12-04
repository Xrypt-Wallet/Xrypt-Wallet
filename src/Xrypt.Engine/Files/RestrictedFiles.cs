using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace Xrypt.Engine.Files;

/// <summary>
/// Creates files and folders for wallet material that only the current user can read: mode 0600 for files and
/// 0700 for folders on Linux and macOS. Left to the umask (often 022, giving 0644), the vault, the logs or a
/// plaintext seed backup would be readable by every local account, and the vault could be attacked offline. On
/// Windows each file gets its own protected access list (this account, SYSTEM and Administrators), so a backup
/// or export saved outside the profile does not pick up a broader inherited list.
/// </summary>
public static class RestrictedFiles
{
    public const UnixFileMode OwnerFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    public const UnixFileMode OwnerDirectory = OwnerFile | UnixFileMode.UserExecute;

    /// <summary>
    /// Paths already created or tightened for appending in this run. Later appends to such a path skip the link
    /// check and the access-list write.
    /// </summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> PreparedAppendPaths = new(StringComparer.Ordinal);

    /// <summary>Creates <paramref name="path"/> as a 0700 folder or narrows an existing one to 0700. A link to a
    /// folder is left untouched, as everywhere in this class, since a mode set through it would apply to its
    /// target. Missing folders between the home folder and <paramref name="path"/> are created 0700 as well.</summary>
    public static string EnsureDirectory(string path) => EnsureDirectory(path, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));

    /// <inheritdoc cref="EnsureDirectory(string)"/>
    /// <param name="path">The folder to create or narrow.</param>
    /// <param name="home">The home folder, below which missing parents are created owner-only.</param>
    internal static string EnsureDirectory(string path, string? home)
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path);
            return path;
        }

        CreateMissingParents(path, home);
        Directory.CreateDirectory(path, OwnerDirectory); // the mode is applied only on creation,
        if (new DirectoryInfo(path).LinkTarget is null)
        {
            File.SetUnixFileMode(path, OwnerDirectory);   // so a folder that already existed is narrowed here
        }

        return path;
    }

    /// <summary>
    /// Creates the folders missing between <paramref name="home"/> and <paramref name="path"/> as 0700, outermost
    /// first. .NET gives the mode to the last folder only and makes the others 0777 less the umask, so on a fresh
    /// account with a umask of 000 (or 002 and a shared group) a missing ~/.config would let another account rename
    /// the data folder away and plant its own. Folders that exist, and anything outside the home folder, are left
    /// as they are.
    /// </summary>
    [UnsupportedOSPlatform("windows")]
    private static void CreateMissingParents(string path, string? home)
    {
        if (string.IsNullOrEmpty(home))
        {
            return;
        }

        string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(home));
        string full = Path.GetFullPath(path);
        if (!full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            return;
        }

        var missing = new Stack<string>();
        for (string? dir = Path.GetDirectoryName(full); dir is not null && dir.Length > root.Length; dir = Path.GetDirectoryName(dir))
        {
            if (Directory.Exists(dir))
            {
                break;
            }

            missing.Push(dir);
        }

        while (missing.TryPop(out string? dir))
        {
            Directory.CreateDirectory(dir, OwnerDirectory);
        }
    }

    /// <summary>
    /// Opens <paramref name="path"/> for a fresh write as an owner-only file (0600 on Unix, a protected owner-only
    /// DACL on Windows). An existing regular file is narrowed before any byte is written, and symbolic links and
    /// reparse points are refused.
    /// </summary>
    public static FileStream OpenWrite(string path, FileMode mode = FileMode.Create) =>
        OpenOwnerOnly(path, mode, FileShare.None);

    /// <summary>Writes <paramref name="bytes"/> to an owner-only file and flushes them to the device.</summary>
    public static void WriteAllBytes(string path, ReadOnlySpan<byte> bytes)
    {
        using FileStream fs = OpenWrite(path);
        fs.Write(bytes);
        fs.Flush(flushToDisk: true);
    }

    /// <summary>Writes <paramref name="text"/> as UTF-8 without a BOM to an owner-only file.</summary>
    public static void WriteAllText(string path, string text) => WriteAllBytes(path, Encoding.UTF8.GetBytes(text));

    /// <summary>
    /// Appends UTF-8 text. The first append to a path in this run creates or narrows the file and refuses links,
    /// and that preparation repeats whenever the file has disappeared and is created again (a rotated log).
    /// Appends in between write directly.
    /// </summary>
    public static void AppendAllText(string path, string text)
    {
        bool isPrepared = PreparedAppendPaths.ContainsKey(path) && File.Exists(path) && new FileInfo(path).LinkTarget is null;
        using FileStream fs = isPrepared
            ? new FileStream(path, new FileStreamOptions { Mode = FileMode.Append, Access = FileAccess.Write, Share = FileShare.Read })
            : OpenOwnerOnly(path, FileMode.Append, FileShare.Read);
        PreparedAppendPaths[path] = true;
        fs.Write(Encoding.UTF8.GetBytes(text));
    }

    /// <summary>Narrows an existing file to owner-only (0600 on Unix, a protected ACL on Windows) where possible.
    /// Symbolic links are not followed.</summary>
    public static void Tighten(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (info.Exists && info.LinkTarget is null)
            {
                if (OperatingSystem.IsWindows())
                {
                    info.SetAccessControl(OwnerOnlyFileSecurity());
                }
                else
                {
                    File.SetUnixFileMode(path, OwnerFile);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or PlatformNotSupportedException)
        {
            // The caller's write goes ahead and reports its own failure if there is one.
        }
    }

    /// <summary>
    /// Narrows a data folder at startup for installs whose files predate these modes: <paramref name="directory"/>
    /// becomes 0700, files below it 0600 and folders 0700. Symbolic links are neither followed nor changed.
    /// </summary>
    public static void TightenTree(string directory)
    {
        if (OperatingSystem.IsWindows() || !Directory.Exists(directory) || new DirectoryInfo(directory).LinkTarget is not null)
        {
            return;
        }

        IEnumerable<FileSystemInfo> entries;
        try
        {
            File.SetUnixFileMode(directory, OwnerDirectory);
            entries = new DirectoryInfo(directory).EnumerateFileSystemInfos().ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return;
        }

        foreach (FileSystemInfo entry in entries)
        {
            if (entry.LinkTarget is not null)
            {
                continue;
            }

            if (entry is DirectoryInfo sub)
            {
                TightenTree(sub.FullName);
                continue;
            }

            try
            {
                File.SetUnixFileMode(entry.FullName, OwnerFile);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // A file that cannot be changed does not stop the rest of the sweep.
            }
        }
    }

    private static FileStream OpenOwnerOnly(string path, FileMode mode, FileShare share)
    {
        RejectLink(path);
        Tighten(path);

        if (OperatingSystem.IsWindows())
        {
            FileSystemRights rights = mode == FileMode.Append
                ? FileSystemRights.AppendData | FileSystemRights.Synchronize
                : FileSystemRights.Write | FileSystemRights.Synchronize;
            try
            {
                return FileSystemAclExtensions.Create(
                    new FileInfo(path),
                    mode,
                    rights,
                    share,
                    4096,
                    FileOptions.None,
                    OwnerOnlyFileSecurity());
            }
            catch (Exception ex) when (File.Exists(path)
                && (ex is PlatformNotSupportedException or InvalidOperationException or UnauthorizedAccessException))
            {
                // The plain open is reserved for a file that already exists, whose list Tighten has already tried
                // to set. A new file would inherit the folder's broader list, so its creation fails instead.
                return new FileStream(path, new FileStreamOptions
                {
                    Mode = mode,
                    Access = FileAccess.Write,
                    Share = share,
                });
            }
        }

        var options = new FileStreamOptions
        {
            Mode = mode,
            Access = FileAccess.Write,
            Share = share,
            UnixCreateMode = OwnerFile,
        };
        var fs = new FileStream(path, options);
        try
        {
            if (new FileInfo(path).LinkTarget is not null)
            {
                throw new IOException($"Writing through a symbolic link is not allowed ({path}).");
            }

            try
            {
                File.SetUnixFileMode(fs.SafeFileHandle, OwnerFile);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                // Some file systems behind a handle have no POSIX modes; the write continues without one.
            }

            return fs;
        }
        catch
        {
            fs.Dispose();
            throw;
        }
    }

    private static void RejectLink(string path)
    {
        if (new FileInfo(path).LinkTarget is not null || new DirectoryInfo(path).LinkTarget is not null)
        {
            throw new IOException($"Writing through a symbolic link or reparse point is not allowed ({path}).");
        }
    }

    [SupportedOSPlatform("windows")]
    private static FileSecurity OwnerOnlyFileSecurity()
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        if (identity.User is not null)
        {
            security.AddAccessRule(new FileSystemAccessRule(
                identity.User, FileSystemRights.FullControl, AccessControlType.Allow));
        }

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        return security;
    }
}
