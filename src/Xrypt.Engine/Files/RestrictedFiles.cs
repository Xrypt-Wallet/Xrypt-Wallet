using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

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
    /// <summary>Reads a small local document from one handle. Check size before allocation and refuse a growing file.</summary>
    public static string ReadBoundedText(string path, int maxBytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxBytes);
        using FileStream input = File.OpenRead(path);
        long size = input.Length;
        if (size > maxBytes)
        {
            throw new IOException("The file exceeds the size limit.");
        }

        byte[] bytes = new byte[(int)size];
        input.ReadExactly(bytes);
        if (input.ReadByte() != -1)
        {
            throw new IOException("The file changed while it was being read.");
        }

        using var reader = new StreamReader(new MemoryStream(bytes, writable: false));
        return reader.ReadToEnd();
    }

    public const UnixFileMode OwnerFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    public const UnixFileMode OwnerDirectory = OwnerFile | UnixFileMode.UserExecute;

    /// <summary>
    /// Paths already created or tightened for appending in this run. Later appends to such a path skip the link
    /// check and the access-list write.
    /// </summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> PreparedAppendPaths = new(StringComparer.Ordinal);

    /// <summary>Test hook that stands in for the owner lookup of a seed backup on Linux and macOS; null means the
    /// owner cannot be read.</summary>
    internal static readonly AsyncLocal<Func<string, uint?>?> UnixOwnerForTesting = new();

    /// <summary>Test hook that makes a seed backup's mode stay as it was, as on a file system that keeps no modes.</summary>
    internal static readonly AsyncLocal<bool> ModesIgnoredForTesting = new();

    /// <summary>Test hook run on Linux and macOS between the link check and the open of <see cref="OpenWrite"/>, where
    /// another program could put a link in place of the file.</summary>
    internal static readonly AsyncLocal<Action<string>?> BeforeOpenForTesting = new();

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
    /// Writes <paramref name="text"/> (UTF-8 without a BOM, flushed to the device) for a plaintext seed backup, to a
    /// file that no other account can read. Unlike <see cref="WriteAllText"/>, nothing is written when that cannot be
    /// established: a file of another account, or one whose access list or mode cannot be narrowed and read back, is
    /// refused with <see cref="NotPrivateException"/> and keeps its content. A file system that keeps no permissions
    /// at all (FAT and exFAT, as on most USB drives) has none to narrow, and a file there is as private as the drive.
    /// </summary>
    public static void WriteAllTextPrivate(string path, string text)
    {
        RejectLink(path);
        bool existed = File.Exists(path);
        using FileStream fs = OperatingSystem.IsWindows() ? OpenPrivateWindows(path, existed) : OpenPrivateUnix(path, existed);
        fs.SetLength(0);
        fs.Write(Encoding.UTF8.GetBytes(text));
        fs.Flush(flushToDisk: true);
    }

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

        // A fresh write opens without truncating and empties the file only after the link check below, made while the
        // file is open. Opened with truncation, a link put in place after the check above would have emptied the file
        // it points to before anything could refuse it.
        bool emptyAfterCheck = mode == FileMode.Create;
        var options = new FileStreamOptions
        {
            Mode = emptyAfterCheck ? FileMode.OpenOrCreate : mode,
            Access = FileAccess.Write,
            Share = share,
            UnixCreateMode = OwnerFile,
        };
        BeforeOpenForTesting.Value?.Invoke(path);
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

            if (emptyAfterCheck)
            {
                fs.SetLength(0);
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

    /// <summary>
    /// Opens a seed backup on Windows for <see cref="WriteAllTextPrivate"/>, without truncating it. Changing and
    /// reading the access list are asked for at the open, so a file whose list this account may not change is refused
    /// there. On a volume that keeps access lists, an existing file must be owned by this account (or SYSTEM or
    /// Administrators) and then gets the owner-only list, and the list and the owner are read back and checked. A new
    /// file is created with that list.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static FileStream OpenPrivateWindows(string path, bool existed)
    {
        FileStream fs = FileSystemAclExtensions.Create(
            new FileInfo(path),
            existed ? FileMode.Open : FileMode.CreateNew,
            FileSystemRights.Write | FileSystemRights.ReadPermissions | FileSystemRights.ChangePermissions | FileSystemRights.Synchronize,
            FileShare.None,
            4096,
            FileOptions.None,
            OwnerOnlyFileSecurity());
        try
        {
            if (KeepsAccessLists(fs.SafeFileHandle) && !MadeOwnerOnly(fs, existed))
            {
                throw new NotPrivateException();
            }

            return fs;
        }
        catch
        {
            DiscardOpened(fs, path, existed);
            throw;
        }
    }

    /// <summary>Gives an open seed backup the owner-only list where it existed before, and returns whether its list and
    /// owner now let no other account in. Another account's file is refused before its list is changed.</summary>
    [SupportedOSPlatform("windows")]
    private static bool MadeOwnerOnly(FileStream fs, bool existed)
    {
        try
        {
            HashSet<SecurityIdentifier> allowed = OwnerOnlySids();
            if (existed)
            {
                if (fs.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !allowed.Contains(owner))
                {
                    return false; // its owner could always give itself access again
                }

                fs.SetAccessControl(OwnerOnlyFileSecurity());
            }

            return IsOwnerOnly(fs.GetAccessControl(), allowed);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or NotSupportedException)
        {
            return false;
        }
    }

    /// <summary>Returns whether <paramref name="security"/> lets in no one outside <paramref name="allowed"/>: a protected
    /// list (nothing inherited) whose every allow entry names one of them, with one of them as owner.</summary>
    [SupportedOSPlatform("windows")]
    private static bool IsOwnerOnly(FileSecurity security, HashSet<SecurityIdentifier> allowed)
    {
        if (!security.AreAccessRulesProtected
            || security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner
            || !allowed.Contains(owner))
        {
            return false;
        }

        foreach (FileSystemAccessRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow
                && (rule.IdentityReference is not SecurityIdentifier sid || !allowed.Contains(sid)))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Returns the accounts that <see cref="OwnerOnlyFileSecurity"/> lets in: this account, SYSTEM and
    /// Administrators.</summary>
    [SupportedOSPlatform("windows")]
    private static HashSet<SecurityIdentifier> OwnerOnlySids()
    {
        var allowed = new HashSet<SecurityIdentifier>
        {
            new(WellKnownSidType.LocalSystemSid, null),
            new(WellKnownSidType.BuiltinAdministratorsSid, null),
        };
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        if (identity.User is not null)
        {
            allowed.Add(identity.User);
        }

        return allowed;
    }

    /// <summary>Returns whether the volume of <paramref name="file"/> keeps and enforces access lists (NTFS and ReFS do,
    /// FAT and exFAT do not). A volume that does not answer counts as keeping them, so the list is still checked.</summary>
    [SupportedOSPlatform("windows")]
    private static bool KeepsAccessLists(SafeFileHandle file) =>
        !GetVolumeInformationByHandleW(file, IntPtr.Zero, 0, IntPtr.Zero, IntPtr.Zero, out uint flags, IntPtr.Zero, 0)
        || (flags & FilePersistentAcls) != 0;

    /// <summary>FILE_PERSISTENT_ACLS from winnt.h: the volume preserves and enforces access lists.</summary>
    private const uint FilePersistentAcls = 0x0000_0008;

    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeInformationByHandleW(
        SafeFileHandle file,
        IntPtr volumeName,
        uint volumeNameSize,
        IntPtr serialNumber,
        IntPtr maximumComponentLength,
        out uint fileSystemFlags,
        IntPtr fileSystemName,
        uint fileSystemNameSize);

    /// <summary>
    /// Opens a seed backup on Linux and macOS for <see cref="WriteAllTextPrivate"/>, without truncating it, and narrows
    /// it to 0600 through the open handle. A file whose mode does not come out as 0600 is accepted only when this
    /// account owns it, as on a file system that keeps no modes (FAT and exFAT, mounted for this account). A file of
    /// another account is refused, since its owner could change the mode back whatever it is set to here.
    /// </summary>
    [UnsupportedOSPlatform("windows")]
    private static FileStream OpenPrivateUnix(string path, bool existed)
    {
        var options = new FileStreamOptions
        {
            Mode = existed ? FileMode.Open : FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
        };
        if (!existed)
        {
            options.UnixCreateMode = OwnerFile;
        }

        var fs = new FileStream(path, options);
        try
        {
            if (new FileInfo(path).LinkTarget is not null)
            {
                throw new IOException($"Writing through a symbolic link is not allowed ({path}).");
            }

            // A chmod that worked proves that this account owns the file, except for root, which can narrow anyone's file
            // and leave its owner with access. Where the mode did not stick, the file must be this account's and lie on a
            // file system that keeps no modes at all (a USB drive formatted FAT or exFAT), not on one that only ignored
            // this call (a network share, or a mount whose umask leaves every file readable).
            bool narrowed = NarrowedToOwner(fs.SafeFileHandle);
            if ((!narrowed || Rpc.SessionSweeper.EffectiveUid() == 0)
                && (UnixOwner(path) != Rpc.SessionSweeper.EffectiveUid() || (!narrowed && !ModelessFileSystem.Holds(path))))
            {
                throw new NotPrivateException();
            }

            return fs;
        }
        catch
        {
            DiscardOpened(fs, path, existed);
            throw;
        }
    }

    /// <summary>Sets 0600 on the open file and returns whether its mode reads back without group or other bits. Fails
    /// on a file of another account, and on a file system without modes.</summary>
    [UnsupportedOSPlatform("windows")]
    private static bool NarrowedToOwner(SafeFileHandle file)
    {
        if (ModesIgnoredForTesting.Value)
        {
            return false;
        }

        try
        {
            File.SetUnixFileMode(file, OwnerFile);
            return (File.GetUnixFileMode(file) & ~OwnerDirectory) == 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    /// <summary>Returns the owner uid of <paramref name="path"/>, or null when it cannot be read.</summary>
    [UnsupportedOSPlatform("windows")]
    private static uint? UnixOwner(string path) =>
        UnixOwnerForTesting.Value is { } stand ? stand(path) : Rpc.SessionSweeper.OwnerUidOf(path);

    /// <summary>Closes a seed backup that is refused, and removes it when this call created it (it is still empty).</summary>
    private static void DiscardOpened(FileStream fs, string path, bool existed)
    {
        fs.Dispose();
        if (existed)
        {
            return;
        }

        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // An empty file left behind holds nothing.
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

/// <summary>Thrown by <see cref="RestrictedFiles.WriteAllTextPrivate"/> when the file could not be made readable by this
/// account alone. Nothing was written to it.</summary>
public sealed class NotPrivateException : IOException
{
    public NotPrivateException()
        : base("Other accounts on this computer could read that file, so nothing was written to it.")
    {
    }
}
