using System.Runtime.InteropServices;

namespace Xrypt.Engine.Files;

/// <summary>
/// Replaces a file atomically for the vault and the sync cache. A finished, flushed temporary file takes the
/// target's name, and the version it displaced is then overwritten in place.
///
/// A bare rename releases the displaced blocks untouched, which would leave every earlier vault in free space:
/// a record of which slot changed and, after a duress wipe, the wiped slot itself. To prevent that, the swap
/// keeps the displaced file under a second name (Windows renames it, Unix adds a hard link to the same blocks)
/// and fills it with random bytes before deleting it. A file system without hard links falls back to the bare
/// swap. Copy-on-write file systems, SSD wear leveling and volume snapshots can still retain old blocks.
///
/// On Unix the second name points at the live file until the rename happens, and an interrupted write leaves
/// it that way. Such a name is therefore only unlinked, because overwriting it would destroy the vault; a
/// leftover second name is overwritten only when its bytes differ from the live file.
///
/// The displaced version is overwritten only when its waiting name is the sole name of those blocks. A copy
/// made as a hard link (<c>ln</c>, <c>cp -al</c>, <c>mklink /H</c>) shares the blocks, so in that case the
/// name is unlinked and the other names keep their content (<see cref="ShredPrevious"/>).
/// </summary>
internal static class AtomicReplace
{
    /// <summary>Returns the name the displaced version waits under between the swap and the overwrite.</summary>
    public static string PreviousPath(string path) => path + ".prev";

    /// <summary>
    /// Test hook that replaces the link-count lookup (null means unreadable). A test needs a hard link to observe
    /// the displaced blocks, and that link is itself a second name, so the overwrite test reports one name here.
    /// The value flows with the caller, so parallel tests do not see it.
    /// </summary>
    internal static readonly AsyncLocal<Func<string, int?>?> LinkCountForTesting = new();

    /// <summary>Test hook that throws part way through a swap, after the live file is moved aside or before the
    /// new file is renamed into place.</summary>
    internal static readonly AsyncLocal<Action<string, string, string>?> FaultAfterBackupForTesting = new();

    /// <summary>Test hook called with the folder and the outcome each time a folder is synced (Unix).</summary>
    internal static readonly AsyncLocal<Action<string, bool>?> FolderSyncedForTesting = new();

    /// <summary>Test hook that makes every folder flush report failure (Unix), as a file system that refuses it would.</summary>
    internal static readonly AsyncLocal<bool> FailFolderSyncForTesting = new();

    /// <summary>Test hook: true for a kept copy that another program holds open, which <see cref="ShredReplacedCopy"/>
    /// (and a restore that failed) then leaves as it is.</summary>
    internal static readonly AsyncLocal<Func<string, bool>?> CopyHeldForTesting = new();

    /// <summary>
    /// Moves the complete, flushed <paramref name="written"/> into place at <paramref name="path"/> and then
    /// overwrites the version it displaced. If the swap breaks after the old version was already moved aside,
    /// the new file is still put in place and the call returns normally, so the disk matches what the caller
    /// believes (a new password applies, a duress wipe takes effect at once). In every other failure
    /// <paramref name="path"/> keeps the old file and the exception propagates.
    /// </summary>
    /// <param name="written">The complete, flushed new version.</param>
    /// <param name="path">The live file.</param>
    /// <param name="requireDurable">Whether the displaced version, and an earlier one still waiting under its second
    /// name, are overwritten only after the folder flush succeeds. A write that carries a duress wipe passes false:
    /// there the displaced version holds the wiped profile, and an earlier one left waiting would otherwise keep the
    /// second name taken, so the displaced version would lose its last name without being overwritten.</param>
    public static void Replace(string written, string path, bool requireDurable = true)
    {
        string previous = PreviousPath(path);
        bool hasPrevious = false;
        try
        {
            if (File.Exists(path))
            {
                ClearReadOnly(path);
                DiscardPrevious(path, requireDurable); // frees the name if an interrupted write left something there
                hasPrevious = OperatingSystem.IsWindows() ? ReplaceKeepingPrevious(written, path, previous) : LinkThenRename(written, path, previous);
            }
            else
            {
                File.Move(written, path);
            }
        }
        catch
        {
            if (!CompleteAfterFailure(written, path, previous, requireDurable))
            {
                throw;
            }

            return; // the new version is in place and the displaced one is shredded
        }

        // The rename is made durable before the displaced version is overwritten. Otherwise a power cut could leave
        // the overwrite on disk but not the rename: the name would then point at noise, and the new version would
        // exist only under its temporary name. When the flush fails (Linux and macOS report it; Windows has no such
        // call), the displaced version is kept, because overwriting it then could cost both versions. A later write,
        // once its flush succeeds, or a duress wipe removes it.
        if (!IsFolderDurable(path) && requireDurable)
        {
            return;
        }

        if (hasPrevious)
        {
            ShredPrevious(previous);
        }
        else
        {
            DiscardPrevious(path, requireDurable); // clears a leftover from a time the name was free (ReplaceFile error 1177)
        }
    }

    /// <summary>Takes the read-only attribute off a file that is about to be replaced or written in place. A backup tool or
    /// a disc brings it along, and Windows then refuses the swap: the wrong-password count could not be saved, so no
    /// password would be tried, and a duress wipe would never reach the disk. A link is left alone, and a failure shows in
    /// the write that follows.</summary>
    internal static void ClearReadOnly(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (info.Exists && !SecureDelete.IsLink(info) && (info.Attributes & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(path, info.Attributes & ~FileAttributes.ReadOnly);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The swap or the write fails then, and its caller says so.
        }
    }

    /// <summary>Returns whether a rename in the folder of <paramref name="path"/> can be relied on to survive a power
    /// cut: the folder flush succeeded, or the system is Windows, which has no folder flush and journals the
    /// rename.</summary>
    private static bool IsFolderDurable(string path) => SyncFolder(path) || OperatingSystem.IsWindows();

    /// <summary>
    /// Destroys the displaced version at <paramref name="previous"/>. When that name is the only one, the file is
    /// overwritten in place and deleted. When other names exist they belong to someone's copy, so only this name
    /// is removed. A symbolic link is removed as a link. An unreadable count is treated as a single name, because
    /// the duress wipe depends on the overwrite and a hard-linked copy is the less likely case. Failures are
    /// swallowed.
    /// </summary>
    internal static void ShredPrevious(string previous)
    {
        try
        {
            if (SecureDelete.IsLink(new FileInfo(previous)))
            {
                File.Delete(previous); // removes the link and leaves its target alone; a missing name is a no-op
                return;
            }

            int? nameCount = LinkCountForTesting.Value is { } count ? count(previous) : FileLinks.Read(previous)?.Count;
            if (nameCount > 1)
            {
                File.Delete(previous);
                return;
            }

            SecureDelete.File(previous);
        }
        catch
        {
            // The next write retries.
        }
    }

    /// <summary>
    /// Destroys a vault copy that a restore kept alongside the live one (<c>wallets.dat.replaced-*</c>) during a
    /// duress wipe. Unlike <see cref="ShredPrevious"/>, such a copy is overwritten even when it has other names,
    /// as any earlier vault must be. The one exception is a name that still points at the live vault at
    /// <paramref name="livePath"/> (left by a restore interrupted between its link and its rename); that name is
    /// only unlinked. A single-name copy cannot be the live vault and is overwritten directly, and a copy with an
    /// unreadable count is overwritten unless its bytes match the live file. With several names the identities
    /// are compared, and an unreadable live file is resolved in favor of keeping the vault. A symbolic link is
    /// removed as a link. Failures are swallowed.
    /// </summary>
    /// <param name="copy">The kept copy.</param>
    /// <param name="livePath">The live vault.</param>
    /// <param name="spareOtherNames">Set when the user deletes the copies: a copy that has other names is then only
    /// unlinked, since such a name is a backup of the user's own (<c>ln</c>, <c>cp -al</c>, <c>mklink /H</c>).</param>
    internal static void ShredReplacedCopy(string copy, string livePath, bool spareOtherNames = false)
    {
        try
        {
            if (CopyHeldForTesting.Value?.Invoke(copy) == true)
            {
                return;
            }

            if (SecureDelete.IsLink(new FileInfo(copy)))
            {
                File.Delete(copy);
                return;
            }

            FileLinks.Info? links = LinkCountForTesting.Value is { } count
                ? (count(copy) is { } c
                    ? (FileLinks.Read(copy) is { } real ? real with { Count = c } : new FileLinks.Info(c, string.Empty))
                    : null)
                : FileLinks.Read(copy);

            if (links is null)
            {
                if (File.Exists(livePath) && SameContent(copy, livePath))
                {
                    File.Delete(copy); // the count is unknown, so matching bytes protect the live file
                    return;
                }
            }
            else if (links.Value.Count > 1
                     && (spareOtherNames
                         || (File.Exists(livePath) && (FileLinks.Read(livePath) is not { } live || live.Identity == links.Value.Identity))))
            {
                File.Delete(copy); // a second name of the vault, or of a backup to spare: only the name goes
                return;
            }

            SecureDelete.File(copy);
        }
        catch
        {
            // Silent and best effort, like the wipe that calls it.
        }
    }

    /// <summary>
    /// Clears the <see cref="PreviousPath"/> name that an interrupted write left beside <paramref name="path"/>.
    /// An earlier version is overwritten (subject to the name check in <see cref="ShredPrevious"/>); a second
    /// name of the live file, or a file with the same bytes, is only unlinked. Failures are swallowed.
    /// </summary>
    /// <param name="path">The live file.</param>
    /// <param name="requireDurable">Whether an earlier version is overwritten only after the folder flush succeeds
    /// (see <see cref="Replace"/>). A duress wipe passes false: there the earlier version holds the wiped profile.</param>
    public static void DiscardPrevious(string path, bool requireDurable = true)
    {
        string previous = PreviousPath(path);
        try
        {
            // Links are removed as links, dangling ones included. The byte comparison below would follow the
            // link, fail on a missing target and leave the name occupied for every later write.
            if (SecureDelete.IsLink(new FileInfo(previous)))
            {
                File.Delete(previous);
                return;
            }

            if (!File.Exists(previous))
            {
                return;
            }

            if (File.Exists(path) && SameContent(previous, path))
            {
                File.Delete(previous);
                return;
            }

            // A live file whose rename may not have reached the disk yet could still come back as this earlier version
            // after a power cut, so it is kept until the folder flush succeeds.
            if (requireDurable && !IsFolderDurable(path))
            {
                return;
            }

            ShredPrevious(previous);
        }
        catch
        {
            // The next write retries.
        }
    }

    /// <summary>Swaps on Windows with ReplaceFile, which keeps the displaced file (renamed, so the same clusters)
    /// at <paramref name="previous"/>. Returns false when it had to swap without keeping it.</summary>
    private static bool ReplaceKeepingPrevious(string written, string path, string previous)
    {
        try
        {
            FaultAfterBackupForTesting.Value?.Invoke(written, path, previous);
            File.Replace(written, path, previous);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && File.Exists(path) && File.Exists(written))
        {
            // Nothing was moved, so swap without a backup and skip the overwrite.
            File.Replace(written, path, destinationBackupFileName: null);
            return false;
        }
    }

    /// <summary>Swaps on Unix by hard-linking the old blocks to <paramref name="previous"/> and then renaming. A
    /// file system without hard links gets the rename only (a .NET backup there would be a copy, and overwriting
    /// a copy reaches nothing). Returns false when no link was made.</summary>
    private static bool LinkThenRename(string written, string path, string previous)
    {
        bool isLinked = link(NullTerminated(path), NullTerminated(previous)) == 0;
        FaultAfterBackupForTesting.Value?.Invoke(written, path, previous);
        File.Move(written, path, overwrite: true); // rename(2) is atomic and the target name never disappears
        return isLinked;
    }

    /// <summary>Flushes the folder that holds <paramref name="path"/> on Linux and macOS, so that a rename in it is on
    /// disk. Windows has no such call for a folder. Best effort; returns whether the flush succeeded.</summary>
    internal static bool SyncFolder(string path)
    {
        if (OperatingSystem.IsWindows() || Path.GetDirectoryName(Path.GetFullPath(path)) is not { } folder)
        {
            return false;
        }

        bool isSynced = false;
        int fd = -1;
        try
        {
            // O_RDONLY | O_CLOEXEC, whose value differs between Linux and macOS, so no backend inherits the handle.
            fd = open(NullTerminated(folder), OperatingSystem.IsMacOS() ? 0x0100_0000 : 0x0008_0000);
            isSynced = fd >= 0 && fsync(fd) == 0;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // No libc to call: the rename still happened, only its durability is left to the system.
        }
        finally
        {
            if (fd >= 0)
            {
                _ = close(fd);
            }
        }

        isSynced &= !FailFolderSyncForTesting.Value;
        FolderSyncedForTesting.Value?.Invoke(folder, isSynced);
        return isSynced;
    }

    /// <summary>Encodes a path for libc as UTF-8 with a trailing zero byte.</summary>
    private static byte[] NullTerminated(string path) => System.Text.Encoding.UTF8.GetBytes(path + "\0");

    [DllImport("libc", SetLastError = true)]
    private static extern int link(byte[] existing, byte[] newName);

    [DllImport("libc", SetLastError = true)]
    private static extern int open(byte[] path, int flags);

    [DllImport("libc", SetLastError = true)]
    private static extern int fsync(int fd);

    [DllImport("libc", SetLastError = true)]
    private static extern int close(int fd);

    /// <summary>
    /// Recovers after a failed swap. ReplaceFile on Windows can stop part way (error 1177) with the old file at
    /// <paramref name="previous"/> and the new one still under its temporary name. The new file is then moved
    /// into place, the old one shredded and true returned, so the write completes and the caller is told so.
    /// Rolling back instead would leave a duress wipe pending until a retry, and a failed rollback could split
    /// the caller's view from the disk. The old version is restored, with false returned, only if that move
    /// fails. When <paramref name="path"/> still exists nothing was swapped: the temporary file is overwritten and
    /// deleted, any
    /// second name a failed Unix rename left on the live file is unlinked, and false is returned.
    /// </summary>
    private static bool CompleteAfterFailure(string written, string path, string previous, bool requireDurable)
    {
        try
        {
            if (!File.Exists(path))
            {
                if (File.Exists(written))
                {
                    try
                    {
                        File.Move(written, path);
                        if (IsFolderDurable(path) || !requireDurable)
                        {
                            ShredPrevious(previous); // kept otherwise, as in Replace
                        }

                        return true;
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        // The move failed, so the old version is restored below.
                    }
                }

                if (!File.Exists(path) && File.Exists(previous))
                {
                    File.Move(previous, path);
                }

                return false;
            }

            SecureDelete.Discard(written); // a complete new version, the other slot included, so not merely unlinked
            DiscardPrevious(path);
        }
        catch
        {
            // The caller rethrows the original failure.
        }

        return false;
    }

    /// <summary>Returns true when both files hold identical bytes, which two names of one file always do.</summary>
    private static bool SameContent(string a, string b)
    {
        const FileShare Share = FileShare.ReadWrite | FileShare.Delete;
        using var first = new FileStream(a, FileMode.Open, FileAccess.Read, Share);
        using var second = new FileStream(b, FileMode.Open, FileAccess.Read, Share);
        if (first.Length != second.Length)
        {
            return false;
        }

        byte[] left = new byte[1 << 20];
        byte[] right = new byte[1 << 20];
        while (true)
        {
            int read = first.ReadAtLeast(left, left.Length, throwOnEndOfStream: false);
            if (read == 0)
            {
                return true;
            }

            second.ReadExactly(right, 0, read);
            if (!left.AsSpan(0, read).SequenceEqual(right.AsSpan(0, read)))
            {
                return false;
            }
        }
    }
}
