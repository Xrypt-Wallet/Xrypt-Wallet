using System.Security.Cryptography;
using Xrypt.Engine.Logging;

namespace Xrypt.Engine.Files;

/// <summary>
/// Overwrites a file with random bytes and then deletes it, as far as the platform allows. Wear leveling on
/// SSDs and copy-on-write or journaling file systems may keep the original blocks, but the plaintext is gone
/// from every ordinary recovery path. Failures are swallowed. Links are never followed: a symbolic link or
/// reparse point is removed as a link, so a link planted in a temporary folder cannot redirect the overwrite
/// to a file elsewhere.
/// </summary>
internal static class SecureDelete
{
    /// <summary>Overwrites <paramref name="path"/> with random bytes, flushes the device and deletes the file.</summary>
    public static void File(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (IsLink(info))
            {
                System.IO.File.Delete(path); // the link goes and its target stays
                return;
            }

            // A read-only file cannot be opened for writing (Windows also refuses to delete it, and elsewhere a
            // non-root account cannot write it), so it would survive intact without clearing the flag.
            if (info.Exists && (info.Attributes & FileAttributes.ReadOnly) != 0)
            {
                System.IO.File.SetAttributes(path, info.Attributes & ~FileAttributes.ReadOnly);
            }

            if (info.Exists)
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);

                // The path was a regular file a moment earlier. If it has become a link, the open may have
                // reached someone else's file, and since nothing is written yet that file is spared and the
                // link removed. .NET always follows links on open, so this narrows the race rather than closing
                // it; in a session folder only this account can write to, there is nobody to race.
                if (IsLink(new FileInfo(path)))
                {
                    fs.Dispose();
                    System.IO.File.Delete(path);
                    return;
                }

                // Uses the length of the open stream, which covers growth since the size was first read.
                byte[] noise = new byte[81920];
                long remaining = fs.Length;
                while (remaining > 0)
                {
                    RandomNumberGenerator.Fill(noise);
                    int chunk = (int)Math.Min(noise.Length, remaining);
                    fs.Write(noise, 0, chunk);
                    remaining -= chunk;
                }

                fs.Flush(flushToDisk: true);
            }

            System.IO.File.Delete(path);
        }
        catch
        {
            // Deleting the parent folder may still remove it.
        }
    }

    /// <summary>Removes a temporary file that a write left behind or gave up on: it is overwritten as
    /// <see cref="File"/> does, and deleted plainly if the overwrite could not remove it (a full copy-on-write disk,
    /// for example), so the name is free afterwards whenever the system allows. Failures are swallowed.</summary>
    public static void Discard(string path)
    {
        // File.Exists follows a link and reads a dangling one as no file, which would keep the name taken for every
        // later write; File removes any link as a link.
        if (System.IO.File.Exists(path) || HasLinkAt(path))
        {
            File(path);
        }

        try
        {
            if (System.IO.File.Exists(path))
            {
                System.IO.File.Delete(path);
            }
        }
        catch
        {
            // The next write of that name shreds it again.
        }
    }

    /// <summary>Returns true when a symbolic link (or junction) is at <paramref name="path"/>, also one whose target is
    /// missing.</summary>
    private static bool HasLinkAt(string path)
    {
        try
        {
            return new FileInfo(path).LinkTarget is not null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>Returns true for a symbolic link, a junction or any other reparse point, whatever its target.</summary>
    internal static bool IsLink(FileSystemInfo info)
    {
        try
        {
            return info.LinkTarget is not null || (info.Attributes & FileAttributes.ReparsePoint) != 0;
        }
        catch
        {
            return true; // undecidable, so treated as a link and its target left alone
        }
    }

    /// <summary>Overwrites every file below <paramref name="dir"/> and removes the folder. Links are neither
    /// entered nor overwritten, and when <paramref name="dir"/> is itself a link only the link is removed.</summary>
    /// <returns>True when the folder no longer exists afterwards.</returns>
    public static bool Directory(string dir)
    {
        try
        {
            var root = new DirectoryInfo(dir);
            if (IsLink(root))
            {
                root.Delete(recursive: false); // removes the link alone
                return !root.Exists;
            }

            // Skipping reparse points hides linked files and folders (.NET reports Unix symbolic links as reparse
            // points) and keeps the walk out of them. The recursive delete below removes such a link as a link.
            var options = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                AttributesToSkip = FileAttributes.ReparsePoint,
                IgnoreInaccessible = true,
            };
            foreach (string file in System.IO.Directory.EnumerateFiles(dir, "*", options))
            {
                File(file);
            }
        }
        catch (Exception ex)
        {
            Log.Warn($"Listing a folder to shred it failed: {ex.GetType().Name}");
        }

        try
        {
            System.IO.Directory.Delete(dir, recursive: true);
        }
        catch
        {
            // The return value reports whether the folder survived.
        }

        return !System.IO.Directory.Exists(dir);
    }
}
