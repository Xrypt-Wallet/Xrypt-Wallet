using System.Runtime.Versioning;

namespace Xrypt.Engine.Files;

/// <summary>
/// Creates a folder that a browser or the desktop reads from (a native messaging host folder, the folder of desktop
/// entries) without changing any folder that already exists. On Linux and macOS each folder missing between the home
/// folder and the path, and the path itself, is created 0700, so that on a fresh account with a umask of 000 (or 002
/// and a shared group) another account cannot replace the file written there. Unlike
/// <see cref="RestrictedFiles.EnsureDirectory(string)"/>, a folder that exists keeps its mode, since it may belong to
/// the browser or the desktop. Missing folders above the path outside the home folder get the system's default mode.
/// </summary>
internal static class OwnerOnlyFolders
{
    /// <summary>Creates <paramref name="path"/> and the folders missing above it, owner-only where this call creates
    /// them below <paramref name="home"/> and for <paramref name="path"/> itself. Nothing that exists is changed.</summary>
    public static void CreateMissing(string path, string? home)
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path);
            return;
        }

        CreateMissingUnix(path, home);
    }

    [UnsupportedOSPlatform("windows")]
    private static void CreateMissingUnix(string path, string? home)
    {
        string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var missing = new Stack<string>();
        if (!string.IsNullOrEmpty(home))
        {
            string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(home));
            if (full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                // A link to a folder counts as existing, so neither it nor its target is touched.
                for (string? dir = full; dir is not null && dir.Length > root.Length && !Directory.Exists(dir); dir = Path.GetDirectoryName(dir))
                {
                    missing.Push(dir);
                }
            }
        }

        while (missing.TryPop(out string? dir))
        {
            Directory.CreateDirectory(dir, RestrictedFiles.OwnerDirectory); // the mode is applied only on creation
        }

        Directory.CreateDirectory(full, RestrictedFiles.OwnerDirectory); // a path outside the home folder, or already there
    }
}
