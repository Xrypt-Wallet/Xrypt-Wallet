namespace Xrypt.Engine.Provisioning;

/// <summary>
/// Tracks the folders an in-app installer writes to in this process. An <c>install.json</c> counts only for a
/// program under one of them. Anywhere else, anyone who can write the folder could have created it, so the
/// program beside it is treated as a copy the user supplied and must pass <see cref="ReleaseVerifier"/>.
/// </summary>
internal sealed class ManagedInstallRoots
{
    private const int MaxLinkDepth = 16;

    private static readonly StringComparison PathComparison =
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    private readonly object _gate = new();
    private string[] _roots = [];

    /// <summary>Adds a folder that installs go under. Adding a known folder again has no effect.</summary>
    /// <exception cref="ArgumentException">The folder is not a full path.</exception>
    public void Add(string installRoot)
    {
        if (string.IsNullOrWhiteSpace(installRoot) || !Path.IsPathFullyQualified(installRoot))
        {
            throw new ArgumentException("The install folder must be a full path.", nameof(installRoot));
        }

        string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(installRoot));
        lock (_gate)
        {
            if (!_roots.Any(known => string.Equals(known, root, PathComparison)))
            {
                Volatile.Write(ref _roots, [.. _roots, root]);
            }
        }
    }

    /// <summary>
    /// Returns true when <paramref name="path"/> lies inside one of the folders both by name and by location:
    /// every link on the way down (the file itself or a folder above it) must resolve to a place inside the
    /// same folder. A name that merely starts like the folder (<c>monero-cli-other</c>) is outside it, and so
    /// is anything that cannot be resolved.
    /// </summary>
    public bool Contains(string path)
    {
        string full;
        try
        {
            full = Path.GetFullPath(OrdinaryName(path));
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException or System.Security.SecurityException)
        {
            return false;
        }

        foreach (string root in Volatile.Read(ref _roots))
        {
            if (IsBelow(full, root) && LinksStayBelow(full, root, depth: 0))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Removes a Windows <c>\\?\C:\...</c> prefix (a link target may carry one) so the path compares
    /// with the ordinary names the roots are stored under. The prefix must go before the path is made full,
    /// because with it the <c>..</c> parts would remain and could climb out of an apparent root.</summary>
    private static string OrdinaryName(string path) =>
        OperatingSystem.IsWindows() ? ReleaseVerifier.WithoutDevicePrefix(path) : path;

    private static bool IsBelow(string full, string root)
    {
        string prefix = Path.EndsInDirectorySeparator(root) ? root : root + Path.DirectorySeparatorChar;
        return string.Equals(full, root, PathComparison) || full.StartsWith(prefix, PathComparison);
    }

    /// <summary>Returns whether every link between <paramref name="path"/> and <paramref name="root"/> resolves
    /// inside the root, recursively for the links along each target.</summary>
    private static bool LinksStayBelow(string path, string root, int depth)
    {
        if (depth > MaxLinkDepth)
        {
            return false;
        }

        bool leaf = true;
        for (string? at = path; at is not null && !string.Equals(at, root, PathComparison); at = Path.GetDirectoryName(at), leaf = false)
        {
            string resolved;
            try
            {
                FileSystemInfo info = leaf && !Directory.Exists(at) ? new FileInfo(at) : new DirectoryInfo(at);
                if (info.LinkTarget is null)
                {
                    continue;
                }

                FileSystemInfo? target = info.ResolveLinkTarget(returnFinalTarget: false);
                if (target is null)
                {
                    return false; // the link vanished between two reads, so something is changing it
                }

                resolved = Path.GetFullPath(OrdinaryName(target.FullName));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException
                                           or System.Security.SecurityException)
            {
                return false;
            }

            if (!IsBelow(resolved, root) || !LinksStayBelow(resolved, root, depth + 1))
            {
                return false;
            }
        }

        return true;
    }
}
