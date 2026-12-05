using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;

namespace Xrypt.Engine.Files;

/// <summary>
/// Tells whether a file lies on a file system that keeps no Unix permissions at all (FAT, exFAT, NTFS through a driver,
/// optical media), as on most USB drives. A seed backup there cannot be made owner-only, and is as private as the drive
/// is while it is plugged in. A file system that merely refused a mode (a network share, a mount whose options give
/// every file the same mode) is not one of these, and the file system of a path that cannot be read counts as one that
/// keeps modes. The names come from the mount table: <c>/proc/self/mountinfo</c> on Linux, <c>mount</c> on macOS.
/// </summary>
internal static partial class ModelessFileSystem
{
    /// <summary>Test hook that answers for a path in place of the mount table.</summary>
    internal static readonly AsyncLocal<Func<string, bool>?> ForTesting = new();

    private static readonly HashSet<string> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        "vfat", "msdos", "exfat", "ntfs", "ntfs3", "fuseblk", "fuse.ntfs-3g", "fuse.exfat", "udf", "iso9660", "cd9660",
    };

    /// <summary>Returns whether the file system that holds <paramref name="path"/> keeps no modes.</summary>
    public static bool Holds(string path)
    {
        if (ForTesting.Value is { } stand)
        {
            return stand(path);
        }

        try
        {
            string full = Money.KeptWalletFiles.RealPath(path); // the mount of where the file really is, not of a link to it
            string? type = OperatingSystem.IsLinux()
                ? LinuxType(File.ReadLines("/proc/self/mountinfo"), full)
                : OperatingSystem.IsMacOS() ? MacType(MountOutput(), full) : null;
            return type is not null && Names.Contains(type);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    /// <summary>Returns the type of the file system mounted deepest above <paramref name="path"/> from lines of
    /// <c>/proc/self/mountinfo</c>, where the fifth field is the mount point and the type follows the " - " marker. A later
    /// line wins at the same mount point, since it hides the earlier one.</summary>
    internal static string? LinuxType(IEnumerable<string> lines, string path)
    {
        string? bestMount = null;
        string? bestType = null;
        foreach (string line in lines)
        {
            int marker = line.IndexOf(" - ", StringComparison.Ordinal);
            if (marker < 0)
            {
                continue;
            }

            string[] head = line[..marker].Split(' ');
            string[] tail = line[(marker + 3)..].Split(' ');
            if (head.Length < 5 || tail.Length < 1)
            {
                continue;
            }

            string mount = Unescape(head[4]);
            if (IsUnder(path, mount) && (bestMount is null || mount.Length >= bestMount.Length))
            {
                bestMount = mount;
                bestType = tail[0];
            }
        }

        return bestType;
    }

    /// <summary>Returns the type of the file system mounted deepest above <paramref name="path"/> from the lines of
    /// <c>mount</c> on macOS: <c>/dev/disk4s1 on /Volumes/USB (msdos, local, ...)</c>.</summary>
    internal static string? MacType(IEnumerable<string> lines, string path)
    {
        string? bestMount = null;
        string? bestType = null;
        foreach (string line in lines)
        {
            int on = line.IndexOf(" on ", StringComparison.Ordinal);
            int open = line.LastIndexOf(" (", StringComparison.Ordinal);
            if (on < 0 || open <= on)
            {
                continue;
            }

            string mount = line[(on + 4)..open];
            string type = line[(open + 2)..].TrimEnd(')').Split(',')[0].Trim();
            if (IsUnder(path, mount) && (bestMount is null || mount.Length >= bestMount.Length))
            {
                bestMount = mount;
                bestType = type;
            }
        }

        return bestType;
    }

    private static bool IsUnder(string path, string mount) =>
        mount == "/" || path == mount || path.StartsWith(mount + "/", StringComparison.Ordinal);

    private static string Unescape(string field) =>
        OctalEscape().Replace(field, m => ((char)Convert.ToInt32(m.Groups[1].Value, 8)).ToString(CultureInfo.InvariantCulture));

    [GeneratedRegex(@"\\([0-7]{3})")]
    private static partial Regex OctalEscape();

    private static string[] MountOutput()
    {
        var start = new ProcessStartInfo("/sbin/mount") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        using Process? process = Process.Start(start);
        if (process is null)
        {
            return [];
        }

        Task<string> output = process.StandardOutput.ReadToEndAsync();
        _ = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(5000))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
                // it ended by itself
            }

            return [];
        }

        return output.GetAwaiter().GetResult().Split('\n');
    }
}
