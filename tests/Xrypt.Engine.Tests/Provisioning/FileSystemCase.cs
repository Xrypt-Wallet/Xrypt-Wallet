namespace Xrypt.Engine.Tests.Provisioning;

/// <summary>Detects by trial whether a folder's file system distinguishes names by case. macOS (APFS) and Windows
/// ignore case by default and Linux distinguishes it, but any of them can be configured the other way.</summary>
internal static class FileSystemCase
{
    /// <summary>Returns true when a name in another case opens the same file in <paramref name="dir"/>, so a planted
    /// "INSTALL.JSON" there is the manifest itself rather than a separate file.</summary>
    public static bool IgnoresCase(string dir)
    {
        string probe = Path.Combine(dir, "xrt-case-probe-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(probe, "");
        try
        {
            return File.Exists(Path.Combine(dir, Path.GetFileName(probe).ToUpperInvariant()));
        }
        finally
        {
            File.Delete(probe);
        }
    }
}
