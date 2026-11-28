using System.Security.Cryptography;

namespace Xrypt.Engine.Browser;

/// <summary>Compares the program file a browser connection leads to with the running app.</summary>
public enum FingerprintMatch
{
    /// <summary>A file could not be read. Nothing is reported and nothing is blocked.</summary>
    Unknown,

    /// <summary>The bytes equal those of the running app at start.</summary>
    Same,

    /// <summary>The bytes differ.</summary>
    Different,
}

/// <summary>Hashes files for one integrity check pass. Each file is read once per pass (two connections to the same
/// file share the hash) and nothing is cached between passes. Reusing an earlier hash because size and time
/// look unchanged would trust values another program can set freely, since it can pad a replacement to the
/// same length and restore the old timestamp.</summary>
public sealed class FingerprintPass(StringComparer? paths = null)
{
    private readonly Dictionary<string, string?> _hashed = new(paths ?? StringComparer.Ordinal);

    /// <summary>Returns the SHA-256 of the file as read in this pass, or null when it cannot be read.</summary>
    public string? Hash(string path)
    {
        if (!_hashed.TryGetValue(path, out string? hash))
        {
            hash = BinaryIdentity.Sha256(path);
            _hashed[path] = hash;
        }

        return hash;
    }
}

/// <summary>
/// Hashes program files for the registration integrity check. The path a browser connection names is not enough,
/// because the file at that path may have been replaced since the app started. Release builds carry no
/// Authenticode signature (they are checked against SHA256SUMS), so the reference is the running app's own
/// file, hashed at start.
/// </summary>
public static class BinaryIdentity
{
    /// <summary>An upper bound above any Xrypt build; a larger file is not read and cannot be the app.</summary>
    public const long MaxBytes = 1L << 30;

    /// <summary>
    /// Returns <paramref name="path"/> as a full path on a local drive (on Windows without a <c>\\?\</c> prefix),
    /// or null for a share, a drive letter mapped to one, a device or a relative path. Nothing that maps to null
    /// is opened, so a check never reaches the network. The method does not throw.
    /// </summary>
    public static string? LocalPath(string? path)
    {
        if (path is null)
        {
            return null;
        }

        if (OperatingSystem.IsWindows())
        {
            path = Provisioning.ReleaseVerifier.WithoutDevicePrefix(path); // \\?\UNC\ turns into \\, which the next check refuses
        }

        if (!BrowserRegistration.IsLocalFullPath(path))
        {
            return null;
        }

        try
        {
            return OperatingSystem.IsWindows() && Provisioning.ReleaseVerifier.IsOnWindowsNetwork(path) ? null : path;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return null; // the drive type is unknown, so the file is not read
        }
    }

    /// <summary>Returns the SHA-256 of the file in lowercase hex, or null unless it is a readable regular file
    /// within the size limit on a local drive. The method does not throw.</summary>
    public static string? Sha256(string? path)
    {
        if (LocalPath(path) is not { } local)
        {
            return null;
        }

        try
        {
            // Links are refused because they can be repointed between this check and the read. Other reparse
            // points are accepted, since a cloud placeholder or a deduplicated file holds its own bytes.
            var info = new FileInfo(local);
            if (info.LinkTarget is not null || !info.Exists || info.Length is 0 or > MaxBytes)
            {
                return null;
            }

            using var stream = new FileStream(local, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
            return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Compares a file hash with the running app's hash; either may be unknown.</summary>
    public static FingerprintMatch Compare(string? runningApp, string? file) =>
        runningApp is null || file is null ? FingerprintMatch.Unknown
        : string.Equals(runningApp, file, StringComparison.Ordinal) ? FingerprintMatch.Same
        : FingerprintMatch.Different;
}
