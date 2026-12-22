using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Xrypt.Engine.Provisioning;

/// <summary>Describes one Tor Expert Bundle as Tor Project's signed checksum list names it.</summary>
/// <param name="Platform">Tor Project's platform name, for example "windows-x86_64".</param>
/// <param name="Version">The Tor Browser release the bundle belongs to, for example "15.0.24".</param>
/// <param name="FileName">For example "tor-expert-bundle-windows-x86_64-15.0.24.tar.gz".</param>
/// <param name="Sha256">64 lowercase hex digits taken from the signed list.</param>
public sealed record TorBundleArchive(string Platform, string Version, string FileName, string Sha256);

/// <summary>
/// Reads what Tor Project publishes about its releases. The two inputs carry different trust.
/// <list type="bullet">
/// <item>The update channel's download-*.json only names the current version. It is unsigned, so it only
/// selects a folder to look in, and the version must be a plain number because it ends up in a URL and a
/// folder name.</item>
/// <item>The caller checks sha256sums-signed-build.txt against its detached signature before it reaches
/// <see cref="Select"/>; it is the only source of the archive checksum. Its file names carry the version, so a
/// list from another release cannot pass for this one.</item>
/// </list>
/// </summary>
public static partial class TorReleaseList
{
    /// <summary>Returns Tor Project's platform name for this machine, or null when no Expert Bundle exists for it.</summary>
    public static string? CurrentPlatform()
    {
        Architecture arch = RuntimeInformation.OSArchitecture;
        if (OperatingSystem.IsWindows() && arch == Architecture.X64)
        {
            return "windows-x86_64";
        }

        if (OperatingSystem.IsLinux() && arch == Architecture.X64)
        {
            return "linux-x86_64";
        }

        if (OperatingSystem.IsMacOS())
        {
            return arch switch
            {
                Architecture.Arm64 => "macos-aarch64",
                Architecture.X64 => "macos-x86_64",
                _ => null,
            };
        }

        return null;
    }

    /// <summary>Returns the update channel JSON name for a platform; macOS has one universal entry.</summary>
    public static string UpdateJsonName(string platform) =>
        platform.StartsWith("macos", StringComparison.Ordinal) ? "download-macos.json" : $"download-{platform}.json";

    /// <summary>Returns the "version" field of an update channel download-*.json.</summary>
    /// <exception cref="InvalidOperationException">No usable version in it.</exception>
    public static string ParseCurrentVersion(string json)
    {
        string? version;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            version = doc.RootElement.ValueKind == JsonValueKind.Object
                      && doc.RootElement.TryGetProperty("version", out JsonElement v)
                      && v.ValueKind == JsonValueKind.String
                ? v.GetString()
                : null;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException) // the second for text that is no valid Unicode
        {
            version = null;
        }

        if (version is null || !IsPlainVersion(version))
        {
            throw new InvalidOperationException("Tor Project's update channel did not name a release version this app can read.");
        }

        return version;
    }

    /// <summary>Returns whether the version has the form "15.0.24": two to four dot-separated numbers and
    /// nothing else (no letters, no path characters).</summary>
    public static bool IsPlainVersion(string version) => PlainVersion().IsMatch(version);

    /// <summary>Returns the Expert Bundle archive name for a platform and version.</summary>
    public static string BundleFileName(string platform, string version) => $"tor-expert-bundle-{platform}-{version}.tar.gz";

    /// <summary>
    /// Returns the Expert Bundle for <paramref name="platform"/> from a verified checksum list, which must be
    /// the list for <paramref name="version"/>.
    /// </summary>
    /// <exception cref="InvalidOperationException">The bundle is missing from the list or listed twice.</exception>
    public static TorBundleArchive Select(IEnumerable<string> signedLines, string platform, string version)
    {
        string fileName = BundleFileName(platform, version);
        var matches = new List<string>();
        foreach (string raw in signedLines)
        {
            Match m = SumsLine().Match(raw.TrimEnd('\r'));
            if (m.Success && m.Groups["name"].Value == fileName)
            {
                matches.Add(m.Groups["hash"].Value.ToLowerInvariant());
            }
        }

        return matches.Count switch
        {
            0 => throw new InvalidOperationException($"Tor Project's signed checksum list for {version} has no Tor Expert Bundle for this system ({platform})."),
            > 1 => throw new InvalidOperationException($"Tor Project's signed checksum list names the {platform} bundle more than once."),
            _ => new TorBundleArchive(platform, version, fileName, matches[0]),
        };
    }

    // ASCII digits only, since \d also takes the digits of other scripts, and \z, since $ also matches before a final newline.
    [GeneratedRegex(@"^[0-9]{1,3}(\.[0-9]{1,3}){1,3}\z", RegexOptions.CultureInvariant)]
    private static partial Regex PlainVersion();

    // "<sha256>  <file>" in sha256sum format, where the second space may be "*" for binary mode.
    [GeneratedRegex(@"^(?<hash>[0-9a-fA-F]{64}) [ *](?<name>[A-Za-z0-9._-]+)$", RegexOptions.CultureInvariant)]
    private static partial Regex SumsLine();
}
