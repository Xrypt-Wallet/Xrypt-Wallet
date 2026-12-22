using System.Globalization;
using System.Text.Json;
using Xrypt.Engine.Files;

namespace Xrypt.Engine.Provisioning;

/// <summary>
/// Keeps, per component (one install folder each: Tor, monero-wallet-rpc), the highest release version and the newest
/// signature time that a signed release list has shown on this computer, and refuses a list that is older on either
/// count. A list signed long ago stays valid for its key, so without this record whoever controls the route could
/// replay an older signed list after a newer one was seen, for example once the newer install is gone. The record is
/// <c>verified-release.json</c> in the install folder, inside the user's data folder. It is not signed: anyone who can
/// write as this user can edit or delete it, and such a person can already change the installed programs.
/// </summary>
internal static class VerifiedReleaseRecord
{
    internal const string FileName = "verified-release.json";
    private const int MaxBytes = 4096;

    /// <summary>Returns why a list offering <paramref name="version"/>, signed at <paramref name="signedAt"/> (null
    /// when the signature is not checked yet), is older than the record in <paramref name="installRoot"/>, or null when
    /// it is not. <paramref name="listName"/> names the list in the message ("Monero's signed release list").</summary>
    /// <exception cref="InvalidDataException">The record exists but cannot be read; the caller refuses the install.</exception>
    public static string? OlderThanRecorded(string installRoot, Version version, DateTimeOffset? signedAt, string listName)
    {
        if (Read(installRoot) is not { } record)
        {
            return null;
        }

        if (version < record.Version)
        {
            return $"{listName} offers {version}, but {record.Version} was verified on this computer before. " +
                   "An older signed list can be a replay of an outdated release, so it was refused.";
        }

        // A record signed later than tomorrow cannot come from a real list (a wrong clock when it was written, or an
        // edit), and it would refuse every list from now on, so the user is told which file to delete.
        if (signedAt is not null && record.SignedAt > DateTimeOffset.UtcNow.AddDays(1))
        {
            return $"The record of the newest verified release ({Path.Combine(installRoot, FileName)}) says a list was signed at " +
                   $"{Day(record.SignedAt)}, which is in the future, so every list would be refused as older. " +
                   "Delete that file to start the record again, then try again.";
        }

        if (signedAt is { } at && at < record.SignedAt)
        {
            return $"{listName} was signed at {Day(at)}, before the list verified on this computer earlier (signed at {Day(record.SignedAt)}). " +
                   "An older signed list can be a replay of an outdated release, so it was refused.";
        }

        return null;
    }

    /// <summary>Raises the record in <paramref name="installRoot"/> to <paramref name="version"/> and
    /// <paramref name="signedAt"/>, each only upward, and writes it in one step (a new file moved over the old one).</summary>
    /// <exception cref="InvalidDataException">The existing record cannot be read.</exception>
    /// <exception cref="IOException">The record could not be written.</exception>
    public static void Raise(string installRoot, Version version, DateTimeOffset signedAt)
    {
        (Version Version, DateTimeOffset SignedAt)? old = Read(installRoot);
        Version newVersion = old is { } o && o.Version > version ? o.Version : version;
        DateTimeOffset newSignedAt = old is { } p && p.SignedAt > signedAt ? p.SignedAt : signedAt;
        if (old is { } same && same.Version == newVersion && same.SignedAt == newSignedAt)
        {
            return;
        }

        RestrictedFiles.EnsureDirectory(installRoot);
        string path = Path.Combine(installRoot, FileName);
        string temp = path + ".new";
        var record = new Dictionary<string, string>
        {
            ["version"] = newVersion.ToString(),
            ["signedUtc"] = newSignedAt.UtcDateTime.ToString("o", CultureInfo.InvariantCulture),
        };
        RestrictedFiles.WriteAllText(temp, JsonSerializer.Serialize(record));
        File.Move(temp, path, overwrite: true);
    }

    /// <summary>Returns the record in <paramref name="installRoot"/>, or null when there is none.</summary>
    /// <exception cref="InvalidDataException">The record exists but cannot be read.</exception>
    internal static (Version Version, DateTimeOffset SignedAt)? Read(string installRoot)
    {
        string path = Path.Combine(installRoot, FileName);
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            using JsonDocument doc = JsonDocument.Parse(RestrictedFiles.ReadBoundedText(path, MaxBytes));
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("version", out JsonElement v) && v.ValueKind == JsonValueKind.String
                && Version.TryParse(v.GetString(), out Version? version)
                && doc.RootElement.TryGetProperty("signedUtc", out JsonElement s) && s.ValueKind == JsonValueKind.String
                && DateTimeOffset.TryParse(s.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset signedAt))
            {
                return (version, signedAt);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
        {
            throw new InvalidDataException(Unreadable(path), ex);
        }

        throw new InvalidDataException(Unreadable(path));
    }

    private static string Unreadable(string path) =>
        $"The record of the newest verified release ({path}) could not be read, so the check against older release lists cannot run. " +
        "Nothing was installed. Delete that file to start the record again, then try again.";

    private static string Day(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
}
