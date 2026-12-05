using System.Buffers;
using System.Text.Json;
using Xrypt.Engine.Files;

namespace Xrypt.Engine.Browser;

/// <summary>Names a browser that can run the browser link extension.</summary>
public enum CompanionBrowser
{
    Chrome,
    Firefox,
}

/// <summary>Describes whether a browser registration points at this copy of Xrypt.</summary>
public enum RegistrationState
{
    NotRegistered,

    /// <summary>The registration points at this copy of Xrypt.</summary>
    Registered,

    /// <summary>The registration points at another program or another copy of Xrypt.</summary>
    Elsewhere,

    /// <summary>The operating system has no place for this registration.</summary>
    Unsupported,
}

/// <summary>Holds a registration's state and, when it could be read, the program it names. The target is
/// copied from the registration as found, so callers clean it before display. <paramref name="Altered"/> is
/// set when the manifest says more than, or something other than, what this app writes (another extension,
/// name or type); such a manifest is not this app's connection, whatever program it names.</summary>
public sealed record RegistrationCheck(RegistrationState State, string? Target = null, bool Altered = false);

/// <summary>
/// Lists the folders the browsers search for a native messaging host. The caller supplies them so that
/// tests can use a throwaway folder.
/// </summary>
/// <param name="Home">The user's home folder.</param>
/// <param name="ConfigHome">$XDG_CONFIG_HOME or ~/.config (Linux).</param>
/// <param name="DataHome">$XDG_DATA_HOME or ~/.local/share (Linux).</param>
/// <param name="AppLocalData">The folder for machine-local files (%LOCALAPPDATA%\Xrypt on Windows).</param>
/// <param name="CurrentDesktop">$XDG_CURRENT_DESKTOP on Linux, a colon-separated list of desktops whose own
/// mimeapps.list takes precedence over the shared one; null or empty for none.</param>
public sealed record BrowserPaths(string Home, string ConfigHome, string DataHome, string AppLocalData, string? CurrentDesktop = null)
{
    /// <summary>Returns the current user's folders.</summary>
    public static BrowserPaths ForCurrentUser(string appLocalData)
    {
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify);
        string config = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } c && Path.IsPathFullyQualified(c) ? c : Path.Combine(home, ".config");
        string data = Environment.GetEnvironmentVariable("XDG_DATA_HOME") is { Length: > 0 } d && Path.IsPathFullyQualified(d) ? d : Path.Combine(home, ".local", "share");
        return new BrowserPaths(home, config, data, appLocalData, Environment.GetEnvironmentVariable("XDG_CURRENT_DESKTOP"));
    }
}

/// <summary>Exposes the parts of the current user's registry hive (HKEY_CURRENT_USER) that registration uses.</summary>
public interface IUserRegistry
{
    /// <summary>Returns a value of <paramref name="subKey"/> ("" names the default value), or null when absent.</summary>
    string? GetValue(string subKey, string name);

    void SetValue(string subKey, string name, string value);

    /// <summary>Deletes the key and everything below it. A missing key is not an error.</summary>
    void DeleteTree(string subKey);
}

/// <summary>Reads and writes HKEY_CURRENT_USER directly.</summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class WindowsUserRegistry : IUserRegistry
{
    /// <summary>Returns the value as text, or null when absent. A value of another kind (a number, binary
    /// data, a list) throws <see cref="InvalidDataException"/>, because this app never writes one.</summary>
    public string? GetValue(string subKey, string name)
    {
        using Microsoft.Win32.RegistryKey? key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(subKey, writable: false);
        return key?.GetValue(name, null, Microsoft.Win32.RegistryValueOptions.DoNotExpandEnvironmentNames) switch
        {
            null => null,
            string text => text,
            _ => throw new InvalidDataException("The registry value is not text."),
        };
    }

    public void SetValue(string subKey, string name, string value)
    {
        using Microsoft.Win32.RegistryKey key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(subKey, writable: true);
        key.SetValue(name, value, Microsoft.Win32.RegistryValueKind.String);
    }

    public void DeleteTree(string subKey) => Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(subKey, throwOnMissingSubKey: false);
}

/// <summary>
/// Connects Chrome and Firefox to this copy of Xrypt, and disconnects them. A connection is a native
/// messaging host manifest that names the executable and the one extension the browser may let through,
/// stored where that browser looks (a file, plus a registry key on Windows). Only the current user's
/// settings change, and only when the user asks in Settings.
/// </summary>
public static class BrowserRegistration
{
    /// <summary>The native messaging host name the extension connects to.</summary>
    public const string HostName = "xrypt.bridge";

    /// <summary>
    /// Lists the Chrome extension ids that may talk to the app. The id derives from the public key in the
    /// extension manifest. The private half is not in this repository, so no store listing can claim this id; a store
    /// listing gets its own id, which a release adds here.
    /// <para>The key is public, so the id is not a secret. An unpacked extension that copies the key gets the
    /// same id and Chrome lets it use this host. The check keeps other store extensions out; it does not
    /// stop a copy that someone loads unpacked.</para>
    /// <para>When a Chrome Web Store listing exists, this list should hold only its store id (the manifest-key id
    /// goes, or stays for developer builds) so that a copied key no longer passes, and build.mjs should stop
    /// requiring the manifest-key id. There is no store id yet, so none is listed.</para>
    /// </summary>
    public static readonly IReadOnlyList<string> ChromeExtensionIds = ["iaepljanlbkpnjlngdaahjpjpjdbebej"];

    /// <summary>Lists the Firefox extension ids that may talk to the app (the gecko id in the extension manifest).</summary>
    public static readonly IReadOnlyList<string> FirefoxExtensionIds = ["bridge@xrypt.invalid"];

    private const string Description = "Xrypt Browser link";

    /// <summary>Builds the host manifest for <paramref name="browser"/> that names <paramref name="executable"/>.</summary>
    public static string ManifestJson(CompanionBrowser browser, string executable)
    {
        var buffer = new ArrayBufferWriter<byte>(512);
        using (var w = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("name", HostName);
            w.WriteString("description", Description);
            w.WriteString("path", executable);
            w.WriteString("type", "stdio");
            if (browser == CompanionBrowser.Chrome)
            {
                w.WriteStartArray("allowed_origins");
                foreach (string id in ChromeExtensionIds)
                {
                    w.WriteStringValue("chrome-extension://" + id + "/");
                }
            }
            else
            {
                w.WriteStartArray("allowed_extensions");
                foreach (string id in FirefoxExtensionIds)
                {
                    w.WriteStringValue(id);
                }
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }

        return System.Text.Encoding.UTF8.GetString(buffer.WrittenSpan) + "\n";
    }

    /// <summary>Returns where <paramref name="browser"/> finds the manifest. On Windows this is a file in the
    /// app's own folder, which the registry key points to.</summary>
    public static string? ManifestPath(CompanionBrowser browser, BrowserPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        string file = HostName + ".json";
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(paths.AppLocalData, "browser", HostName + "." + (browser == CompanionBrowser.Chrome ? "chrome" : "firefox") + ".json");
        }

        if (OperatingSystem.IsMacOS())
        {
            string support = Path.Combine(paths.Home, "Library", "Application Support");
            return browser == CompanionBrowser.Chrome
                ? Path.Combine(support, "Google", "Chrome", "NativeMessagingHosts", file)
                : Path.Combine(support, "Mozilla", "NativeMessagingHosts", file);
        }

        if (OperatingSystem.IsLinux())
        {
            return browser == CompanionBrowser.Chrome
                ? Path.Combine(paths.ConfigHome, "google-chrome", "NativeMessagingHosts", file)
                : Path.Combine(paths.Home, ".mozilla", "native-messaging-hosts", file);
        }

        return null;
    }

    /// <summary>Returns the HKCU key whose default value names the manifest (Windows only).</summary>
    public static string RegistryKey(CompanionBrowser browser) =>
        (browser == CompanionBrowser.Chrome ? @"Software\Google\Chrome\NativeMessagingHosts\" : @"Software\Mozilla\NativeMessagingHosts\") + HostName;

    public static RegistrationState Status(CompanionBrowser browser, string executable, BrowserPaths paths, IUserRegistry? registry) =>
        Check(browser, executable, paths, registry).State;

    /// <summary>
    /// Reports where the registration for <paramref name="browser"/> leads: its state and, when readable, the
    /// program its manifest names. That path is copied as found, so callers clean it before display. The
    /// method does not throw; anything unreadable counts as pointing elsewhere.
    /// </summary>
    public static RegistrationCheck Check(CompanionBrowser browser, string executable, BrowserPaths paths, IUserRegistry? registry)
    {
        ArgumentNullException.ThrowIfNull(paths);
        try
        {
            string? manifest = ManifestPath(browser, paths);
            if (manifest is null)
            {
                return new RegistrationCheck(RegistrationState.Unsupported);
            }

            if (OperatingSystem.IsWindows())
            {
                if (registry is null)
                {
                    return new RegistrationCheck(RegistrationState.Unsupported);
                }

                // The key decides which manifest the browser reads. This app always writes a full local
                // path, so a relative, unexpanded or network path was written by something else.
                string? named = registry.GetValue(RegistryKey(browser), string.Empty);
                if (string.IsNullOrEmpty(named))
                {
                    return new RegistrationCheck(RegistrationState.NotRegistered);
                }

                if (!IsLocalFullPath(named))
                {
                    return new RegistrationCheck(RegistrationState.Elsewhere);
                }

                manifest = named;
            }

            var info = new FileInfo(manifest);
            if (info.LinkTarget is not null)
            {
                return new RegistrationCheck(RegistrationState.Elsewhere); // the app writes a plain file, so any link (dangling or not) is foreign
            }

            if (!info.Exists)
            {
                return new RegistrationCheck(RegistrationState.NotRegistered);
            }

            // This runs only for an existing file. A missing path reports every attribute flag as set, which
            // would make SecureDelete.IsLink treat nothing as a link.
            if (SecureDelete.IsLink(info))
            {
                return new RegistrationCheck(RegistrationState.Elsewhere);
            }

            bool valid = ReadManifest(info, browser, out string? path);
            if (path is null)
            {
                return new RegistrationCheck(RegistrationState.Elsewhere);
            }

            if (valid && IsLocalFullPath(path) && SamePath(path, executable))
            {
                return new RegistrationCheck(RegistrationState.Registered);
            }

            // A manifest edited around this app's own path (for example to let another extension in) reports
            // no target. Showing this app's path would look harmless, when the edit itself is the warning.
            return new RegistrationCheck(RegistrationState.Elsewhere, SamePath(path, executable) ? null : path, Altered: !valid);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new RegistrationCheck(RegistrationState.Elsewhere); // an unreadable registration is treated as foreign
        }
    }

    /// <summary>Points <paramref name="browser"/> at <paramref name="executable"/>, replacing any earlier
    /// registration of this or another copy.</summary>
    public static void Register(CompanionBrowser browser, string executable, BrowserPaths paths, IUserRegistry? registry)
    {
        if (!IsLocalFullPath(executable))
        {
            throw new ArgumentException("The executable must be a local full path.", nameof(executable));
        }

        string manifest = ManifestPath(browser, paths) ?? throw new PlatformNotSupportedException("The Browser link is not available on this system.");
        if (OperatingSystem.IsWindows() && registry is null)
        {
            throw new PlatformNotSupportedException("The Browser link needs the registry on Windows.");
        }

        // A folder the browser has not made yet is created owner-only; the browser's own folders keep their modes.
        OwnerOnlyFolders.CreateMissing(Path.GetDirectoryName(manifest)!, paths.Home);
        string tmp = manifest + ".tmp";
        RestrictedFiles.WriteAllText(tmp, ManifestJson(browser, executable));
        File.Move(tmp, manifest, overwrite: true);

        if (OperatingSystem.IsWindows())
        {
            registry!.SetValue(RegistryKey(browser), string.Empty, manifest);
        }
    }

    /// <summary>Removes the registration for <paramref name="browser"/> and the manifest this app wrote for it.</summary>
    public static void Unregister(CompanionBrowser browser, BrowserPaths paths, IUserRegistry? registry)
    {
        if (OperatingSystem.IsWindows())
        {
            registry?.DeleteTree(RegistryKey(browser));
        }

        if (ManifestPath(browser, paths) is { } manifest && File.Exists(manifest))
        {
            File.Delete(manifest);
        }

        // On Windows the manifests sit in the app's own folder, which goes once it is empty so that an
        // uninstall leaves nothing behind. On other systems the folder belongs to the browser and stays.
        if (OperatingSystem.IsWindows() && ManifestPath(browser, paths) is { } own && Path.GetDirectoryName(own) is { } folder
            && Directory.Exists(folder) && !Directory.EnumerateFileSystemEntries(folder).Any())
        {
            Directory.Delete(folder);
        }
    }

    private const int MaxManifestBytes = 64 * 1024;

    /// <summary>Returns the "path" of a host manifest, or null when the file is not one. Only a regular file
    /// within the size limit is opened (a pipe or device reports no size and is skipped), and reading stops
    /// at the limit. Throws when the file cannot be read.</summary>
    internal static string? ReadPath(FileInfo manifest)
    {
        ReadManifest(manifest, browser: null, out string? path);
        return path;
    }

    private static bool ReadManifest(FileInfo manifest, CompanionBrowser? browser, out string? path)
    {
        path = null;
        if (manifest.Length is 0 or > MaxManifestBytes)
        {
            return false;
        }

        byte[] buffer = new byte[MaxManifestBytes + 1];
        int total = 0;
        using (var stream = new FileStream(manifest.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            int read;
            while (total < buffer.Length && (read = stream.Read(buffer, total, buffer.Length - total)) > 0)
            {
                total += read;
            }
        }

        if (total > MaxManifestBytes)
        {
            return false;
        }

        // A duplicated key throws here, because this check and the browser might each read a different copy.
        using JsonDocument doc = JsonDocument.Parse(buffer.AsMemory(0, total), new JsonDocumentOptions { AllowDuplicateProperties = false });
        JsonElement root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        if (root.TryGetProperty("path", out JsonElement p) && p.ValueKind == JsonValueKind.String)
        {
            path = p.GetString();
        }

        if (browser is not CompanionBrowser kind || path is null)
        {
            return false;
        }

        if (!root.TryGetProperty("name", out JsonElement nameEl) || nameEl.ValueKind != JsonValueKind.String
            || !string.Equals(nameEl.GetString(), HostName, StringComparison.Ordinal))
        {
            return false;
        }

        if (!root.TryGetProperty("type", out JsonElement typeEl) || typeEl.ValueKind != JsonValueKind.String
            || !string.Equals(typeEl.GetString(), "stdio", StringComparison.Ordinal))
        {
            return false;
        }

        if (kind == CompanionBrowser.Chrome)
        {
            if (root.TryGetProperty("allowed_extensions", out _))
            {
                return false;
            }

            return HasExactStringArray(root, "allowed_origins", ChromeExtensionIds.Select(id => "chrome-extension://" + id + "/"));
        }

        if (root.TryGetProperty("allowed_origins", out _))
        {
            return false;
        }

        return HasExactStringArray(root, "allowed_extensions", FirefoxExtensionIds);
    }

    private static bool HasExactStringArray(JsonElement root, string property, IEnumerable<string> expected)
    {
        if (!root.TryGetProperty(property, out JsonElement array) || array.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var actual = new List<string>();
        foreach (JsonElement item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            actual.Add(item.GetString()!);
        }

        return actual.SequenceEqual(expected, StringComparer.Ordinal);
    }

    /// <summary>Returns true when <paramref name="path"/> is a rooted drive path on Windows (<c>C:\...</c> or
    /// <c>C:/...</c>) or starts with a single <c>/</c> on Unix. UNC and network paths in any slash spelling
    /// (<c>//</c>, <c>/\</c>, <c>\/</c>) and Windows device prefixes are rejected.</summary>
    public static bool IsLocalFullPath(string? path)
    {
        if (string.IsNullOrEmpty(path) || !Path.IsPathFullyQualified(path))
        {
            return false;
        }

        if (OperatingSystem.IsWindows())
        {
            return path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] is '\\' or '/';
        }

        return path[0] == '/' && (path.Length == 1 || path[1] != '/');
    }

    /// <summary>Returns whether a manifest "path" names exactly this executable, compared as written because
    /// that is how the browser uses it. A relative path (which a Windows browser resolves against the
    /// manifest folder) or an indirect spelling of the same file counts as another program.</summary>
    internal static bool SamePath(string path, string executable) =>
        Path.IsPathFullyQualified(path)
        && string.Equals(path, executable, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
}
