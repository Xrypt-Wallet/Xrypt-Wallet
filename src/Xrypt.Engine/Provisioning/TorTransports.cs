using System.Text.Json;

namespace Xrypt.Engine.Provisioning;

/// <summary>The bridge transports of a verified Tor install (<see cref="TorInstaller.TransportsFor"/>).</summary>
/// <param name="Lyrebird">The full path of lyrebird, the one transport program Xrypt runs.</param>
/// <param name="Available">The transports this install's lyrebird serves, of those Xrypt carries ("obfs4", "meek_lite",
/// "webtunnel", "snowflake"), as its own <c>pt_config.json</c> names them.</param>
/// <param name="BuiltIn">The bridge lines Tor Project ships in that file, by type ("obfs4", "snowflake", "meek"), as the
/// file holds them; each still has to pass <see cref="Tor.TorBridgeLines"/>.</param>
public sealed record TorTransportSet(
    string Lyrebird,
    IReadOnlySet<string> Available,
    IReadOnlyDictionary<string, IReadOnlyList<string>> BuiltIn);

/// <summary>
/// The layout of the bridge transports in a Tor install and the reading of the Tor Expert Bundle's
/// <c>pt_config.json</c>. Only lyrebird and that file are taken from the bundle's <c>tor/pluggable_transports/</c>,
/// into <c>&lt;install&gt;/v&lt;version&gt;/pluggable_transports/</c>. The file is read strictly: at most 64 KiB of valid
/// JSON, only the members used here, anything else ignored, and a file that does not parse means no transports and no
/// built-in bridges.
/// </summary>
public static class TorTransports
{
    /// <summary>The folder beside tor that holds the transports, as in the bundle.</summary>
    public const string FolderName = "pluggable_transports";

    public const string ConfigName = "pt_config.json";

    /// <summary>The bridge types built in, as the keys of the file's <c>bridges</c> object.</summary>
    public static readonly IReadOnlyList<string> BuiltInTypes = ["obfs4", "snowflake", "meek"];

    internal const int MaxConfigBytes = 64 * 1024;

    /// <summary>The most built-in lines of one type that are read.</summary>
    private const int MaxBuiltInLines = 64;

    /// <summary>Gets the lyrebird file name on this system.</summary>
    public static string LyrebirdFileName => OperatingSystem.IsWindows() ? "lyrebird.exe" : "lyrebird";

    /// <summary>Returns the transport the built-in type <paramref name="type"/> uses ("meek" is tor's meek_lite).</summary>
    public static string TransportOf(string type) => type == "meek" ? "meek_lite" : type;

    /// <summary>Reads the transports and built-in bridges from the bytes of a <c>pt_config.json</c>. A transport counts
    /// only where its <c>pluggableTransports</c> entry runs lyrebird and nothing else, so a bundle that names another
    /// program for it (as older ones did for Snowflake) has that transport marked unavailable.</summary>
    internal static (HashSet<string> Available, Dictionary<string, IReadOnlyList<string>> BuiltIn) Parse(ReadOnlySpan<byte> json)
    {
        var available = new HashSet<string>(StringComparer.Ordinal);
        var builtIn = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        if (json.Length > MaxConfigBytes)
        {
            return (available, builtIn);
        }

        try
        {
            var reader = new Utf8JsonReader(json, new JsonReaderOptions { MaxDepth = 8 });
            using JsonDocument doc = JsonDocument.ParseValue(ref reader);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (available, builtIn);
            }

            if (doc.RootElement.TryGetProperty("pluggableTransports", out JsonElement plugins) && plugins.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty plugin in plugins.EnumerateObject())
                {
                    if (plugin.Value.ValueKind == JsonValueKind.String)
                    {
                        foreach (string transport in TransportsRunByLyrebird(plugin.Value.GetString() ?? string.Empty))
                        {
                            available.Add(transport);
                        }
                    }
                }
            }

            if (doc.RootElement.TryGetProperty("bridges", out JsonElement bridges) && bridges.ValueKind == JsonValueKind.Object)
            {
                foreach (string type in BuiltInTypes)
                {
                    if (bridges.TryGetProperty(type, out JsonElement lines) && lines.ValueKind == JsonValueKind.Array)
                    {
                        builtIn[type] = lines.EnumerateArray()
                            .Where(l => l.ValueKind == JsonValueKind.String)
                            .Select(l => l.GetString() ?? string.Empty)
                            .Take(MaxBuiltInLines)
                            .ToList();
                    }
                }
            }
        }
        catch (JsonException)
        {
            available.Clear();
            builtIn.Clear();
        }

        return (available, builtIn);
    }

    /// <summary>Returns the transports Xrypt carries of a <c>ClientTransportPlugin &lt;names&gt; exec ${pt_path}lyrebird</c>
    /// entry, or none when the entry runs any other program or passes it arguments.</summary>
    private static IEnumerable<string> TransportsRunByLyrebird(string entry)
    {
        string[] parts = entry.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 4 || parts[0] != "ClientTransportPlugin" || parts[2] != "exec"
            || parts[3] is not ("${pt_path}lyrebird" or "${pt_path}lyrebird.exe"))
        {
            return [];
        }

        return parts[1].Split(',').Where(t => Tor.TorBridgeLines.Transports.Contains(t, StringComparer.Ordinal));
    }
}
