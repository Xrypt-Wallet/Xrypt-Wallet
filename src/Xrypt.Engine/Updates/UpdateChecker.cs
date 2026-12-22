using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Xrypt.Engine.Rpc;

namespace Xrypt.Engine.Updates;

/// <summary>What a check for updates found.</summary>
public enum UpdateStatus
{
    /// <summary>This program is the latest release, or newer than it (a build from the source).</summary>
    UpToDate,

    /// <summary>A newer release is published.</summary>
    Newer,

    /// <summary>The check could not tell; <see cref="UpdateResult.Message"/> says why.</summary>
    Failed,
}

/// <summary>The answer of one check. <see cref="Latest"/> is the published version ("1.0.9"), empty when the check
/// failed. <see cref="Message"/> is fixed text written here, with no text the server returned besides a version that
/// passed <see cref="UpdateChecker.TryParseVersion"/>.</summary>
public sealed record UpdateResult(UpdateStatus Status, string Latest, string Message);

/// <summary>
/// Asks the official repository which release is the latest, once, when the user presses Check for updates. Nothing
/// checks on its own. The request is one GET to GitHub's latest-release address of <see cref="OfficialSource"/>,
/// sent over the route the caller gives (the wallet's Tor or SOCKS proxy, or direct when the user chose Direct) with
/// the program's single HTTP client (<see cref="MoneroDiagnostics.DaemonClient(string?, TimeSpan?)"/>: no redirects,
/// no system proxy, TLS chains built only from what the server sends and this computer holds). Only the release's
/// tag is read; nothing is downloaded or installed, and the page it points to is the fixed releases address.
/// </summary>
public sealed class UpdateChecker
{
    /// <summary>GitHub's address for the latest published release of the official repository (drafts and pre-releases
    /// are never returned there).</summary>
    public static readonly Uri LatestReleaseUri = new("https://api.github.com/repos/" + OfficialSource.Organization + "/Xrypt-Wallet/releases/latest");

    /// <summary>The time limit for the request and its response together (Tor can be slow).</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    /// <summary>The largest response read. A release with its notes and file list is a few tens of kilobytes.</summary>
    public const int MaxBodyBytes = 512 * 1024;

    private static readonly JsonDocumentOptions ReadOptions = new() { MaxDepth = 16, AllowTrailingCommas = false };

    // "v1.0.9", or "v1.0.9a" for a revision letter; nothing else is a release tag of this program. [0-9], not \d,
    // which takes any Unicode digit.
    private static readonly Regex TagShape = new(@"^v?([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})([a-z]?)$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private readonly Func<string?, HttpClient> _clientFor;

    /// <param name="clientFactory">Creates the client for a SOCKS proxy ("host:port", or null for direct); tests
    /// replace it. The default is the program's own client.</param>
    public UpdateChecker(Func<string?, HttpClient>? clientFactory = null) =>
        _clientFor = clientFactory ?? (proxy => MoneroDiagnostics.DaemonClient(proxy, Timeout));

    /// <summary>Asks for the latest release over <paramref name="proxy"/> and compares it with
    /// <paramref name="currentVersion"/> (this program's version, for example "1.0.9"). Never throws for a network or server
    /// problem: the result says what went wrong.</summary>
    public async Task<UpdateResult> CheckAsync(string currentVersion, string? proxy, CancellationToken ct)
    {
        if (!TryParseVersion(currentVersion, out Version current, out char currentRevision))
        {
            return Failed("This build has no release version to compare.");
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(Timeout);
        byte[] body;
        try
        {
            using HttpClient http = _clientFor(string.IsNullOrWhiteSpace(proxy) ? null : proxy.Trim());
            using var request = new HttpRequestMessage(HttpMethod.Get, LatestReleaseUri);
            request.Headers.UserAgent.ParseAdd("Xrypt"); // GitHub refuses a request without one; nothing else is said
            request.Headers.Accept.ParseAdd("application/vnd.github+json");
            using HttpResponseMessage response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests)
            {
                return Failed("GitHub turned the check away for now, which happens when many requests share an address (a Tor exit relay). Try again later.");
            }

            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return Failed("GitHub lists no published release.");
            }

            if (response.StatusCode != HttpStatusCode.OK)
            {
                return Failed($"GitHub answered HTTP {(int)response.StatusCode}.");
            }

            if (response.Content.Headers.ContentLength is > MaxBodyBytes)
            {
                return Failed("GitHub's answer is larger than any release.");
            }

            body = await ReadCappedAsync(await response.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false), deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return Failed("GitHub did not answer within 30 seconds.");
        }
        catch (TooLargeException)
        {
            return Failed("GitHub's answer is larger than any release.");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return Failed("GitHub could not be reached.");
        }

        if (!TryReadTag(body, out string tag) || !TryParseVersion(tag, out Version latest, out char latestRevision))
        {
            return Failed("GitHub's answer has no release version Xrypt can read.");
        }

        string latestText = Format(latest, latestRevision);
        int order = latest.CompareTo(current);
        if (order == 0)
        {
            order = latestRevision.CompareTo(currentRevision);
        }

        return order > 0
            ? new UpdateResult(UpdateStatus.Newer, latestText, $"Xrypt {latestText} is available. You have {Format(current, currentRevision)}.")
            : new UpdateResult(UpdateStatus.UpToDate, latestText, $"Xrypt {Format(current, currentRevision)} is up to date. The latest release is {latestText}.");
    }

    /// <summary>Reads a version as this program's releases write it: "1.0.8", "v1.0.8", or with a revision letter
    /// ("1.0.8a"); anything after a '+' or a '-' (build metadata, a pre-release suffix) is left out first.</summary>
    public static bool TryParseVersion(string? text, out Version version, out char revision)
    {
        version = new Version(0, 0, 0);
        revision = '\0';
        string value = (text ?? string.Empty).Trim();
        int cut = value.IndexOfAny(['+', '-']);
        if (cut >= 0)
        {
            value = value[..cut];
        }

        Match m = TagShape.Match(value);
        if (!m.Success)
        {
            return false;
        }

        version = new Version(Int(m.Groups[1].Value), Int(m.Groups[2].Value), Int(m.Groups[3].Value));
        revision = m.Groups[4].Value.Length == 1 ? m.Groups[4].Value[0] : '\0';
        return true;

        static int Int(string digits) => int.Parse(digits, NumberStyles.None, CultureInfo.InvariantCulture);
    }

    private static string Format(Version v, char revision) =>
        string.Create(CultureInfo.InvariantCulture, $"{v.Major}.{v.Minor}.{v.Build}") + (revision == '\0' ? string.Empty : revision.ToString());

    /// <summary>Reads the <c>tag_name</c> of a published release; a draft or a pre-release is not one.</summary>
    private static bool TryReadTag(byte[] body, out string tag)
    {
        tag = string.Empty;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(body, ReadOptions);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("tag_name", out JsonElement name) || name.ValueKind != JsonValueKind.String
                || (root.TryGetProperty("draft", out JsonElement draft) && draft.ValueKind == JsonValueKind.True)
                || (root.TryGetProperty("prerelease", out JsonElement pre) && pre.ValueKind == JsonValueKind.True))
            {
                return false;
            }

            tag = name.GetString() ?? string.Empty;
            return tag.Length is > 0 and <= 32;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException) // the second for text that is no valid Unicode
        {
            return false;
        }
    }

    private static UpdateResult Failed(string message) => new(UpdateStatus.Failed, string.Empty, message);

    private sealed class TooLargeException : Exception;

    private static async Task<byte[]> ReadCappedAsync(Stream stream, CancellationToken ct)
    {
        await using (stream.ConfigureAwait(false))
        {
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            int read;
            while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > MaxBodyBytes)
                {
                    throw new TooLargeException();
                }

                buffer.Write(chunk, 0, read);
            }

            return buffer.ToArray();
        }
    }
}
