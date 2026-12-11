using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Xrypt.Engine.Tor;

/// <summary>One bridge line that passed <see cref="TorBridgeLines"/>.</summary>
/// <param name="Transport">"obfs4", "webtunnel", "meek_lite" or "snowflake", or an empty string for a bridge without a
/// transport.</param>
/// <param name="Line">The line as tor's Bridge option takes it, without the word "Bridge": single spaces between the
/// parts and the fingerprint in upper case.</param>
/// <param name="IsIPv6">Whether the address is an IPv6 address, which needs ClientUseIPv6.</param>
public sealed record TorBridgeLine(string Transport, string Line, bool IsIPv6);

/// <summary>What <see cref="TorBridgeLines.Parse"/> made of a pasted text: the lines it accepted, normalized, and one
/// message per problem. Nothing is used while <see cref="Errors"/> holds anything.</summary>
public sealed record TorBridgeLinesResult(IReadOnlyList<TorBridgeLine> Lines, IReadOnlyList<string> Errors)
{
    public bool Ok => Errors.Count == 0 && Lines.Count > 0;
}

/// <summary>
/// Reads bridge lines as Tor Project's bridge page or an email gives them, and accepts only what tor's Bridge option
/// takes as one bridge: a transport Xrypt carries (or none), an IP address and port, an optional fingerprint and
/// key=value options. Every line goes into a torrc file, so a line may hold only visible ASCII without a quote, a
/// backslash, a <c>#</c> or a backtick, which keeps it from adding an option, a second line, a comment or an escape.
/// Built-in lines from the installed Tor's <c>pt_config.json</c> pass through the same check.
/// </summary>
public static class TorBridgeLines
{
    public const int MaxLines = 10;
    public const int MaxLineLength = 1024;

    /// <summary>The transports Xrypt runs, all served by lyrebird.</summary>
    public static readonly IReadOnlyList<string> Transports = ["obfs4", "webtunnel", "meek_lite", "snowflake"];

    /// <summary>The longest text read at all; more than this cannot be ten bridges and their comments.</summary>
    private const int MaxTextLength = 64 * 1024;

    private const string NotSupported = "is not supported. Xrypt carries obfs4, webtunnel, meek_lite and snowflake.";
    private const string AddressExpected = "an address and port such as 192.0.2.1:443 is expected.";

    /// <summary>Reads the text of the paste box: one bridge per line, empty lines and lines starting with # skipped, and
    /// one leading "Bridge " removed. A line that fails gives "Line N: ..." with N the line in the box.</summary>
    public static TorBridgeLinesResult Parse(string? text)
    {
        text ??= string.Empty;
        if (text.Length > MaxTextLength)
        {
            return new TorBridgeLinesResult([], ["At most " + MaxLines.ToString(CultureInfo.InvariantCulture) + " bridges."]);
        }

        var candidates = new List<(int number, string line)>();
        string[] rows = text.Split('\n');
        for (int i = 0; i < rows.Length; i++)
        {
            string row = rows[i].EndsWith('\r') ? rows[i][..^1] : rows[i];
            row = row.Trim(' ');
            if (row.Length == 0 || row[0] == '#')
            {
                continue;
            }

            candidates.Add((i + 1, row));
        }

        if (candidates.Count == 0)
        {
            return new TorBridgeLinesResult([], ["Paste at least one bridge."]);
        }

        // Duplicates count once, compared with the spaces between the parts collapsed.
        if (candidates.Select(c => Collapse(WithoutBridgeWord(c.line))).Distinct(StringComparer.Ordinal).Count() > MaxLines)
        {
            return new TorBridgeLinesResult([], ["At most " + MaxLines.ToString(CultureInfo.InvariantCulture) + " bridges."]);
        }

        var lines = new List<TorBridgeLine>();
        var errors = new List<string>();
        foreach ((int number, string line) in candidates)
        {
            if (ParseLine(line, out string? error) is { } bridge)
            {
                if (!lines.Exists(l => l.Line == bridge.Line))
                {
                    lines.Add(bridge);
                }
            }
            else
            {
                errors.Add("Line " + number.ToString(CultureInfo.InvariantCulture) + ": " + error);
            }
        }

        return new TorBridgeLinesResult(errors.Count == 0 ? lines : [], errors);
    }

    /// <summary>Checks one line (with or without a leading "Bridge ") and returns it normalized, or null with the reason
    /// in <paramref name="error"/>, a sentence that starts in lower case so it can follow "Line N: ".</summary>
    public static TorBridgeLine? ParseLine(string? line, out string? error)
    {
        error = null;
        string text = WithoutBridgeWord((line ?? string.Empty).Trim(' '));
        if (text.Length > MaxLineLength)
        {
            error = "a bridge line has at most " + MaxLineLength.ToString(CultureInfo.InvariantCulture) + " characters.";
            return null;
        }

        foreach (char c in text)
        {
            if (c is < ' ' or > '~' or '"' or '\\' or '#' or '`')
            {
                error = "a bridge line holds only plain letters, digits and punctuation, without a quote, a backslash, # or a backtick.";
                return null;
            }
        }

        string[] parts = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            error = "this is not a bridge line.";
            return null;
        }

        int next = 0;
        string transport = string.Empty;
        if (Transports.Contains(parts[0], StringComparer.Ordinal))
        {
            transport = parts[0];
            next = 1;
        }
        else if (!LooksLikeAddress(parts[0]))
        {
            error = IsTransportName(parts[0])
                ? $"the transport \"{parts[0]}\" {NotSupported}"
                : "this is not a bridge line. A bridge line starts with a transport, such as obfs4, or with an address and port.";
            return null;
        }

        if (next >= parts.Length || !TryAddress(parts[next], out bool ipv6))
        {
            error = AddressExpected;
            return null;
        }

        var normalized = new List<string>(parts.Length);
        if (transport.Length > 0)
        {
            normalized.Add(transport);
        }

        normalized.Add(parts[next++]);
        if (next < parts.Length && parts[next].Length == 40 && parts[next].All(char.IsAsciiHexDigit))
        {
            normalized.Add(parts[next++].ToUpperInvariant());
        }

        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        if (transport.Length == 0 && next < parts.Length)
        {
            // tor reads everything after the address of a bridge without a transport as its fingerprint.
            error = "a bridge without a transport holds only an address and port and, optionally, a fingerprint.";
            return null;
        }

        for (; next < parts.Length; next++)
        {
            string part = parts[next];
            int eq = part.IndexOf('=', StringComparison.Ordinal);
            string key = eq > 0 ? part[..eq] : string.Empty;
            string value = eq > 0 ? part[(eq + 1)..] : string.Empty;
            if (eq <= 0 || !IsOptionKey(key) || value.Length is 0 or > 512)
            {
                error = "every part after the address and fingerprint has the form key=value.";
                return null;
            }

            if (!options.TryAdd(key, value))
            {
                error = $"the option {key} appears twice.";
                return null;
            }

            normalized.Add(part);
        }

        if (RequiredOptionProblem(transport, options) is { } missing)
        {
            error = missing;
            return null;
        }

        return new TorBridgeLine(transport, string.Join(' ', normalized), ipv6);
    }

    /// <summary>Returns what a transport line lacks, or null.</summary>
    private static string? RequiredOptionProblem(string transport, Dictionary<string, string> options)
    {
        if (options.TryGetValue("iat-mode", out string? iat) && iat is not ("0" or "1" or "2"))
        {
            return "iat-mode is 0, 1 or 2.";
        }

        switch (transport)
        {
            case "obfs4":
                return options.TryGetValue("cert", out string? cert) && cert.Length is >= 50 and <= 100 && cert.All(IsBase64Char)
                    ? null
                    : "obfs4 needs cert=... as Tor Project gives it.";
            case "webtunnel":
                return IsHttpsUrl(options, "url") ? null : "webtunnel needs url=https://...";
            case "meek_lite":
                return IsHttpsUrl(options, "url") && options.ContainsKey("front") ? null : "meek_lite needs url=https://... and front=...";
            default:
                return null;
        }
    }

    private static bool IsHttpsUrl(Dictionary<string, string> options, string key) =>
        options.TryGetValue(key, out string? url) && url.StartsWith("https://", StringComparison.Ordinal) && url.Length > "https://".Length;

    private static bool IsBase64Char(char c) => char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=';

    private static bool IsOptionKey(string key) =>
        key.Length is >= 1 and <= 32 && key.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');

    /// <summary>Returns whether a first word reads as a transport name: letters, digits and underscores, at most 20.</summary>
    private static bool IsTransportName(string word) =>
        word.Length is >= 1 and <= 20 && word.All(c => char.IsAsciiLetterOrDigit(c) || c == '_');

    /// <summary>Returns whether a first word was meant as an address (it has a dot, a colon or a bracket), so it gets the
    /// message about the address rather than about the transport.</summary>
    private static bool LooksLikeAddress(string word) => word.IndexOfAny(['.', ':', '[']) >= 0;

    /// <summary>Accepts IPv4:port and [IPv6]:port with a port from 1 to 65535. A host name is not an address: tor needs
    /// one. Documentation addresses (192.0.2.0/24) pass, since the built-in meek and Snowflake lines use them.</summary>
    private static bool TryAddress(string text, out bool ipv6)
    {
        ipv6 = false;
        string host;
        string port;
        if (text.StartsWith('['))
        {
            int close = text.IndexOf("]:", StringComparison.Ordinal);
            if (close < 0)
            {
                return false;
            }

            host = text[1..close];
            port = text[(close + 2)..];
            if (host.Contains('%') || !IPAddress.TryParse(host, out IPAddress? v6) || v6.AddressFamily != AddressFamily.InterNetworkV6)
            {
                return false;
            }

            ipv6 = true;
        }
        else
        {
            int colon = text.LastIndexOf(':');
            if (colon <= 0)
            {
                return false;
            }

            host = text[..colon];
            port = text[(colon + 1)..];
            string[] quad = host.Split('.');
            if (quad.Length != 4 || quad.Any(q => q.Length is 0 or > 3 || !q.All(char.IsAsciiDigit) || (q.Length > 1 && q[0] == '0'))
                || !IPAddress.TryParse(host, out IPAddress? v4) || v4.AddressFamily != AddressFamily.InterNetwork)
            {
                return false;
            }
        }

        return port.Length is >= 1 and <= 5 && port.All(char.IsAsciiDigit)
               && int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out int number) && number is >= 1 and <= 65535;
    }

    private static string WithoutBridgeWord(string line) =>
        line.StartsWith("Bridge ", StringComparison.OrdinalIgnoreCase) ? line["Bridge ".Length..].TrimStart(' ') : line;

    private static string Collapse(string line) => string.Join(' ', line.Split(' ', StringSplitOptions.RemoveEmptyEntries));
}
