namespace Xrypt.Engine.Rpc;

/// <summary>
/// Defines what a valid daemon (node) address is: an absolute http or https URL that monero-wallet-rpc and this
/// program read the same way. Every place that accepts a node address uses this class, so the rule cannot drift.
/// </summary>
public static class DaemonAddress
{
    public static bool IsValid(string? address) => TryParse(address, out _);

    public static bool TryParse(string? address, out Uri uri)
    {
        uri = null!;
        if (string.IsNullOrWhiteSpace(address))
        {
            return false;
        }

        string text = address.Trim();
        if (!Uri.TryCreate(text, UriKind.Absolute, out Uri? parsed)
            || (parsed.Scheme != Uri.UriSchemeHttp && parsed.Scheme != Uri.UriSchemeHttps)
            || !IsUnambiguous(text, parsed))
        {
            return false;
        }

        uri = parsed;
        return true;
    }

    /// <summary>
    /// Returns true when epee and System.Uri agree on the host. The address reaches monero-wallet-rpc verbatim, and
    /// epee's parse_url takes everything after "://" up to the first ':' or '/' as the host, whereas System.Uri,
    /// which decides here whether a node is local, applies full URI rules to user info and escapes. With
    /// "http://node.example:18081@127.0.0.1:18081" the two disagree: System.Uri sees a local node (no Tor, trusted,
    /// key images offered) while wallet-rpc connects to node.example. The address is therefore rejected if it holds
    /// user info, '@', a backslash, a query, a fragment, a percent escape, white space or a control character, or if
    /// the epee host differs from the parsed one.
    /// <para>
    /// The port and the path have to agree too. epee reads the digits after the host and its ':' as the port, and port 0
    /// when there are none, while System.Uri falls back to 80 or 443, so the program would check a node that wallet-rpc
    /// never reaches. wallet-rpc also ignores a path and asks the node at its root. The address therefore needs an
    /// explicit port from 1 to 65535, followed by nothing or a single '/'.
    /// </para>
    /// </summary>
    private static bool IsUnambiguous(string text, Uri parsed)
    {
        foreach (char c in text)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c) || c is '@' or '\\' or '?' or '#' or '%' || c > '~')
            {
                return false;
            }
        }

        if (parsed.UserInfo.Length > 0)
        {
            return false;
        }

        // The epee host starts after "scheme://" and ends at the first ':' or '/'.
        int hostStart = text.IndexOf("://", StringComparison.Ordinal) + 3;
        if (text.Contains('[') || text.Contains(']'))
        {
            // epee tries an IPv6 pattern first, "^((.*?)://)?(\[(.*)\](:(\d+))?)(.*)?", whose scheme part ends at the
            // "://" before a '[' and whose host extends to the last ']'. Brackets are therefore accepted only as a single
            // IPv6 literal directly after the first "://", followed by a port, a path or the end, where both parsers
            // read the same literal.
            int closeAt = text.IndexOf(']');
            return parsed.HostNameType == UriHostNameType.IPv6
                   && text.IndexOf('[') == hostStart && text.LastIndexOf('[') == hostStart
                   && text.LastIndexOf(']') == closeAt
                   && PortAndPathAgree(text.AsSpan(closeAt + 1), parsed);
        }

        int hostEnd = text.IndexOfAny([':', '/'], hostStart);
        string epeeHost = hostEnd < 0 ? text[hostStart..] : text[hostStart..hostEnd];
        return epeeHost.Equals(parsed.Host, StringComparison.OrdinalIgnoreCase)
               && hostEnd >= 0 && PortAndPathAgree(text.AsSpan(hostEnd), parsed);
    }

    /// <summary>Returns true when <paramref name="rest"/>, the text after the host, is ':' and a port from 1 to 65535
    /// that System.Uri reads as well, followed by nothing or a single '/'.</summary>
    private static bool PortAndPathAgree(ReadOnlySpan<char> rest, Uri parsed)
    {
        if (rest.Length < 2 || rest[0] != ':')
        {
            return false;
        }

        int digits = 1;
        while (digits < rest.Length && char.IsAsciiDigit(rest[digits]))
        {
            digits++;
        }

        ReadOnlySpan<char> after = rest[digits..];
        return digits > 1
               && int.TryParse(rest[1..digits], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int port)
               && port is >= 1 and <= 65535 && port == parsed.Port
               && (after.Length == 0 || after is "/");
    }

    /// <summary>
    /// Returns true when the address names this computer, as "localhost" or a loopback IP (127.0.0.0/8 or ::1). Only
    /// such a node can be the user's private test chain; no host on the network counts.
    /// </summary>
    public static bool IsLoopback(string? address)
    {
        if (!TryParse(address, out Uri uri))
        {
            return false;
        }

        string host = uri.IdnHost.Trim('[', ']');
        return host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
               || (System.Net.IPAddress.TryParse(host, out System.Net.IPAddress? ip) && System.Net.IPAddress.IsLoopback(ip));
    }
}
