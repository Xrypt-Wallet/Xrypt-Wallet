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
                   && (closeAt == text.Length - 1 || text[closeAt + 1] is ':' or '/');
        }

        int hostEnd = text.IndexOfAny([':', '/'], hostStart);
        string epeeHost = hostEnd < 0 ? text[hostStart..] : text[hostStart..hostEnd];
        return epeeHost.Equals(parsed.Host, StringComparison.OrdinalIgnoreCase);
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
