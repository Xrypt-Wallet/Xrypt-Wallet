using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Money;

namespace Xrypt.Engine.Browser;

/// <summary>Names the action a request asks of the running app.</summary>
public enum CompanionRequestType
{
    /// <summary>Reports whether the app runs, whether the vault is unlocked, and whether the wallet on screen is ready.</summary>
    Status,

    /// <summary>Brings the window to the front.</summary>
    Show,

    /// <summary>Opens a monero: payment request in the Send tab, where the user reviews and confirms it.</summary>
    Pay,

    /// <summary>Returns a new subaddress of the wallet on screen for the user to paste.</summary>
    Receive,

    /// <summary>Places an address the app gave this browser on the clipboard, the same way the app's own Copy
    /// button does (excluded from clipboard history, watched for a swap, cleared after 30 seconds).</summary>
    Copy,
}

/// <summary>Names who forwarded a request: the extension in a browser (through the native messaging host),
/// or a monero: link that the operating system passed to a second launch of the app.</summary>
public enum CompanionCaller
{
    Chrome,
    Firefox,
    Link,
}

/// <summary>Holds one validated request. Absent strings are empty.</summary>
public sealed record CompanionRequest(string Id, CompanionRequestType Type, CompanionCaller Via, string Uri = "", string Origin = "", string Label = "", string Address = "");

/// <summary>Explains a refusal with a short code the extension acts on and a sentence it shows.</summary>
public sealed record CompanionError(string Code, string Message);

/// <summary>
/// Defines version 1 of the messages between the browser link and the running app. Each request and
/// each reply is one JSON object. The browser frames them with a length prefix (<see cref="NativeMessaging"/>)
/// and the local channel to the app frames them with a newline (<see cref="CompanionWire"/>). The native host
/// and the app each check every field, so neither end trusts the other.
/// <para>
/// The browser link never receives keys, seeds, balances or history. It can read the app state, bring the
/// window forward, place a payment request in front of the user (who still reviews and confirms it in the
/// app), and obtain a new receive address.
/// </para>
/// </summary>
public static class CompanionProtocol
{
    public const int Version = 1;

    /// <summary>The largest accepted request, in bytes of JSON. A payment link is far below 1 KB.</summary>
    public const int MaxRequestBytes = 16 * 1024;

    /// <summary>The largest request on the local channel, in bytes of JSON. The copy written there
    /// (<see cref="Serialize"/>) takes up to six bytes for a character, so it can be longer than what the browser
    /// sent; every request within the limits below fits.</summary>
    public const int MaxLocalRequestBytes = 32 * 1024;

    /// <summary>The largest reply passed back to the browser, in bytes of JSON.</summary>
    public const int MaxReplyBytes = 16 * 1024;

    public const int MaxIdLength = 64;
    public const int MaxUriLength = 4096;
    public const int MaxOriginLength = 512;

    /// <summary>The label limit, equal to the one on the Receive tab.</summary>
    public const int MaxLabelLength = 40;

    private static readonly JsonReaderOptions ReaderOptions = new() { MaxDepth = 8, CommentHandling = JsonCommentHandling.Disallow };

    private static readonly JsonWriterOptions WriterOptions = new() { Indented = false };

    /// <summary>
    /// Parses and validates a request. <paramref name="via"/> is the forwarder as the caller knows it (the
    /// native host reads it from the command line the browser used). When it is null the request must name
    /// the forwarder itself, which happens on the local channel where the host or a link launch fills it in.
    /// A "via" field from a browser is ignored, because the extension does not get to say who it is.
    /// </summary>
    public static CompanionRequest? Parse(ReadOnlySpan<byte> utf8Json, CompanionCaller? via, out CompanionError? error)
    {
        error = null;
        if (utf8Json.Length > (via is null ? MaxLocalRequestBytes : MaxRequestBytes))
        {
            error = new CompanionError(CompanionErrors.TooLarge, "The request exceeds the size limit.");
            return null;
        }

        int? version = null;
        string? id = null, type = null, viaText = null, uri = null, origin = null, label = null, address = null;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            var reader = new Utf8JsonReader(utf8Json, ReaderOptions);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return Fail(out error, "The request is not a JSON object.");
            }

            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                string name = reader.GetString() ?? string.Empty;
                if (!seen.Add(name))
                {
                    return Fail(out error, "The request repeats the field \"" + Shorten(name) + "\".");
                }

                if (!reader.Read())
                {
                    return Fail(out error, "The request ends too early.");
                }

                switch (name)
                {
                    case "v":
                        if (reader.TokenType != JsonTokenType.Number || !reader.TryGetInt32(out int v))
                        {
                            return Fail(out error, "\"v\" must be a whole number.");
                        }

                        version = v;
                        break;
                    case "id":
                        id = ReadString(ref reader);
                        break;
                    case "type":
                        type = ReadString(ref reader);
                        break;
                    case "via":
                        viaText = ReadString(ref reader);
                        break;
                    case "uri":
                        uri = ReadString(ref reader);
                        break;
                    case "origin":
                        origin = ReadString(ref reader);
                        break;
                    case "label":
                        label = ReadString(ref reader);
                        break;
                    case "address":
                        address = ReadString(ref reader);
                        break;
                    default:
                        reader.Skip(); // fields from a later version are skipped; the size cap still applies
                        break;
                }
            }

            if (reader.Read())
            {
                return Fail(out error, "The request continues after its closing brace.");
            }
        }
        catch (JsonException)
        {
            return Fail(out error, "The request is not valid JSON.");
        }
        catch (InvalidOperationException)
        {
            // Thrown for a field of the wrong kind, such as a number where text belongs.
            return Fail(out error, "A field of the request has the wrong type.");
        }

        if (version != Version)
        {
            error = new CompanionError(CompanionErrors.UnsupportedVersion,
                version is null ? "The request carries no version (\"v\")." : $"This copy of Xrypt uses Browser link protocol version {Version}, and the request uses {version}. Update the app or the extension.");
            return null;
        }

        if (id is null || !IsValidId(id))
        {
            return Fail(out error, "\"id\" must be 1 to 64 letters, digits, '-' or '_'.");
        }

        CompanionRequestType? kind = type switch
        {
            "status" => CompanionRequestType.Status,
            "show" => CompanionRequestType.Show,
            "pay" => CompanionRequestType.Pay,
            "receive" => CompanionRequestType.Receive,
            "copy" => CompanionRequestType.Copy,
            _ => null,
        };
        if (kind is not { } requestType)
        {
            error = new CompanionError(CompanionErrors.UnknownType, "Unknown request type \"" + Shorten(type ?? string.Empty) + "\".");
            return null;
        }

        CompanionCaller caller;
        if (via is { } given)
        {
            caller = given;
        }
        else if (viaText switch { "chrome" => CompanionCaller.Chrome, "firefox" => CompanionCaller.Firefox, "link" => CompanionCaller.Link, _ => (CompanionCaller?)null } is { } said)
        {
            caller = said;
        }
        else
        {
            return Fail(out error, "The request does not name its forwarder (\"via\").");
        }

        string cleanUri = string.Empty, cleanOrigin = string.Empty, cleanLabel = string.Empty;
        if (requestType == CompanionRequestType.Pay)
        {
            if (CleanPaymentUri(uri) is not { } u)
            {
                return Fail(out error, "A payment request must carry a monero: link of up to 4096 characters, without line breaks or hidden characters.");
            }

            cleanUri = u;
        }

        if (origin is { Length: > 0 })
        {
            if (NormalizeOrigin(origin) is not { } o)
            {
                return Fail(out error, "\"origin\" must be the page's http or https address.");
            }

            if (!SafeDisplayHost(HostOf(o), out _))
            {
                return Fail(out error, "The site name mixes alphabets or contains hidden characters. Check the address directly.");
            }

            cleanOrigin = o;
        }

        if (requestType == CompanionRequestType.Receive && label is not null)
        {
            if (CleanLabel(label) is not { } l)
            {
                return Fail(out error, $"The label is longer than {MaxLabelLength} characters. Shorten it and try again.");
            }

            cleanLabel = l;
        }

        string cleanAddress = string.Empty;
        if (requestType == CompanionRequestType.Copy)
        {
            if (CleanAddress(address) is not { } a)
            {
                return Fail(out error, "A copy request must carry a 95-character standard address or subaddress.");
            }

            cleanAddress = a;
        }

        return new CompanionRequest(id, requestType, caller, cleanUri, cleanOrigin, cleanLabel, cleanAddress);
    }

    /// <summary>Returns the id of a request that failed to parse, when it can still be read, so that the error
    /// reply matches the request. Returns an empty string otherwise.</summary>
    public static string TryReadId(ReadOnlySpan<byte> utf8Json)
    {
        try
        {
            var reader = new Utf8JsonReader(utf8Json, ReaderOptions);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return string.Empty;
            }

            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                bool isId = reader.ValueTextEquals("id");
                reader.Read();
                if (isId && reader.TokenType == JsonTokenType.String && reader.GetString() is { } id && IsValidId(id))
                {
                    return id;
                }

                reader.Skip();
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            // no usable id; the empty string below applies
        }

        return string.Empty;
    }

    /// <summary>Serializes a request for the local channel. The native host writes its own copy, with the
    /// caller it established filled in.</summary>
    public static byte[] Serialize(CompanionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var w = new Utf8JsonWriter(buffer, WriterOptions))
        {
            w.WriteStartObject();
            w.WriteNumber("v", Version);
            w.WriteString("id", request.Id);
            w.WriteString("type", request.Type switch
            {
                CompanionRequestType.Status => "status",
                CompanionRequestType.Show => "show",
                CompanionRequestType.Pay => "pay",
                CompanionRequestType.Copy => "copy",
                _ => "receive",
            });
            w.WriteString("via", ViaName(request.Via));
            if (request.Uri.Length > 0)
            {
                w.WriteString("uri", request.Uri);
            }

            if (request.Origin.Length > 0)
            {
                w.WriteString("origin", request.Origin);
            }

            if (request.Label.Length > 0)
            {
                w.WriteString("label", request.Label);
            }

            if (request.Address.Length > 0)
            {
                w.WriteString("address", request.Address);
            }

            w.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static string ViaName(CompanionCaller via) => via switch
    {
        CompanionCaller.Chrome => "chrome",
        CompanionCaller.Firefox => "firefox",
        _ => "link",
    };

    /// <summary>Builds a success reply; <paramref name="body"/> writes the fields for the request type.</summary>
    public static byte[] Ok(string id, Action<Utf8JsonWriter>? body = null)
    {
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var w = new Utf8JsonWriter(buffer, WriterOptions))
        {
            w.WriteStartObject();
            w.WriteNumber("v", Version);
            w.WriteString("id", id ?? string.Empty);
            w.WriteBoolean("ok", true);
            body?.Invoke(w);
            w.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    /// <summary>Builds a refusal of the form <c>{"ok": false, "error": {"code", "message"}}</c>.</summary>
    public static byte[] Fail(string id, CompanionError error)
    {
        ArgumentNullException.ThrowIfNull(error);
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var w = new Utf8JsonWriter(buffer, WriterOptions))
        {
            w.WriteStartObject();
            w.WriteNumber("v", Version);
            w.WriteString("id", id ?? string.Empty);
            w.WriteBoolean("ok", false);
            w.WriteStartObject("error");
            w.WriteString("code", error.Code);
            w.WriteString("message", error.Message);
            w.WriteEndObject();
            w.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    /// <summary>
    /// Rebuilds the app's reply to <paramref name="request"/> for the browser from the fields that request
    /// type answers with, each checked, so nothing extra from a program on the local channel reaches the
    /// extension. Returns null when the reply is not a usable answer to this request.
    /// </summary>
    public static byte[]? RebuildReply(ReadOnlySpan<byte> reply, CompanionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (reply.Length == 0 || reply.Length > MaxReplyBytes)
        {
            return null;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(reply.ToArray(), new JsonDocumentOptions { MaxDepth = 8 });
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("v", out JsonElement v) || v.ValueKind != JsonValueKind.Number || !v.TryGetInt32(out int version) || version != Version
                || TextOf(root, "id") != request.Id
                || !root.TryGetProperty("ok", out JsonElement ok) || ok.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                return null;
            }

            if (ok.ValueKind == JsonValueKind.False)
            {
                if (!root.TryGetProperty("error", out JsonElement e) || e.ValueKind != JsonValueKind.Object
                    || TextOf(e, "code") is not { } code || !CompanionErrors.All.Contains(code))
                {
                    return null;
                }

                string message = ForeignText.Clean(TextOf(e, "message"), MaxMessageLength);
                return Fail(request.Id, new CompanionError(code, message.Length > 0 ? message : "Xrypt could not do that."));
            }

            switch (request.Type)
            {
                case CompanionRequestType.Status:
                    // Only the state passes, plus "ready" when unlocked. The version, network and watch-only
                    // flag are dropped whatever the app sent, since they could tell a decoy from the real wallet.
                    string? state = TextOf(root, "state");
                    if (state is not ("unlocked" or "locked" or "setup"))
                    {
                        return null;
                    }

                    return Ok(request.Id, w =>
                    {
                        w.WriteString("app", "Xrypt");
                        w.WriteString("state", state);
                        if (state == "unlocked")
                        {
                            w.WriteBoolean("ready", root.TryGetProperty("ready", out JsonElement ready) && ready.ValueKind == JsonValueKind.True);
                        }
                    });

                case CompanionRequestType.Show:
                case CompanionRequestType.Copy:
                    return Ok(request.Id);

                case CompanionRequestType.Pay:
                    string? result = TextOf(root, "result");
                    return result is "shown" or "after-unlock" or "waiting" or "held" ? Ok(request.Id, w => w.WriteString("result", result)) : null;

                default:
                    string? address = TextOf(root, "address");
                    string? addressNetwork = TextOf(root, "network");
                    return address is { Length: 95 } && NetworkOf(addressNetwork) is { } kind && MoneroAddress.Problem(address, kind) is null
                        ? Ok(request.Id, w =>
                        {
                            w.WriteString("address", address);
                            w.WriteString("network", addressNetwork);
                        })
                        : null;
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return null; // not JSON, or text that is not valid UTF-8
        }
    }

    /// <summary>The longest refusal message passed on to the browser.</summary>
    public const int MaxMessageLength = 300;

    /// <summary>Maps the network names a reply may carry to their address format. A private test chain uses
    /// the mainnet format.</summary>
    private static Vault.MoneroNetwork? NetworkOf(string? name) => name switch
    {
        "Mainnet" or "Regtest" => Vault.MoneroNetwork.Mainnet,
        "Stagenet" => Vault.MoneroNetwork.Stagenet,
        "Testnet" => Vault.MoneroNetwork.Testnet,
        _ => null,
    };

    private static string? TextOf(JsonElement element, string name) =>
        element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    /// <summary>Returns a 95-character standard address or subaddress sent with a copy request when it is the
    /// address and nothing else; null otherwise.</summary>
    public static string? CleanAddress(string? address) =>
        address is { Length: 95 } && MoneroAddress.AddressIn(address) == address && !ForeignText.HasHiddenCharacters(address) ? address : null;

    /// <summary>Returns a monero: link received from outside (the browser, or a launch argument) trimmed and
    /// checked: at most <see cref="MaxUriLength"/> characters with nothing hidden in it. Returns null for
    /// anything else.</summary>
    public static string? CleanPaymentUri(string? uri)
    {
        string u = (uri ?? string.Empty).Trim();
        return u.Length > 0 && u.Length <= MaxUriLength && MoneroUri.IsUri(u) && !ForeignText.HasHiddenCharacters(u) ? u : null;
    }

    /// <summary>Returns scheme://host[:port] for an http or https page, with the host in ASCII form so that a
    /// look-alike in another script shows as xn--... rather than passing for the real name, and an IPv6
    /// address in brackets. Returns null for anything else.</summary>
    public static string? NormalizeOrigin(string? origin)
    {
        string o = (origin ?? string.Empty).Trim();
        if (o.Length == 0 || o.Length > MaxOriginLength || ForeignText.HasHiddenCharacters(o)
            || !Uri.TryCreate(o, UriKind.Absolute, out Uri? u)
            || (u.Scheme != Uri.UriSchemeHttps && u.Scheme != Uri.UriSchemeHttp)
            || u.IdnHost.Length == 0 || u.UserInfo.Length > 0 || u.Port <= 0
            || ReadAsLocalhost(u, o))
        {
            return null;
        }

        string host = HostPart(u);
        return u.IsDefaultPort ? $"{u.Scheme}://{host}" : $"{u.Scheme}://{host}:{u.Port.ToString(System.Globalization.CultureInfo.InvariantCulture)}";
    }

    /// <summary>Returns the host part of a normalized origin for display ("shop.example", "[::1]").</summary>
    public static string HostOf(string origin) =>
        Uri.TryCreate(origin, UriKind.Absolute, out Uri? u) ? HostPart(u) : string.Empty;

    /// <summary>Display only. Origin grants, matches and saved labels keep the canonical ASCII host.</summary>
    public static string SiteForDisplay(string origin, bool includeScheme = false)
    {
        string host = HostOf(origin);
        if (host.Length == 0 || !SafeDisplayHost(host, out string decoded))
        {
            return string.Empty;
        }

        string ascii = includeScheme ? origin : host;
        return decoded == host ? ascii : $"{ascii} ({decoded})";
    }

    private static bool SafeDisplayHost(string ascii, out string decoded)
    {
        decoded = ascii;
        if (!ascii.Contains("xn--", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        try
        {
            decoded = new IdnMapping().GetUnicode(ascii);
        }
        catch (ArgumentException)
        {
            return false;
        }

        if (ForeignText.HasHiddenCharacters(decoded))
        {
            return false;
        }

        // Check each label separately. The ASCII suffix of an international domain is normal. A label holds one script,
        // or Latin with Han, kana and Hangul, which the Unicode restriction levels (UTS #39, highly restrictive) allow:
        // Japanese and Korean names mix them with Latin, and none of these looks like another. Latin with Cyrillic or
        // Greek, and Cyrillic with Greek, stay refused.
        foreach (string label in decoded.Split('.'))
        {
            var scripts = new HashSet<int>();
            foreach (Rune rune in label.EnumerateRunes())
            {
                if (Rune.IsLetter(rune))
                {
                    scripts.Add(ScriptOf(rune.Value));
                }
            }

            if (scripts.Count > 1 && !scripts.IsSubsetOf(LatinWithCjk))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>The script groups of <see cref="ScriptOf"/> that may share a label: Latin (1) and Han, kana, Hangul (4).</summary>
    private static readonly int[] LatinWithCjk = [1, 4];

    /// <summary>Groups a letter by script for the mixed-script check. Scripts whose letters span several 256-character
    /// blocks are named, so a Korean or Arabic name is not taken for a mix; any other block counts as a script of its own,
    /// which can only refuse more. Han, kana and Hangul form one group, as Japanese and Korean names mix them.</summary>
    private static int ScriptOf(int c) => c switch
    {
        <= 0x024F or (>= 0x1E00 and <= 0x1EFF) => 1, // Latin
        (>= 0x0370 and <= 0x03FF) or (>= 0x1F00 and <= 0x1FFF) => 2, // Greek
        (>= 0x0400 and <= 0x052F) or (>= 0x1C80 and <= 0x1C8F) or (>= 0x2DE0 and <= 0x2DFF) or (>= 0xA640 and <= 0xA69F) => 3, // Cyrillic
        (>= 0x1100 and <= 0x11FF) or (>= 0x3040 and <= 0x30FF) or (>= 0x3130 and <= 0x318F) or (>= 0x31F0 and <= 0x31FF)
            or (>= 0x3400 and <= 0x9FFF) or (>= 0xA960 and <= 0xA97F) or (>= 0xAC00 and <= 0xD7FF) or (>= 0xF900 and <= 0xFAFF) => 4, // Han, kana, Hangul
        (>= 0x0600 and <= 0x06FF) or (>= 0x0750 and <= 0x077F) or (>= 0x08A0 and <= 0x08FF) or (>= 0xFB50 and <= 0xFDFF) or (>= 0xFE70 and <= 0xFEFF) => 5, // Arabic
        (>= 0x1200 and <= 0x139F) or (>= 0x2D80 and <= 0x2DDF) or (>= 0xAB00 and <= 0xAB2F) => 6, // Ethiopic
        _ => 0x100 + (c >> 8),
    };

    /// <summary>Returns true when <paramref name="origin"/> is a plain http page on another computer, whose
    /// content anyone on the network path could have changed. "This computer" matches what browsers and the
    /// extension's isInsecurePage accept: localhost, names under .localhost, 127.x.x.x and [::1].
    /// Uri.IsLoopback is not used because it accepts the name "loopback", which DNS can resolve anywhere,
    /// and rejects sub.localhost.</summary>
    public static bool IsInsecureOrigin(string origin) =>
        Uri.TryCreate(origin, UriKind.Absolute, out Uri? u) && u.Scheme == Uri.UriSchemeHttp && (ReadAsLocalhost(u, origin) || !IsThisComputer(u));

    private static bool IsThisComputer(Uri u) => u.HostNameType switch
    {
        UriHostNameType.IPv4 => u.IdnHost.StartsWith("127.", StringComparison.Ordinal),
        UriHostNameType.IPv6 => System.Net.IPAddress.TryParse(u.IdnHost.Trim('[', ']'), out System.Net.IPAddress? ip) && ip.Equals(System.Net.IPAddress.IPv6Loopback),
        UriHostNameType.Dns => u.IdnHost.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                               || u.IdnHost.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase),
        _ => false,
    };

    /// <summary>Returns true for a host that .NET reports as localhost although it was written otherwise. .NET
    /// reads the name "loopback" as localhost, while a browser resolves it through DNS, which can point anywhere.</summary>
    private static bool ReadAsLocalhost(Uri u, string written)
    {
        if (u.HostNameType != UriHostNameType.Dns || !u.IdnHost.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string s = written.Trim();
        int scheme = s.IndexOf("://", StringComparison.Ordinal);
        string authority = scheme < 0 ? s : s[(scheme + 3)..];
        int end = authority.IndexOfAny(['/', '?', '#', '\\']);
        authority = end < 0 ? authority : authority[..end];
        string host = authority[(authority.LastIndexOf('@') + 1)..];
        int port = host.IndexOf(':');
        return !(port < 0 ? host : host[..port]).Equals("localhost", StringComparison.OrdinalIgnoreCase);
    }

    private static string HostPart(Uri u) => u.HostNameType == UriHostNameType.IPv6 ? "[" + u.IdnHost + "]" : u.IdnHost;

    /// <summary>Returns a label in its stored form, with hidden characters removed (<see cref="ForeignText"/>),
    /// whitespace collapsed and ends trimmed. Returns null when the result is still too long.</summary>
    public static string? CleanLabel(string? label)
    {
        string cleaned = ForeignText.Clean(label, int.MaxValue);
        return cleaned.Length <= MaxLabelLength ? cleaned : null;
    }

    private static bool IsValidId(string id)
    {
        if (id.Length is 0 or > MaxIdLength)
        {
            return false;
        }

        foreach (char c in id)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            {
                return false;
            }
        }

        return true;
    }

    private static string? ReadString(ref Utf8JsonReader reader) =>
        reader.TokenType switch
        {
            JsonTokenType.String => reader.GetString(),
            JsonTokenType.Null => null,
            _ => throw new InvalidOperationException("not a string"),
        };

    private static string Shorten(string s) => s.Length > 24 ? s[..24] + "..." : s;

    private static CompanionRequest? Fail(out CompanionError? error, string message)
    {
        error = new CompanionError(CompanionErrors.BadRequest, message);
        return null;
    }
}

/// <summary>Lists the error codes of the browser link protocol (the "code" field of a refusal).</summary>
public static class CompanionErrors
{
    /// <summary>The request is malformed or a field is invalid.</summary>
    public const string BadRequest = "bad-request";

    public const string TooLarge = "too-large";

    public const string UnsupportedVersion = "unsupported-version";

    public const string UnknownType = "unknown-type";

    /// <summary>Xrypt is not running, and the request did not start it.</summary>
    public const string NotRunning = "not-running";

    /// <summary>No vault exists yet, so Xrypt needs to be set up first.</summary>
    public const string NoVault = "no-vault";

    /// <summary>The vault is locked.</summary>
    public const string Locked = "locked";

    /// <summary>The wallet on screen is still starting.</summary>
    public const string NotReady = "not-ready";

    /// <summary>The user is busy with something (a payment under confirmation, a form in progress, a payment
    /// to check), and the request changed nothing.</summary>
    public const string Busy = "busy";

    /// <summary>Never sent: a watch-only wallet gets <see cref="Busy"/>, so the reply does not tell it from a payment
    /// under confirmation. Kept so that a reply from an older version still passes the host's check.</summary>
    public const string WatchOnly = "watch-only";

    /// <summary>Too many requests of this type arrived in a short time.</summary>
    public const string TooMany = "too-many";

    /// <summary>The app could not complete the request; the message gives the reason.</summary>
    public const string Failed = "failed";

    /// <summary>The user has not connected this browser in Settings, or refused its extension.</summary>
    public const string NotConnected = "not-connected";

    /// <summary>The complete set of codes a reply may carry; the native host drops any other.</summary>
    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        BadRequest, TooLarge, UnsupportedVersion, UnknownType, NotRunning, NoVault, Locked, NotReady, Busy, WatchOnly, TooMany, Failed, NotConnected,
    };
}
