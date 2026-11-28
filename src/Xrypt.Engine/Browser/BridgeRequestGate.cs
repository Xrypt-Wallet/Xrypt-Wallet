namespace Xrypt.Engine.Browser;

/// <summary>
/// Holds a browser "receive" request until the user approves it, because each one creates a subaddress and
/// records it in the vault. The first request only raises the question (the app shows "Share address"). After
/// the user clicks to allow it (no key activates the button, and with Enhanced Security on, input from other
/// programs is dropped), the next request from the same browser, the same site (its full origin: scheme, host
/// and port) and the same wallet within <see cref="Lifetime"/> receives the address. Each approval yields one
/// address and serves one browser only. The class is not thread-safe; the app uses it on the UI thread.
/// </summary>
public sealed class BridgeRequestGate
{
    /// <summary>How long a question waits for the user, and how long an approval stays valid.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(2);

    private readonly Func<long> _now;
    private (object Owner, CompanionCaller Caller, string Site, long Since)? _asked;
    private (object Owner, CompanionCaller Caller, string Site, long Since)? _allowed;

    /// <param name="now">Milliseconds from a steady clock (Environment.TickCount64 by default).</param>
    public BridgeRequestGate(Func<long>? now = null) => _now = now ?? (() => Environment.TickCount64);

    /// <summary>Gets the site (origin) whose request waits for the user, or null.</summary>
    public string? AskedHost => _asked is { } a && Fresh(a.Since) ? a.Site : null;

    /// <summary>Gets the browser whose request waits for the user, or null.</summary>
    public CompanionCaller? AskedCaller => _asked is { } a && Fresh(a.Since) ? a.Caller : null;

    /// <summary>Takes a request from <paramref name="caller"/> for site <paramref name="host"/> (a normalized
    /// origin, so https://shop.example differs from http://shop.example:8443) against the wallet of
    /// <paramref name="owner"/>. Returns true, consuming the approval, when the user approved exactly this.
    /// Otherwise the request replaces any earlier question waiting for the user and the method returns false.</summary>
    public bool TryTake(object owner, CompanionCaller caller, string host)
    {
        ArgumentNullException.ThrowIfNull(owner);
        ArgumentNullException.ThrowIfNull(host);
        if (_allowed is { } a && ReferenceEquals(a.Owner, owner) && a.Caller == caller
            && string.Equals(a.Site, host, StringComparison.Ordinal) && Fresh(a.Since))
        {
            _allowed = null;
            return true;
        }

        _asked = (owner, caller, host, _now());
        return false;
    }

    /// <summary>Records the user's approval of the waiting question and returns true when that question was still fresh.</summary>
    public bool Allow()
    {
        if (_asked is not { } a || !Fresh(a.Since))
        {
            _asked = null;
            return false;
        }

        _asked = null;
        _allowed = (a.Owner, a.Caller, a.Site, _now());
        return true;
    }

    /// <summary>Drops the waiting question and any approval, for a dismissal or when the app locks.</summary>
    public void Clear()
    {
        _asked = null;
        _allowed = null;
    }

    /// <summary>Drops the question and approval of <paramref name="caller"/> after it was disconnected; those of
    /// another browser stay.</summary>
    public void Forget(CompanionCaller caller)
    {
        if (_asked is { } a && a.Caller == caller)
        {
            _asked = null;
        }

        if (_allowed is { } b && b.Caller == caller)
        {
            _allowed = null;
        }
    }

    private bool Fresh(long since) => _now() - since <= (long)Lifetime.TotalMilliseconds;

    /// <summary>Returns the label text that follows the "Browser: " prefix on the new address. Unless the user
    /// enabled saving site names in Settings, nothing the browser sent reaches the vault: the text is empty and
    /// the address reads just "Browser". When enabled, the text is the label typed in the extension, or else
    /// the site.</summary>
    public static string LabelFor(string label, string origin, bool saveSiteNames)
    {
        ArgumentNullException.ThrowIfNull(label);
        if (!saveSiteNames)
        {
            return string.Empty;
        }

        string host = CompanionProtocol.HostOf(origin);
        return label.Length > 0 ? label : host.Length > 0 ? host : "no page";
    }
}
