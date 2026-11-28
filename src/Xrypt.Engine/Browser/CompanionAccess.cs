namespace Xrypt.Engine.Browser;

/// <summary>Decides what the app does with a request on the local channel before reading what it asks.</summary>
public enum CompanionAccessDecision
{
    /// <summary>The request is answered.</summary>
    Allow,

    /// <summary>The request is refused because the user has not connected this browser in Settings, or the
    /// sender cannot make requests of this type.</summary>
    NotConnected,

    /// <summary>The browser is connected but its extension was never approved. The app asks the user
    /// ("A browser extension wants to connect") and refuses requests until the user answers.</summary>
    NeedsPairing,

    /// <summary>The user refused this browser's extension, so requests are refused without asking again.
    /// Connecting the browser again in Settings clears the answer.</summary>
    Refused,
}

/// <summary>
/// Decides who may use the browser link channel. The channel stays open while the app runs, because a second
/// launch (a clicked monero: link, or starting Xrypt again) hands over its link or "show" through it.
/// <list type="bullet">
/// <item>A link hand-off ("via" link) may only open a payment request or bring the window forward, whatever
/// the settings say. It can never read the state or obtain an address.</item>
/// <item>Requests from a browser (status, show, pay, receive) are answered only for a browser the user
/// connected in Settings. That is off by default, and until then browsers get "not-connected".</item>
/// </list>
/// "via" is whatever the native host or the second launch claims, and any program running as the user can
/// claim the same. This limits what an unconnected install exposes; it does not authenticate the sender.
/// </summary>
public static class CompanionAccess
{
    /// <summary>Returns the settings key of a browser (as <c>AppSettings.ConnectedBrowsers</c> stores it), or null for a link.</summary>
    public static string? BrowserKey(CompanionCaller via) => via switch
    {
        CompanionCaller.Chrome => "chrome",
        CompanionCaller.Firefox => "firefox",
        _ => null,
    };

    /// <summary>Returns the key under which the user's approval or refusal is stored: the browser plus the one
    /// extension id it lets use the host ("chrome:iaep...", "firefox:bridge@..."), or null for a link. A release
    /// that allowed a different id would therefore ask again.</summary>
    public static string? PairingKey(CompanionCaller via) => via switch
    {
        CompanionCaller.Chrome => "chrome:" + string.Join(",", BrowserRegistration.ChromeExtensionIds),
        CompanionCaller.Firefox => "firefox:" + string.Join(",", BrowserRegistration.FirefoxExtensionIds),
        _ => null,
    };

    /// <summary>Returns the extension ids shown in the pairing question.</summary>
    public static string ExtensionIds(CompanionCaller via) => via switch
    {
        CompanionCaller.Chrome => string.Join(", ", BrowserRegistration.ChromeExtensionIds),
        CompanionCaller.Firefox => string.Join(", ", BrowserRegistration.FirefoxExtensionIds),
        _ => string.Empty,
    };

    /// <summary>Applies the connection check and then pairing, so a connected browser's extension is answered
    /// only after the user approved it in the app.</summary>
    public static CompanionAccessDecision Decide(CompanionRequest request, IReadOnlyCollection<string> connectedBrowsers,
        IReadOnlyCollection<string> allowedExtensions, IReadOnlyCollection<string> refusedExtensions)
    {
        ArgumentNullException.ThrowIfNull(allowedExtensions);
        ArgumentNullException.ThrowIfNull(refusedExtensions);
        CompanionAccessDecision gate = Decide(request, connectedBrowsers);
        if (gate != CompanionAccessDecision.Allow || request.Via == CompanionCaller.Link || PairingKey(request.Via) is not { } key)
        {
            return gate;
        }

        return refusedExtensions.Contains(key) ? CompanionAccessDecision.Refused
            : allowedExtensions.Contains(key) ? CompanionAccessDecision.Allow
            : CompanionAccessDecision.NeedsPairing;
    }

    /// <summary>Applies only the connection check (the Connect switch in Settings), without pairing.</summary>
    public static CompanionAccessDecision Decide(CompanionRequest request, IReadOnlyCollection<string> connectedBrowsers)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(connectedBrowsers);
        if (request.Via == CompanionCaller.Link)
        {
            return request.Type is CompanionRequestType.Pay or CompanionRequestType.Show
                ? CompanionAccessDecision.Allow
                : CompanionAccessDecision.NotConnected;
        }

        return BrowserKey(request.Via) is { } key && connectedBrowsers.Contains(key)
            ? CompanionAccessDecision.Allow
            : CompanionAccessDecision.NotConnected;
    }
}
