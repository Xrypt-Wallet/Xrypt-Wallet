namespace Xrypt.Engine;

/// <summary>
/// Where Xrypt is published. The program, its installers, the checksums and the Browser link all come from these
/// addresses and from nowhere else, and the app names them in Settings so that a user who found a download on
/// another site can compare. They are fixed in the code on purpose: nothing a user, a setting, a file or a network
/// answer provides can change them, and the app opens only these addresses when it opens one at all.
/// </summary>
public static class OfficialSource
{
    /// <summary>The GitHub organization that owns both repositories.</summary>
    public const string Organization = "Xrypt-Wallet";

    /// <summary>The repository of the program: source, releases, checksums and the security policy.</summary>
    public const string RepositoryUrl = "https://github.com/Xrypt-Wallet/Xrypt-Wallet";

    /// <summary>The page the release archives, installers and <c>SHA256SUMS</c> are attached to.</summary>
    public const string ReleasesUrl = RepositoryUrl + "/releases";

    /// <summary>The folder of the Chrome and Firefox extension, which lives in the same repository.</summary>
    public const string BrowserLinkUrl = RepositoryUrl + "/tree/main/extension";

    /// <summary>The address as people read it on a screen, without the scheme.</summary>
    public const string RepositoryText = "github.com/Xrypt-Wallet/Xrypt-Wallet";

    /// <summary>Returns true only for the two addresses above, compared exactly. It gates what the app opens.</summary>
    public static bool IsOfficial(string? url) =>
        string.Equals(url, RepositoryUrl, StringComparison.Ordinal)
        || string.Equals(url, ReleasesUrl, StringComparison.Ordinal)
        || string.Equals(url, BrowserLinkUrl, StringComparison.Ordinal);
}
