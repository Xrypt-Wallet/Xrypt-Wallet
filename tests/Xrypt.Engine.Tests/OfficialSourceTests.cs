using System.Reflection;
using Xrypt.Engine;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Pins the official addresses, so a typo, a rename pass or a copy from another project cannot change where users are sent.</summary>
public class OfficialSourceTests
{
    [Fact]
    public void TheAddressesAreTheOrganizationsRepositories()
    {
        Assert.Equal("https://github.com/Xrypt-Wallet/Xrypt-Wallet", OfficialSource.RepositoryUrl);
        Assert.Equal("https://github.com/Xrypt-Wallet/Xrypt-Wallet/releases", OfficialSource.ReleasesUrl);
        Assert.Equal("https://github.com/Xrypt-Wallet/Xrypt-Wallet/tree/main/extension", OfficialSource.BrowserLinkUrl);
        Assert.Equal("github.com/Xrypt-Wallet/Xrypt-Wallet", OfficialSource.RepositoryText);
        Assert.Equal("Xrypt-Wallet", OfficialSource.Organization);
    }

    [Fact]
    public void EveryAddressIsHttpsOnGithubUnderTheOrganization()
    {
        foreach (string url in new[] { OfficialSource.RepositoryUrl, OfficialSource.ReleasesUrl, OfficialSource.BrowserLinkUrl })
        {
            var uri = new Uri(url);
            Assert.Equal("https", uri.Scheme);
            Assert.Equal("github.com", uri.Host);
            Assert.StartsWith("/" + OfficialSource.Organization + "/", uri.AbsolutePath, StringComparison.Ordinal);
            Assert.True(uri.IsDefaultPort);
            Assert.Equal(string.Empty, uri.Query);
            Assert.Equal(string.Empty, uri.UserInfo);
        }

        Assert.EndsWith(OfficialSource.RepositoryText, OfficialSource.RepositoryUrl, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://github.com/Xrypt-Wallet/Xrypt-Wallet", true)]
    [InlineData("https://github.com/Xrypt-Wallet/Xrypt-Wallet/releases", true)]
    [InlineData("https://github.com/Xrypt-Wallet/Xrypt-Wallet/tree/main/extension", true)]
    [InlineData("https://github.com/Xrypt-Wallet/Xrypt-Wallet/", false)]
    [InlineData("http://github.com/Xrypt-Wallet/Xrypt-Wallet", false)]
    [InlineData("https://github.com/Xrypt-Wallet/Xrypt-Wallet.evil.example", false)]
    [InlineData("https://github.com.evil.example/Xrypt-Wallet/Xrypt-Wallet", false)]
    [InlineData("https://xrypt-wallet.example/", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void OnlyTheFixedAddressesCountAsOfficial(string? url, bool official) => Assert.Equal(official, OfficialSource.IsOfficial(url));

    [Fact]
    public void TheAssemblyCarriesTheSameAddress()
    {
        string? value = typeof(OfficialSource).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => a.Key == "RepositoryUrl")?.Value;
        Assert.Equal(OfficialSource.RepositoryUrl, value);
    }
}
