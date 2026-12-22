using System.Net;
using System.Text;
using Xrypt.Engine.Updates;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Check for updates: one GET to the official repository's latest release over the route given, the tag read
/// strictly, the versions compared, and every failure told in fixed text.</summary>
public class UpdateCheckerTests
{
    private sealed class Server : HttpMessageHandler
    {
        public Func<HttpRequestMessage, HttpResponseMessage> Answer { get; set; } = _ => Json("""{"tag_name":"v1.0.8","draft":false,"prerelease":false}""");

        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(Answer(request));
        }
    }

    /// <summary>A body whose length is not known in advance, as a chunked answer is.</summary>
    private sealed class Unsized(byte[] bytes) : MemoryStream(bytes)
    {
        public override bool CanSeek => false;
    }

    private static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static (UpdateChecker Checker, Server Server, List<string?> Proxies) Rig()
    {
        var server = new Server();
        var proxies = new List<string?>();
        var checker = new UpdateChecker(proxy =>
        {
            proxies.Add(proxy);
            return new HttpClient(server, disposeHandler: false);
        });
        return (checker, server, proxies);
    }

    [Fact]
    public async Task ANewerReleaseIsNamed()
    {
        var (checker, server, _) = Rig();
        server.Answer = _ => Json("""{"tag_name":"v1.0.9","draft":false,"prerelease":false,"body":"notes"}""");
        UpdateResult result = await checker.CheckAsync("1.0.8", "127.0.0.1:9050", CancellationToken.None);
        Assert.Equal(UpdateStatus.Newer, result.Status);
        Assert.Equal("1.0.9", result.Latest);
        Assert.Equal("Xrypt 1.0.9 is available. You have 1.0.8.", result.Message);
    }

    [Theory]
    [InlineData("v1.0.8", "1.0.8")]
    [InlineData("v1.0.7", "1.0.8")] // a build newer than the latest release
    [InlineData("v1.0.8", "1.0.8a")]
    [InlineData("v0.9.9", "1.0.0")]
    public async Task TheSameOrAnOlderReleaseIsUpToDate(string tag, string current)
    {
        var (checker, server, _) = Rig();
        server.Answer = _ => Json($$"""{"tag_name":"{{tag}}"}""");
        UpdateResult result = await checker.CheckAsync(current, null, CancellationToken.None);
        Assert.Equal(UpdateStatus.UpToDate, result.Status);
        Assert.StartsWith($"Xrypt {current} is up to date.", result.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("v1.0.8a", "1.0.8")]
    [InlineData("v1.0.10", "1.0.9")]
    [InlineData("v1.1.0", "1.0.99")]
    [InlineData("v2.0.0", "1.9.9b")]
    public async Task VersionsCompareByNumberThenLetter(string tag, string current)
    {
        var (checker, server, _) = Rig();
        server.Answer = _ => Json($$"""{"tag_name":"{{tag}}"}""");
        Assert.Equal(UpdateStatus.Newer, (await checker.CheckAsync(current, null, CancellationToken.None)).Status);
    }

    [Fact]
    public async Task OneGetGoesToTheFixedAddressOverTheRouteGiven()
    {
        var (checker, server, proxies) = Rig();
        await checker.CheckAsync("1.0.8", " 127.0.0.1:9050 ", CancellationToken.None);
        await checker.CheckAsync("1.0.8", null, CancellationToken.None);
        await checker.CheckAsync("1.0.8", "  ", CancellationToken.None);
        Assert.Equal(new string?[] { "127.0.0.1:9050", null, null }, proxies);
        Assert.Equal(3, server.Requests.Count);
        foreach (HttpRequestMessage request in server.Requests)
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("https://api.github.com/repos/Xrypt-Wallet/Xrypt-Wallet/releases/latest", request.RequestUri!.AbsoluteUri);
            Assert.Equal("Xrypt", request.Headers.UserAgent.ToString());
            Assert.Null(request.Content);
        }
    }

    [Theory]
    [InlineData("""{"tag_name":"v1.0.9","draft":true}""")]
    [InlineData("""{"tag_name":"v1.0.9","prerelease":true}""")]
    [InlineData("""{"tag_name":"latest"}""")]
    [InlineData("""{"tag_name":"\ud800"}""")] // no valid text
    [InlineData("""{"tag_name":"v1.0.9<script>"}""")]
    [InlineData("""{"tag_name":"v1.0.9 see https://elsewhere.example"}""")]
    [InlineData("""{"tag_name":"v11111.0.0"}""")]
    [InlineData("""{"tag_name":9}""")]
    [InlineData("""{"name":"v1.0.9"}""")]
    [InlineData("""["v1.0.9"]""")]
    [InlineData("not json")]
    [InlineData("")]
    public async Task AnAnswerWithoutAReadableReleaseFails(string body)
    {
        var (checker, server, _) = Rig();
        server.Answer = _ => Json(body);
        UpdateResult result = await checker.CheckAsync("1.0.8", null, CancellationToken.None);
        Assert.Equal(UpdateStatus.Failed, result.Status);
        Assert.Equal("GitHub's answer has no release version Xrypt can read.", result.Message);
        Assert.Empty(result.Latest);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "GitHub turned the check away for now")]
    [InlineData(HttpStatusCode.TooManyRequests, "GitHub turned the check away for now")]
    [InlineData(HttpStatusCode.NotFound, "GitHub lists no published release.")]
    [InlineData(HttpStatusCode.Found, "GitHub answered HTTP 302.")]
    [InlineData(HttpStatusCode.InternalServerError, "GitHub answered HTTP 500.")]
    public async Task AnotherStatusFailsWithFixedText(HttpStatusCode status, string message)
    {
        var (checker, server, _) = Rig();
        server.Answer = _ => Json("""{"tag_name":"v9.9.9","message":"words from the server"}""", status);
        UpdateResult result = await checker.CheckAsync("1.0.8", null, CancellationToken.None);
        Assert.Equal(UpdateStatus.Failed, result.Status);
        Assert.StartsWith(message, result.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("words from the server", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ATooLargeAnswerFailsDeclaredOrNot()
    {
        var (checker, server, _) = Rig();
        string huge = """{"tag_name":"v1.0.9","body":" """ + new string('x', UpdateChecker.MaxBodyBytes) + "\"}";
        server.Answer = _ => Json(huge);
        UpdateResult declared = await checker.CheckAsync("1.0.8", null, CancellationToken.None);
        server.Answer = _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new Unsized(Encoding.UTF8.GetBytes(huge))) };
        UpdateResult streamed = await checker.CheckAsync("1.0.8", null, CancellationToken.None);
        Assert.Equal("GitHub's answer is larger than any release.", declared.Message);
        Assert.Equal("GitHub's answer is larger than any release.", streamed.Message);
    }

    [Fact]
    public async Task AnUnreachableServerFails()
    {
        var (checker, server, _) = Rig();
        server.Answer = _ => throw new HttpRequestException("connection refused by 10.0.0.1");
        UpdateResult result = await checker.CheckAsync("1.0.8", "127.0.0.1:9050", CancellationToken.None);
        Assert.Equal(new UpdateResult(UpdateStatus.Failed, string.Empty, "GitHub could not be reached."), result);
    }

    [Fact]
    public async Task ABuildWithoutAReleaseVersionSendsNothing()
    {
        var (checker, server, _) = Rig();
        UpdateResult result = await checker.CheckAsync("", null, CancellationToken.None);
        Assert.Equal(UpdateStatus.Failed, result.Status);
        Assert.Empty(server.Requests);
    }

    [Theory]
    [InlineData("1.0.8", 1, 0, 8, '\0')]
    [InlineData("v1.0.8", 1, 0, 8, '\0')]
    [InlineData("1.0.8a", 1, 0, 8, 'a')]
    [InlineData("1.0.8+3f2a9c1", 1, 0, 8, '\0')]
    [InlineData("1.0.8-beta.1", 1, 0, 8, '\0')]
    [InlineData(" 10.20.30 ", 10, 20, 30, '\0')]
    public void VersionsAreReadAsReleasesWriteThem(string text, int major, int minor, int build, char revision)
    {
        Assert.True(UpdateChecker.TryParseVersion(text, out Version version, out char letter));
        Assert.Equal(new Version(major, minor, build), version);
        Assert.Equal(revision, letter);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("1.0")]
    [InlineData("1.0.8.1")]
    [InlineData("1.0.8ab")]
    [InlineData("1.0.8A")]
    [InlineData("x1.0.8")]
    [InlineData("1.0.\u0668")] // an Arabic-Indic digit is not a digit of a release version
    public void OtherTextIsNotAVersion(string? text) => Assert.False(UpdateChecker.TryParseVersion(text, out _, out _));
}
