using System.Text;
using System.Text.Json;
using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

/// <summary>Covers the browser link messages, which are parsed strictly on the way in and written exactly on the way out.</summary>
public class CompanionProtocolTests
{
    private static string Ch(int codePoint) => ForeignTextTests.Ch(codePoint);

    private const string Address = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

    private static CompanionRequest? Parse(string json, CompanionCaller? via, out CompanionError? error) =>
        CompanionProtocol.Parse(Encoding.UTF8.GetBytes(json), via, out error);

    [Fact]
    public void APaymentRequestFromChromeParses()
    {
        CompanionRequest? r = Parse($$"""{"v":1,"id":"a1","type":"pay","uri":"monero:{{Address}}?tx_amount=1.5","origin":"https://Shop.Example/checkout?x=1"}""", CompanionCaller.Chrome, out CompanionError? error);

        Assert.Null(error);
        Assert.Equal(new CompanionRequest("a1", CompanionRequestType.Pay, CompanionCaller.Chrome, $"monero:{Address}?tx_amount=1.5", "https://shop.example"), r);
    }

    [Fact]
    public void TheBrowserDoesNotGetToSayWhoItIs()
    {
        CompanionRequest? r = Parse("""{"v":1,"id":"a","type":"status","via":"link"}""", CompanionCaller.Firefox, out _);
        Assert.Equal(CompanionCaller.Firefox, r!.Via);
    }

    [Fact]
    public void OnTheLocalChannelViaIsRequired()
    {
        Assert.Null(Parse("""{"v":1,"id":"a","type":"status"}""", via: null, out CompanionError? error));
        Assert.Equal(CompanionErrors.BadRequest, error!.Code);
        Assert.Equal(CompanionCaller.Link, Parse("""{"v":1,"id":"a","type":"status","via":"link"}""", via: null, out _)!.Via);
    }

    [Fact]
    public void SerializedRequestsParseBackUnchanged()
    {
        var request = new CompanionRequest("x-9_Z", CompanionRequestType.Receive, CompanionCaller.Chrome, Origin: "https://shop.example", Label: "Shop \"refunds\"");
        Assert.Equal(request, CompanionProtocol.Parse(CompanionProtocol.Serialize(request), via: null, out CompanionError? error));
        Assert.Null(error);
        Assert.DoesNotContain((byte)'\n', CompanionProtocol.Serialize(request));
    }

    [Theory]
    [InlineData("""[1,2]""", CompanionErrors.BadRequest)]
    [InlineData("""not json""", CompanionErrors.BadRequest)]
    [InlineData("""{"v":1,"id":"a","type":"status"} {}""", CompanionErrors.BadRequest)]
    [InlineData("""{"v":2,"id":"a","type":"status"}""", CompanionErrors.UnsupportedVersion)]
    [InlineData("""{"id":"a","type":"status"}""", CompanionErrors.UnsupportedVersion)]
    [InlineData("""{"v":"1","id":"a","type":"status"}""", CompanionErrors.BadRequest)]
    [InlineData("""{"v":1,"id":"","type":"status"}""", CompanionErrors.BadRequest)]
    [InlineData("""{"v":1,"id":"a b","type":"status"}""", CompanionErrors.BadRequest)]
    [InlineData("""{"v":1,"id":"a","type":"status","type":"pay"}""", CompanionErrors.BadRequest)]
    [InlineData("""{"v":1,"id":"a","type":"sign"}""", CompanionErrors.UnknownType)]
    [InlineData("""{"v":1,"id":"a","type":"pay"}""", CompanionErrors.BadRequest)]
    [InlineData("""{"v":1,"id":"a","type":"pay","uri":"bitcoin:1abc"}""", CompanionErrors.BadRequest)]
    [InlineData("""{"v":1,"id":"a","type":"pay","uri":"monero:4x\nmore"}""", CompanionErrors.BadRequest)]
    [InlineData("""{"v":1,"id":"a","type":"pay","uri":42}""", CompanionErrors.BadRequest)]
    [InlineData("""{"v":1,"id":"a","type":"status","origin":"javascript:alert(1)"}""", CompanionErrors.BadRequest)]
    [InlineData("""{"v":1,"id":"a","type":"status","origin":"https://user:pw@shop.example"}""", CompanionErrors.BadRequest)]
    [InlineData("""{"v":1,"id":"a","type":"receive","label":"0123456789012345678901234567890123456789X"}""", CompanionErrors.BadRequest)]
    public void RefusesWhatItShould(string json, string code)
    {
        Assert.Null(Parse(json, CompanionCaller.Chrome, out CompanionError? error));
        Assert.Equal(code, error!.Code);
        Assert.False(string.IsNullOrWhiteSpace(error.Message));
    }

    [Fact]
    public void LimitsHoldAtTheirEdges()
    {
        string id = new string('a', CompanionProtocol.MaxIdLength);
        Assert.NotNull(Parse($$"""{"v":1,"id":"{{id}}","type":"status"}""", CompanionCaller.Chrome, out _));
        Assert.Null(Parse($$"""{"v":1,"id":"{{id}}b","type":"status"}""", CompanionCaller.Chrome, out _));

        string head = "monero:" + Address + "?tx_description=";
        string longest = head + new string('x', CompanionProtocol.MaxUriLength - head.Length);
        Assert.NotNull(CompanionProtocol.CleanPaymentUri(longest));
        Assert.Null(CompanionProtocol.CleanPaymentUri(longest + "x"));

        string page = "https://shop.example/";
        Assert.Equal("https://shop.example", CompanionProtocol.NormalizeOrigin(page + new string('p', CompanionProtocol.MaxOriginLength - page.Length)));
        Assert.Null(CompanionProtocol.NormalizeOrigin(page + new string('p', CompanionProtocol.MaxOriginLength - page.Length + 1)));

        // The request object plus seven nested arrays in an unknown field pass, and one more level is refused.
        Assert.NotNull(Parse("""{"v":1,"id":"a","type":"status","x":[[[[[[[1]]]]]]]}""", CompanionCaller.Chrome, out _));
        Assert.Null(Parse("""{"v":1,"id":"a","type":"status","x":[[[[[[[[1]]]]]]]]}""", CompanionCaller.Chrome, out CompanionError? deep));
        Assert.Equal(CompanionErrors.BadRequest, deep!.Code);
    }

    [Fact]
    public async Task ALineMayBeExactlyTheLimitAndNoLonger()
    {
        int max = CompanionProtocol.MaxRequestBytes;
        byte[] exact = new byte[max + 1];
        Array.Fill(exact, (byte)'x');
        exact[^1] = (byte)'\n';
        Assert.Equal(max, (await CompanionWire.ReadLineAsync(new MemoryStream(exact), max))!.Length);

        byte[] over = new byte[max + 2];
        Array.Fill(over, (byte)'x');
        over[^1] = (byte)'\n';
        await Assert.ThrowsAsync<InvalidDataException>(() => CompanionWire.ReadLineAsync(new MemoryStream(over), max));
    }

    [Fact]
    public void OversizedRequestsAreRefusedBeforeParsing()
    {
        string json = "{\"v\":1,\"id\":\"a\",\"type\":\"status\",\"pad\":\"" + new string('x', CompanionProtocol.MaxRequestBytes) + "\"}";
        Assert.Null(Parse(json, CompanionCaller.Chrome, out CompanionError? error));
        Assert.Equal(CompanionErrors.TooLarge, error!.Code);
    }

    /// <summary>What the browser may send never grows past the limit of the local channel.</summary>
    [Fact]
    public void TheCopyForTheLocalChannelFitsItsLimit()
    {
        string head = "monero:" + Address + "?tx_description=";
        var request = new CompanionRequest(new string('a', CompanionProtocol.MaxIdLength), CompanionRequestType.Pay, CompanionCaller.Firefox,
            head + new string('+', CompanionProtocol.MaxUriLength - head.Length), "https://" + string.Join('.', Enumerable.Repeat(new string('b', 60), 4)) + ":65535");
        byte[] line = CompanionProtocol.Serialize(request);
        Assert.InRange(line.Length, CompanionProtocol.MaxRequestBytes + 1, CompanionProtocol.MaxLocalRequestBytes);
        Assert.Equal(request, CompanionProtocol.Parse(line, via: null, out _));

        // Every field at its longest, six bytes for each character.
        Assert.True(6 * (CompanionProtocol.MaxUriLength + CompanionProtocol.MaxOriginLength + CompanionProtocol.MaxLabelLength + CompanionProtocol.MaxIdLength + 95) + 200
                    <= CompanionProtocol.MaxLocalRequestBytes);
        Assert.Null(CompanionProtocol.Parse(new byte[CompanionProtocol.MaxLocalRequestBytes + 1], via: null, out CompanionError? error));
        Assert.Equal(CompanionErrors.TooLarge, error!.Code);
    }

    [Fact]
    public void UnknownFieldsOfALaterVersionAreIgnored()
    {
        Assert.NotNull(Parse("""{"v":1,"id":"a","type":"status","extra":{"nested":[1,2,{"x":null}]}}""", CompanionCaller.Chrome, out _));
    }

    [Theory]
    [InlineData("https://shop.example/a/b?c=d#e", "https://shop.example")]
    [InlineData("http://localhost:8080/", "http://localhost:8080")]
    [InlineData("https://xn--80ak6aa92e.com/", "https://xn--80ak6aa92e.com")]
    [InlineData("https://аррӏе.com/", "https://xn--80ak6aa92e.com")] // a Cyrillic look-alike appears as punycode
    public void OriginsAreReducedToSchemeAndAsciiHost(string origin, string expected) =>
        Assert.Equal(expected, CompanionProtocol.NormalizeOrigin(origin));

    [Theory]
    [InlineData("http://[::1]:3000/x", "http://[::1]:3000")]
    [InlineData("https://[2001:db8::1]/", "https://[2001:db8::1]")]
    public void Ipv6OriginsKeepTheirBracketsAndRoundTrip(string origin, string expected)
    {
        string? normalized = CompanionProtocol.NormalizeOrigin(origin);
        Assert.Equal(expected, normalized);
        Assert.Equal(expected, CompanionProtocol.NormalizeOrigin(normalized));
        Assert.StartsWith("[", CompanionProtocol.HostOf(expected));
    }

    [Theory]
    [InlineData("http://shop.example:0/")]
    public void OddOriginsAreRefused(string origin) => Assert.Null(CompanionProtocol.NormalizeOrigin(origin));

    [Fact]
    public void OriginsWithHiddenCharactersAreRefused() =>
        Assert.Null(CompanionProtocol.NormalizeOrigin("https://shop" + Ch(0x202E) + ".example/"));

    [Fact]
    public void OnlyPlainHttpPagesOffThisComputerAreInsecure()
    {
        Assert.True(CompanionProtocol.IsInsecureOrigin("http://shop.example"));
        Assert.False(CompanionProtocol.IsInsecureOrigin("https://shop.example"));
        Assert.False(CompanionProtocol.IsInsecureOrigin("http://localhost:8080"));
        Assert.False(CompanionProtocol.IsInsecureOrigin("http://[::1]:3000"));
    }

    /// <summary>Uses the same table as the extension test of isInsecurePage (extension/test/browser-link.test.mjs), so the
    /// app and the popup flag the same pages.</summary>
    [Theory]
    [InlineData("http://shop.example", true)]
    [InlineData("http://loopback", true)] // only a name, which DNS can resolve anywhere
    [InlineData("http://loopback.example", true)]
    [InlineData("http://localhost.example", true)]
    [InlineData("http://10.0.0.1", true)]
    [InlineData("http://[::2]", true)]
    [InlineData("http://localhost", false)]
    [InlineData("http://LocalHost:8080", false)]
    [InlineData("http://shop.localhost", false)]
    [InlineData("http://127.0.0.1:3000", false)]
    [InlineData("http://127.0.0.2", false)]
    [InlineData("http://[::1]", false)]
    [InlineData("https://shop.example", false)]
    [InlineData("not a url", false)]
    public void TheAppAndTheExtensionFlagTheSamePages(string origin, bool insecure) =>
        Assert.Equal(insecure, CompanionProtocol.IsInsecureOrigin(origin));

    [Fact]
    public void TheNameLoopbackIsNeverPassedOffAsLocalhost()
    {
        // .NET's Uri reads the host name "loopback" as localhost, while a browser resolves it through DNS.
        Assert.Null(CompanionProtocol.NormalizeOrigin("http://loopback"));
        Assert.Null(CompanionProtocol.NormalizeOrigin("http://LOOPBACK:8080"));
        Assert.Equal("http://localhost:8080", CompanionProtocol.NormalizeOrigin("http://LocalHost:8080"));
        Assert.Equal("http://loopback.example", CompanionProtocol.NormalizeOrigin("http://loopback.example"));
    }

    [Fact]
    public void LabelsLoseControlAndDirectionCharacters()
    {
        Assert.Equal("Shop refunds", CompanionProtocol.CleanLabel("  Shop\t" + Ch(0x202E) + "refunds" + Ch(0x07) + "  "));
        Assert.Equal("Shop refunds", CompanionProtocol.CleanLabel("Shop" + Ch(0x2028) + Ch(0x200B) + "refunds" + Ch(0xE0041)));
        Assert.Equal(string.Empty, CompanionProtocol.CleanLabel(null));
        Assert.Null(CompanionProtocol.CleanLabel(new string('a', CompanionProtocol.MaxLabelLength + 1)));
    }

    [Fact]
    public void PaymentLinksWithHiddenCharactersAreRefused()
    {
        // A right-to-left override, a line separator, a tag character outside the BMP, a lone surrogate and NEL.
        foreach (string hidden in new[] { Ch(0x202E), Ch(0x2028), Ch(0xE0041), Ch(0xD800), Ch(0x85) })
        {
            Assert.Null(CompanionProtocol.CleanPaymentUri("monero:" + Address + "?tx_description=a" + hidden + "b"));
        }

        Assert.NotNull(CompanionProtocol.CleanPaymentUri("monero:" + Address + "?tx_description=Rent%20July"));
        Assert.NotNull(CompanionProtocol.CleanPaymentUri("monero:" + Address + "?recipient_name=Café"));
        Assert.Null(CompanionProtocol.CleanPaymentUri("monero:" + new string('4', CompanionProtocol.MaxUriLength)));
    }

    [Fact]
    public void InvalidUtf8IsABadRequestNotACrash()
    {
        byte[] json = Encoding.UTF8.GetBytes("""{"v":1,"id":"a","type":"receive","label":"xx"}""");
        int at = Array.IndexOf(json, (byte)'x');
        json[at] = 0xC3; // a lead byte followed by an ASCII byte is not valid UTF-8
        Assert.Null(CompanionProtocol.Parse(json, CompanionCaller.Chrome, out CompanionError? error));
        Assert.Equal(CompanionErrors.BadRequest, error!.Code);
    }

    [Fact]
    public void RepliesAreExactJson()
    {
        Assert.Equal("""{"v":1,"id":"a","ok":true,"state":"locked"}""",
            Encoding.UTF8.GetString(CompanionProtocol.Ok("a", w => w.WriteString("state", "locked"))));
        Assert.Equal("""{"v":1,"id":"b","ok":false,"error":{"code":"locked","message":"Unlock Xrypt first."}}""",
            Encoding.UTF8.GetString(CompanionProtocol.Fail("b", new CompanionError(CompanionErrors.Locked, "Unlock Xrypt first."))));
    }

    private static CompanionRequest Request(CompanionRequestType type, string id = "a") => new(id, type, CompanionCaller.Chrome);

    private static string? Rebuilt(string reply, CompanionRequestType type, string id = "a") =>
        CompanionProtocol.RebuildReply(Encoding.UTF8.GetBytes(reply), Request(type, id)) is { } bytes ? Encoding.UTF8.GetString(bytes) : null;

    [Fact]
    public void OnlyAProperReplyToThisRequestIsPassedOn()
    {
        Assert.Equal("""{"v":1,"id":"a","ok":true}""", Rebuilt("""{"v":1,"id":"a","ok":true}""", CompanionRequestType.Show));
        Assert.Null(Rebuilt("""{"v":1,"id":"a","ok":true}""", CompanionRequestType.Show, id: "b"));
        Assert.Null(Rebuilt("""{"v":2,"id":"a","ok":true}""", CompanionRequestType.Show));
        Assert.Null(Rebuilt("""{"v":1,"id":"a"}""", CompanionRequestType.Show));
        Assert.Null(Rebuilt("""["v",1]""", CompanionRequestType.Show));
        Assert.Null(Rebuilt("{\"v\":1,\"id\":\"a\",\"ok\":true,\"x\":\"" + new string('y', CompanionProtocol.MaxReplyBytes) + "\"}", CompanionRequestType.Show));
    }

    [Fact]
    public void RepliesAreRebuiltFromTheFieldsOfTheirKind()
    {
        // Status keeps only the state and "ready". The version, network and watch-only flag are dropped, since a
        // decoy that differed from the real wallet in them could otherwise be told apart.
        Assert.Equal("""{"v":1,"id":"a","ok":true,"app":"Xrypt","state":"unlocked","ready":true}""",
            Rebuilt("""{"v":1,"id":"a","ok":true,"app":"Other","version":"0.1.0-rc.1","state":"unlocked","network":"Stagenet","watchOnly":true,"ready":true,"balance":"12"}""", CompanionRequestType.Status));
        Assert.Equal("""{"v":1,"id":"a","ok":true,"app":"Xrypt","state":"locked"}""",
            Rebuilt("""{"v":1,"id":"a","ok":true,"version":"<b>x</b>","state":"locked","ready":true}""", CompanionRequestType.Status));
        Assert.Equal("""{"v":1,"id":"a","ok":true,"app":"Xrypt","state":"unlocked","ready":false}""",
            Rebuilt("""{"v":1,"id":"a","ok":true,"state":"unlocked","network":"Moon"}""", CompanionRequestType.Status));
        Assert.Null(Rebuilt("""{"v":1,"id":"a","ok":true,"state":"open"}""", CompanionRequestType.Status));

        Assert.Equal("""{"v":1,"id":"a","ok":true,"result":"shown"}""", Rebuilt("""{"v":1,"id":"a","ok":true,"result":"shown","x":1}""", CompanionRequestType.Pay));
        Assert.Null(Rebuilt("""{"v":1,"id":"a","ok":true,"result":"constructor"}""", CompanionRequestType.Pay));
        Assert.Equal("""{"v":1,"id":"a","ok":true,"result":"held"}""", Rebuilt("""{"v":1,"id":"a","ok":true,"result":"held"}""", CompanionRequestType.Pay));

        Assert.Equal($$"""{"v":1,"id":"a","ok":true,"address":"{{Address}}","network":"Mainnet"}""",
            Rebuilt($$"""{"v":1,"id":"a","ok":true,"address":"{{Address}}","network":"Mainnet","note":"hi"}""", CompanionRequestType.Receive));
        Assert.Null(Rebuilt($$"""{"v":1,"id":"a","ok":true,"address":"{{Address}}","network":"Stagenet"}""", CompanionRequestType.Receive));
        Assert.Null(Rebuilt("""{"v":1,"id":"a","ok":true,"network":"Mainnet"}""", CompanionRequestType.Receive));
        Assert.Null(Rebuilt($$"""{"v":1,"id":"a","ok":true,"address":"{{Address}}0123456789A","network":"Mainnet"}""", CompanionRequestType.Receive));
    }

    [Fact]
    public void RefusalsKeepAKnownCodeAndACleanMessage()
    {
        Assert.Equal("""{"v":1,"id":"a","ok":false,"error":{"code":"busy","message":"Finish it first. Then retry."}}""",
            Rebuilt("""{"v":1,"id":"a","ok":false,"error":{"code":"busy","message":"Finish it first.\n\u202EThen retry.","extra":1}}""", CompanionRequestType.Pay));
        Assert.Null(Rebuilt("""{"v":1,"id":"a","ok":false,"error":{"code":"pwned","message":"x"}}""", CompanionRequestType.Pay));
        Assert.Null(Rebuilt("""{"v":1,"id":"a","ok":false}""", CompanionRequestType.Pay));
    }

    [Fact]
    public void AReplyThatIsNotUtf8IsDroppedNotACrash()
    {
        byte[] reply = Encoding.UTF8.GetBytes("""{"v":1,"id":"a","ok":true,"result":"shown"}""");
        reply[^4] = 0xC3;
        Assert.Null(CompanionProtocol.RebuildReply(reply, Request(CompanionRequestType.Pay)));
    }

    [Fact]
    public void TheIdOfABadRequestIsStillFoundForTheReply()
    {
        Assert.Equal("abc", CompanionProtocol.TryReadId("""{"type":"nope","id":"abc"}"""u8));
        Assert.Equal(string.Empty, CompanionProtocol.TryReadId("""{"id":"has space"}"""u8));
        Assert.Equal(string.Empty, CompanionProtocol.TryReadId("""garbage"""u8));
    }

    [Fact]
    public void ErrorRepliesAreValidJsonWhateverTheMessage()
    {
        byte[] reply = CompanionProtocol.Fail("a", new CompanionError("x", "quote \" newline \n tab \t"));
        using JsonDocument doc = JsonDocument.Parse(reply);
        Assert.Equal("quote \" newline \n tab \t", doc.RootElement.GetProperty("error").GetProperty("message").GetString());
        Assert.DoesNotContain((byte)'\n', reply);
    }
}
