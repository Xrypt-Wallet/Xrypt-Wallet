using System.Net;
using System.Text;
using Xrypt.Engine.Pricing;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Covers the price services behind the header currency view. Each adapter accepts only the shape its documentation
/// describes (the bodies here follow the CoinGecko simple price, Coinpaprika ticker and Kraken public Ticker
/// documentation), and anything else yields nothing. No test contacts a real service.
/// </summary>
public sealed class RateAdapterTests
{
    private static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);

    private const string CoinGeckoGood = """{"monero":{"usd":152.31,"cad":209.5,"eur":140.12,"gbp":120.07}}""";

    private const string PaprikaGood = """
        {"id":"xmr-monero","name":"Monero","symbol":"XMR","rank":24,"circulating_supply":18446744,"total_supply":18446744,"max_supply":0,
         "beta_value":0.9,"first_data_at":"2014-05-21T00:00:00Z","last_updated":"2030-03-14T10:00:00Z",
         "quotes":{"CAD":{"price":209.5,"volume_24h":1000.5,"market_cap":3900000000,"percent_change_24h":1.2}}}
        """;

    private const string KrakenGood = """{"error":[],"result":{"XMR/USD":{"a":["152.40","1","1.000"],"b":["152.30","2","2.000"],"c":["152.31000","0.5"],"v":["10","20"],"o":"150.00"}}}""";

    [Fact]
    public void CatalogHoldsOnlyVettedServicesWithFixedHosts()
    {
        Assert.Equal(new[] { "coingecko", "coinpaprika", "kraken" }, RateAdapters.All.Select(a => a.Id).ToArray());
        Assert.Null(RateAdapters.Find(""));
        Assert.Null(RateAdapters.Find(null));
        Assert.Null(RateAdapters.Find("CoinGecko"));
        Assert.Null(RateAdapters.Find("https://example.org/"));

        foreach (RateAdapter adapter in RateAdapters.All)
        {
            foreach (string currency in adapter.Currencies)
            {
                Uri uri = adapter.RequestUri(currency);
                Assert.Equal(Uri.UriSchemeHttps, uri.Scheme);
                Assert.Equal(adapter.Host, uri.Host);
                Assert.True(uri.IsDefaultPort);
                Assert.Equal(0, uri.UserInfo.Length);
            }

            Assert.False(adapter.Note.Contains('\u2014'), "no em dash in the note");
        }
    }

    [Fact]
    public void CoinGeckoRequestCoversAllCurrencies()
    {
        var adapter = new CoinGeckoAdapter();

        Assert.True(adapter.AnswersAllCurrencies);
        Assert.Equal("https://api.coingecko.com/api/v3/simple/price?ids=monero&vs_currencies=usd,cad,eur,gbp", adapter.RequestUri("CAD").ToString());
        Assert.Equal(adapter.RequestUri("USD"), adapter.RequestUri("GBP"));
    }

    [Fact]
    public void CoinGeckoParsesValidBody()
    {
        Assert.True(new CoinGeckoAdapter().TryParse("USD", Utf8(CoinGeckoGood), out IReadOnlyDictionary<string, decimal> rates));

        Assert.Equal(4, rates.Count);
        Assert.Equal(152.31m, rates["USD"]);
        Assert.Equal(209.5m, rates["CAD"]);
        Assert.Equal(140.12m, rates["EUR"]);
        Assert.Equal(120.07m, rates["GBP"]);
    }

    [Fact]
    public void CoinGeckoOmitsMissingCurrency()
    {
        Assert.True(new CoinGeckoAdapter().TryParse("USD", Utf8("""{"monero":{"usd":152.31,"eur":140.12}}"""), out IReadOnlyDictionary<string, decimal> rates));

        Assert.Equal(2, rates.Count);
        Assert.False(rates.ContainsKey("CAD"));
        Assert.False(rates.ContainsKey("GBP"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("{}")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("""{"monero":{}}""")] // nothing quoted
    [InlineData("""{"monero":[]}""")]
    [InlineData("""{"bitcoin":{"usd":1.0}}""")] // another coin
    [InlineData("""{"monero":{"usd":"152.31"}}""")] // a string, not a number
    [InlineData("""{"monero":{"usd":null}}""")]
    [InlineData("""{"monero":{"usd":true}}""")]
    [InlineData("""{"monero":{"usd":0}}""")]
    [InlineData("""{"monero":{"usd":-5}}""")]
    [InlineData("""{"monero":{"usd":1e30}}""")]
    [InlineData("""{"monero":{"usd":152.31,"cad":"x"}}""")] // one bad quote discards the whole answer
    [InlineData("""{"monero":{"usd":152.31}} trailing""")]
    [InlineData("""{"monero":{"usd":152.31},""")] // cut off
    [InlineData("""{"\ud800xy":1}""")] // a name that is no valid text, long enough to be compared with the one looked for
    public void CoinGeckoRejectsUndocumentedShape(string body)
    {
        Assert.False(new CoinGeckoAdapter().TryParse("USD", Utf8(body), out IReadOnlyDictionary<string, decimal> rates));
        Assert.Empty(rates);
    }

    [Fact]
    public void CoinpaprikaRequestNamesSelectedCurrency()
    {
        var adapter = new CoinpaprikaAdapter();

        Assert.False(adapter.AnswersAllCurrencies);
        Assert.Equal("https://api.coinpaprika.com/v1/tickers/xmr-monero?quotes=CAD", adapter.RequestUri("CAD").ToString());
        Assert.Equal("https://api.coinpaprika.com/v1/tickers/xmr-monero?quotes=GBP", adapter.RequestUri("GBP").ToString());
        Assert.Throws<ArgumentException>(() => adapter.RequestUri("JPY"));
        Assert.Throws<ArgumentException>(() => adapter.RequestUri("CAD&x=1"));
    }

    [Fact]
    public void CoinpaprikaParsesValidBody()
    {
        Assert.True(new CoinpaprikaAdapter().TryParse("CAD", Utf8(PaprikaGood), out IReadOnlyDictionary<string, decimal> rates));

        Assert.Single(rates);
        Assert.Equal(209.5m, rates["CAD"]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"id":"xmr-monero"}""")] // no quotes
    [InlineData("""{"id":"xmr-monero","quotes":{"USD":{"price":152.31}}}""")] // a currency other than the one requested
    [InlineData("""{"id":"xmr-monero","quotes":{"CAD":{"price":"209.5"}}}""")] // a string
    [InlineData("""{"id":"xmr-monero","quotes":{"CAD":{"price":""}}}""")] // the docs say a missing value is an empty string
    [InlineData("""{"id":"xmr-monero","quotes":{"CAD":{}}}""")]
    [InlineData("""{"id":"xmr-monero","quotes":{"CAD":[]}}""")]
    [InlineData("""{"id":"xmr-monero","quotes":{"CAD":{"price":0}}}""")]
    [InlineData("""{"id":"xmr-monero-ai","quotes":{"CAD":{"price":209.5}}}""")] // another asset
    [InlineData("""{"id":5,"quotes":{"CAD":{"price":209.5}}}""")]
    [InlineData("""{"id":"\ud800","quotes":{"CAD":{"price":209.5}}}""")] // no valid text
    [InlineData("""{"id":"btc-bitcoin","quotes":{"CAD":{"price":209.5}}}""")]
    public void CoinpaprikaRejectsUndocumentedShape(string body)
    {
        Assert.False(new CoinpaprikaAdapter().TryParse("CAD", Utf8(body), out IReadOnlyDictionary<string, decimal> rates));
        Assert.Empty(rates);
    }

    [Fact]
    public void CoinpaprikaRejectsUnsupportedCurrency()
    {
        Assert.False(new CoinpaprikaAdapter().TryParse("JPY", Utf8(PaprikaGood), out IReadOnlyDictionary<string, decimal> rates));
        Assert.Empty(rates);
    }

    [Fact]
    public void KrakenSupportsUsdAndEur()
    {
        var adapter = new KrakenAdapter();

        Assert.Equal(new[] { "USD", "EUR" }, adapter.Currencies.ToArray());
        Assert.True(adapter.Supports("USD"));
        Assert.True(adapter.Supports("EUR"));
        Assert.False(adapter.Supports("CAD")); // never derived from another pair
        Assert.False(adapter.Supports("GBP"));
        Assert.False(adapter.Supports("usd"));
        Assert.Throws<ArgumentException>(() => adapter.RequestUri("CAD"));
        Assert.Equal("https://api.kraken.com/0/public/Ticker?pair=XMREUR&assetVersion=1", adapter.RequestUri("EUR").ToString());
    }

    [Fact]
    public void KrakenParsesValidBody()
    {
        Assert.True(new KrakenAdapter().TryParse("USD", Utf8(KrakenGood), out IReadOnlyDictionary<string, decimal> rates));

        Assert.Single(rates);
        Assert.Equal(152.31m, rates["USD"]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("{}")]
    [InlineData("""{"error":[],"result":{}}""")] // the pair is missing
    [InlineData("""{"error":["EQuery:Unknown asset pair"],"result":{}}""")]
    [InlineData("""{"error":["EGeneral:Temporary lockout"],"result":{"XMR/USD":{"c":["152.31","0.5"]}}}""")] // an error alongside a result is not trusted
    [InlineData("""{"error":"none","result":{"XMR/USD":{"c":["152.31","0.5"]}}}""")]
    [InlineData("""{"error":[],"result":{"XMR/USD":{"c":[152.31,0.5]}}}""")] // a number, where the documented price is a string
    [InlineData("""{"error":[],"result":{"XMR/USD":{"c":[]}}}""")]
    [InlineData("""{"error":[],"result":{"XMR/USD":{"c":["\ud800","0.5"]}}}""")] // no valid text
    [InlineData("""{"error":[],"result":{"XMR/USD":{"c":["abc","0.5"]}}}""")]
    [InlineData("""{"error":[],"result":{"XMR/USD":{"c":["-1","0.5"]}}}""")]
    [InlineData("""{"error":[],"result":{"XMR/USD":{"c":["1e5","0.5"]}}}""")] // an exponent is not the documented text
    [InlineData("""{"error":[],"result":{"XMR/USD":{}}}""")]
    [InlineData("""{"error":[],"result":{"XMR/EUR":{"c":["140.1","0.5"]}}}""")] // the other pair
    [InlineData("""{"error":[],"result":{"XXMRZUSD":{"c":["152.31","0.5"]}}}""")] // the internal pair name instead of the requested display name
    [InlineData("""{"error":[],"result":[]}""")]
    public void KrakenRejectsUndocumentedShape(string body)
    {
        Assert.False(new KrakenAdapter().TryParse("USD", Utf8(body), out IReadOnlyDictionary<string, decimal> rates));
        Assert.Empty(rates);
    }

    [Fact]
    public void KrakenRejectsUnquotedCurrency()
    {
        Assert.False(new KrakenAdapter().TryParse("GBP", Utf8(KrakenGood), out IReadOnlyDictionary<string, decimal> rates));
        Assert.Empty(rates);
    }

    // The single request.

    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = new();

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!);
            return Task.FromResult(respond(request));
        }
    }

    private static HttpResponseMessage Ok(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static RateFetcher Fetcher(FakeHandler handler, List<string>? proxies = null) =>
        new(proxy =>
        {
            proxies?.Add(proxy);
            return new HttpClient(handler, disposeHandler: false);
        });

    [Fact]
    public async Task FetchUsesFixedUriThroughRoute()
    {
        var handler = new FakeHandler(_ => Ok(CoinGeckoGood));
        var proxies = new List<string>();

        IReadOnlyDictionary<string, decimal> rates = await Fetcher(handler, proxies).FetchAsync(new CoinGeckoAdapter(), "CAD", " 127.0.0.1:9050 ", CancellationToken.None);

        Assert.Equal(209.5m, rates["CAD"]);
        Assert.Equal(new[] { "127.0.0.1:9050" }, proxies);
        Assert.Equal(new[] { "https://api.coingecko.com/api/v3/simple/price?ids=monero&vs_currencies=usd,cad,eur,gbp" }, handler.Requests.Select(u => u.ToString()).ToArray());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public async Task FetchWithoutRouteSendsNothing(string? proxy)
    {
        var handler = new FakeHandler(_ => Ok(CoinGeckoGood));

        await Assert.ThrowsAsync<RateException>(() => Fetcher(handler).FetchAsync(new CoinGeckoAdapter(), "USD", proxy, CancellationToken.None));

        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task FetchSkipsUnquotedCurrency()
    {
        var handler = new FakeHandler(_ => Ok(KrakenGood));

        await Assert.ThrowsAsync<RateException>(() => Fetcher(handler).FetchAsync(new KrakenAdapter(), "GBP", "127.0.0.1:9050", CancellationToken.None));

        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task FetchRejectsDeclaredOversizeBody()
    {
        var handler = new FakeHandler(_ => Ok(CoinGeckoGood + new string(' ', RateFetcher.MaxBodyBytes)));

        RateException ex = await Assert.ThrowsAsync<RateException>(() => Fetcher(handler).FetchAsync(new CoinGeckoAdapter(), "USD", "127.0.0.1:9050", CancellationToken.None));

        Assert.Contains("larger", ex.Message, StringComparison.Ordinal);
    }

    private sealed class EndlessStream : Stream
    {
        public long Served { get; private set; }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => Fill(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer) => Fill(buffer);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => new(Fill(buffer.Span));

        private int Fill(Span<byte> buffer)
        {
            buffer.Fill((byte)' ');
            Served += buffer.Length;
            return buffer.Length;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public async Task FetchStopsEndlessBodyAtCap()
    {
        var stream = new EndlessStream();
        var handler = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(stream) });

        await Assert.ThrowsAsync<RateException>(() => Fetcher(handler).FetchAsync(new CoinGeckoAdapter(), "USD", "127.0.0.1:9050", CancellationToken.None));

        Assert.True(stream.Served <= RateFetcher.MaxBodyBytes + 8192, $"read {stream.Served} bytes");
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.PaymentRequired)]
    [InlineData(HttpStatusCode.Redirect)] // not followed, because it could lead anywhere
    [InlineData(HttpStatusCode.NoContent)]
    public async Task FetchAcceptsOnlyStatus200(HttpStatusCode status)
    {
        var handler = new FakeHandler(_ =>
        {
            var response = new HttpResponseMessage(status) { Content = new StringContent(CoinGeckoGood) };
            if (status == HttpStatusCode.Redirect)
            {
                response.Headers.Location = new Uri("https://example.org/");
            }

            return response;
        });

        await Assert.ThrowsAsync<RateException>(() => Fetcher(handler).FetchAsync(new CoinGeckoAdapter(), "USD", "127.0.0.1:9050", CancellationToken.None));

        Assert.Single(handler.Requests); // no second request to the redirect target or elsewhere
    }

    [Fact]
    public async Task FetchErrorDoesNotEchoBody()
    {
        var handler = new FakeHandler(_ => Ok("""{"monero":{"usd":"<script>alert(1)</script>"}}"""));

        RateException ex = await Assert.ThrowsAsync<RateException>(() => Fetcher(handler).FetchAsync(new CoinGeckoAdapter(), "USD", "127.0.0.1:9050", CancellationToken.None));

        Assert.DoesNotContain("script", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task FetchRequiresRequestedCurrency()
    {
        var handler = new FakeHandler(_ => Ok(PaprikaGood));

        // The body holds CAD while USD was requested.
        await Assert.ThrowsAsync<RateException>(() => Fetcher(handler).FetchAsync(new CoinpaprikaAdapter(), "USD", "127.0.0.1:9050", CancellationToken.None));
        IReadOnlyDictionary<string, decimal> rates = await Fetcher(handler).FetchAsync(new CoinpaprikaAdapter(), "CAD", "127.0.0.1:9050", CancellationToken.None);

        Assert.Equal(209.5m, rates["CAD"]);
    }

    [Fact]
    public async Task FetchHidesConnectionErrorDetails()
    {
        var fetcher = new RateFetcher(_ => new HttpClient(new ThrowingHandler()));

        RateException ex = await Assert.ThrowsAsync<RateException>(() => fetcher.FetchAsync(new CoinGeckoAdapter(), "USD", "127.0.0.1:9050", CancellationToken.None));

        Assert.DoesNotContain("secret-host", ex.Message, StringComparison.Ordinal);
    }

    private sealed class ThrowingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new HttpRequestException("secret-host refused");
    }

    [Fact]
    public async Task FetchPassesCallerCancellationThrough()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var handler = new FakeHandler(_ => Ok(CoinGeckoGood));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Fetcher(handler).FetchAsync(new CoinGeckoAdapter(), "USD", "127.0.0.1:9050", cts.Token));
    }

    [Fact]
    public void FetchTimeoutAndSizeAreBounded()
    {
        Assert.Equal(TimeSpan.FromSeconds(10), RateFetcher.Timeout);
        Assert.Equal(32 * 1024, RateFetcher.MaxBodyBytes);
    }
}
