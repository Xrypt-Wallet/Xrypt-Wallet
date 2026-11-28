using System.Net;
using System.Text;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Pricing;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks when the XMR price is fetched: only while the feature is on and a wallet is open and visible, about every
/// five minutes on the monotonic clock with jitter, only over a private route, and never for a service or currency
/// that was not selected. The services are fakes.
/// </summary>
public sealed class RateFeedTests
{
    private const string GeckoBody = """{"monero":{"usd":152.31,"cad":209.5,"eur":140.12,"gbp":120.07}}""";
    private const string KrakenBody = """{"error":[],"result":{"XMR/USD":{"c":["152.31000","0.5"]}}}""";

    private sealed class Rig
    {
        public bool Enabled { get; set; } = true;
        public string Provider { get; set; } = "coingecko";
        public string Currency { get; set; } = "CAD";
        public string? Route { get; set; } = "127.0.0.1:9050";
        public bool RouteThrows { get; set; }
        public int RouteAsks { get; private set; }
        public long Now { get; set; } = 1_000_000;
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        public string Body { get; set; } = GeckoBody;
        public List<Uri> Requests { get; } = new();
        public int OffsetPick { get; set; } = -1; // -1 picks the midpoint, which means no jitter
        public Action? OnRequest { get; set; } // runs while the response is in flight
        public RateFeed Feed { get; }

        public Rig()
        {
            Feed = new RateFeed(() => Enabled, () => Provider, () => Currency,
                _ =>
                {
                    RouteAsks++;
                    return RouteThrows ? throw new InvalidOperationException("Tor is not ready") : Task.FromResult<string?>(Route);
                },
                new RateFetcher(_ => new HttpClient(new Handler(this))),
                () => Now,
                bound => OffsetPick < 0 ? bound / 2 : Math.Min(OffsetPick, bound - 1));
        }

        public void Advance(int ms) => Now += SteadyClock.DelayTicks(ms);

        public Task TickAsync(bool eligible = true) => Feed.TickAsync(eligible, CancellationToken.None);
    }

    private sealed class Handler(Rig rig) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            rig.Requests.Add(request.RequestUri!);
            rig.OnRequest?.Invoke();
            return Task.FromResult(new HttpResponseMessage(rig.Status) { Content = new StringContent(rig.Body, Encoding.UTF8, "application/json") });
        }
    }

    // Cases where no request may be made.

    [Fact]
    public async Task TickDoesNothingWhileDisabled()
    {
        var rig = new Rig { Enabled = false };

        for (int i = 0; i < 5; i++)
        {
            await rig.TickAsync();
            rig.Advance(RateFeed.IntervalMs);
        }

        Assert.Empty(rig.Requests);
        Assert.Equal(0, rig.RouteAsks); // not even the route was requested
        Assert.Null(rig.Feed.Latest);
    }

    [Fact]
    public async Task TickDoesNothingWithoutVisibleWallet()
    {
        var rig = new Rig();

        for (int i = 0; i < 5; i++)
        {
            await rig.TickAsync(eligible: false); // locked, another wallet in front, or not ready
            rig.Advance(RateFeed.IntervalMs);
        }

        Assert.Empty(rig.Requests);
        Assert.Equal(0, rig.RouteAsks);
    }

    [Theory]
    [InlineData("")]
    [InlineData("nobody")]
    [InlineData("CoinGecko")]
    [InlineData("https://example.org/price")]
    public async Task TickDoesNothingForUnknownService(string provider)
    {
        var rig = new Rig { Provider = provider };

        await rig.TickAsync();

        Assert.Empty(rig.Requests);
        Assert.Equal(0, rig.RouteAsks);
    }

    [Theory]
    [InlineData("")] // XMR alone
    [InlineData("JPY")]
    [InlineData("cad")]
    public async Task TickDoesNothingForMissingCurrency(string currency)
    {
        var rig = new Rig { Currency = currency };

        await rig.TickAsync();

        Assert.Empty(rig.Requests);
    }

    [Fact]
    public async Task TickSkipsUnquotedCurrency()
    {
        var rig = new Rig { Provider = "kraken", Currency = "CAD", Body = KrakenBody };

        await rig.TickAsync();

        Assert.Empty(rig.Requests);
        Assert.Null(rig.Feed.Latest);
    }

    [Fact]
    public async Task TickWithoutRouteSendsAndShowsNothing()
    {
        var rig = new Rig { Route = null }; // the direct connection option

        await rig.TickAsync();

        Assert.Empty(rig.Requests);
        Assert.True(rig.Feed.LastFailed);
        Assert.Null(rig.Feed.Latest);
    }

    [Fact]
    public async Task TickWithUnreadyRouteSendsNothing()
    {
        var rig = new Rig { RouteThrows = true };

        await rig.TickAsync();

        Assert.Empty(rig.Requests);
        Assert.True(rig.Feed.LastFailed);
    }

    // Request timing.

    [Fact]
    public async Task FirstTickFetchesAllCurrenciesAtOnce()
    {
        var rig = new Rig();

        await rig.TickAsync();

        Assert.Single(rig.Requests);
        Assert.Equal("https://api.coingecko.com/api/v3/simple/price?ids=monero&vs_currencies=usd,cad,eur,gbp", rig.Requests[0].ToString());
        RateSnapshot snapshot = Assert.IsType<RateSnapshot>(rig.Feed.Latest);
        Assert.Equal(4, snapshot.Rates.Count);
        Assert.Equal(209.5m, snapshot.Rates["CAD"]);
        Assert.False(rig.Feed.LastFailed);
    }

    [Fact]
    public async Task CurrencyChangeReusesFullAnswer()
    {
        var rig = new Rig();
        await rig.TickAsync();

        rig.Currency = "GBP";
        rig.Advance(RateFeed.MinSpacingMs + 1000);
        await rig.TickAsync();

        Assert.Single(rig.Requests);
    }

    [Fact]
    public async Task NextFetchWaitsFiveMinutesOnSteadyClock()
    {
        var rig = new Rig(); // no jitter, so exactly the midpoint
        await rig.TickAsync();

        rig.Advance(RateFeed.IntervalMs - 1000);
        await rig.TickAsync();
        Assert.Single(rig.Requests);

        rig.Advance(2000);
        await rig.TickAsync();
        Assert.Equal(2, rig.Requests.Count);
    }

    [Fact]
    public async Task JitteredWaitStaysWithinBounds()
    {
        foreach ((int pick, int seconds) in new[] { (0, 225), (int.MaxValue, 375) })
        {
            var rig = new Rig { OffsetPick = pick };
            await rig.TickAsync();

            rig.Advance(seconds * 1000 - 500);
            await rig.TickAsync();
            Assert.Single(rig.Requests);

            rig.Advance(1000);
            await rig.TickAsync();
            Assert.Equal(2, rig.Requests.Count);
        }
    }

    [Fact]
    public void JitterStaysWithinQuarterAndVaries()
    {
        var seen = new HashSet<int>();
        for (int i = 0; i < 2000; i++)
        {
            int wait = RateFeed.Jittered(RateFeed.IntervalMs);
            Assert.InRange(wait, 225_000, 375_000);
            seen.Add(wait);
        }

        Assert.True(seen.Count > 100, "the waits should differ");
        Assert.Equal(225_000, RateFeed.Jittered(RateFeed.IntervalMs, _ => 0));
        Assert.Equal(375_000, RateFeed.Jittered(RateFeed.IntervalMs, bound => bound - 1));
    }

    [Fact]
    public async Task FailureKeepsRatesAndRetriesSooner()
    {
        var rig = new Rig();
        await rig.TickAsync();
        RateSnapshot good = Assert.IsType<RateSnapshot>(rig.Feed.Latest);

        rig.Advance(RateFeed.IntervalMs + 1000);
        rig.Status = HttpStatusCode.TooManyRequests;
        await rig.TickAsync();

        Assert.True(rig.Feed.LastFailed);
        Assert.Same(good, rig.Feed.Latest); // neither replaced nor cleared
        Assert.Equal(2, rig.Requests.Count);

        rig.Advance(RateFeed.RetryMs - 20_000); // still inside the retry wait
        await rig.TickAsync();
        Assert.Equal(2, rig.Requests.Count);

        rig.Status = HttpStatusCode.OK;
        rig.Advance(40_000);
        await rig.TickAsync();
        Assert.Equal(3, rig.Requests.Count);
        Assert.False(rig.Feed.LastFailed);
        Assert.NotSame(good, rig.Feed.Latest);
    }

    [Fact]
    public async Task BadAnswerKeepsPreviousRate()
    {
        var rig = new Rig();
        await rig.TickAsync();
        decimal before = rig.Feed.Latest!.Rates["CAD"];

        rig.Body = """{"monero":{"cad":"999999"}}""";
        rig.Advance(RateFeed.IntervalMs + 1000);
        await rig.TickAsync();

        Assert.Equal(before, rig.Feed.Latest!.Rates["CAD"]);
        Assert.True(rig.Feed.LastFailed);
    }

    [Fact]
    public async Task AgeFollowsInjectedClock()
    {
        var rig = new Rig();
        await rig.TickAsync();

        rig.Advance(90_000);

        Assert.InRange(rig.Feed.Age!.Value.TotalSeconds, 89.9, 90.1);
    }

    // Lock, disable, and service changes.

    [Fact]
    public async Task ResetClearsRatesAndRestarts()
    {
        var rig = new Rig();
        await rig.TickAsync();
        Assert.NotNull(rig.Feed.Latest);

        rig.Feed.Reset();

        Assert.Null(rig.Feed.Latest);
        Assert.Null(rig.Feed.Age);
        await rig.TickAsync(eligible: false); // no request while locked
        Assert.Single(rig.Requests);
        await rig.TickAsync(); // after unlock the request is immediate
        Assert.Equal(2, rig.Requests.Count);
    }

    [Fact]
    public async Task DisablingClearsRates()
    {
        var rig = new Rig();
        await rig.TickAsync();

        rig.Enabled = false;
        await rig.TickAsync();

        Assert.Null(rig.Feed.Latest);
        Assert.Single(rig.Requests);
    }

    [Fact]
    public async Task ServiceChangeClearsOldRates()
    {
        var rig = new Rig();
        await rig.TickAsync();

        rig.Provider = "coinpaprika";
        rig.Body = """{"id":"xmr-monero","quotes":{"CAD":{"price":210.5}}}""";
        await rig.TickAsync(); // too early for another request, though the old figures are already cleared
        Assert.Null(rig.Feed.Latest);

        rig.Advance(RateFeed.MinSpacingMs + 1000);
        await rig.TickAsync();

        Assert.Equal("coinpaprika", rig.Feed.Latest!.ProviderId);
        Assert.Equal(210.5m, rig.Feed.Latest.Rates["CAD"]);
        Assert.Equal("https://api.coinpaprika.com/v1/tickers/xmr-monero?quotes=CAD", rig.Requests[^1].ToString());
    }

    [Fact]
    public async Task SingleCurrencyServiceRefetchesOnChange()
    {
        var rig = new Rig { Provider = "coinpaprika", Body = """{"id":"xmr-monero","quotes":{"CAD":{"price":210.5}}}""" };
        await rig.TickAsync();

        rig.Currency = "USD";
        rig.Body = """{"id":"xmr-monero","quotes":{"USD":{"price":152.0}}}""";
        await rig.TickAsync(); // too early
        Assert.Single(rig.Requests);

        rig.Advance(RateFeed.MinSpacingMs + 1000);
        await rig.TickAsync();

        Assert.Equal(2, rig.Requests.Count);
        Assert.Equal(152.0m, rig.Feed.Latest!.Rates["USD"]);
    }

    [Fact]
    public async Task ConcurrentTicksMakeOneRequest()
    {
        var rig = new Rig();

        await Task.WhenAll(rig.TickAsync(), rig.TickAsync(), rig.TickAsync());

        Assert.Single(rig.Requests);
    }

    [Fact]
    public async Task ResetDuringFetchKeepsNothing()
    {
        var gate = new TaskCompletionSource<string?>();
        var feed = new RateFeed(() => true, () => "coingecko", () => "USD", _ => gate.Task,
            new RateFetcher(_ => new HttpClient(new Handler(new Rig()))));

        Task ask = feed.TickAsync(true, CancellationToken.None);
        feed.Reset();
        gate.SetResult("127.0.0.1:9050");
        await ask;

        Assert.Null(feed.Latest); // a response that arrives after the lock is discarded
    }

    [Fact]
    public async Task ChangedFiresOnNewRateAndClear()
    {
        var rig = new Rig();
        int changes = 0;
        rig.Feed.Changed += () => changes++;

        await rig.TickAsync();
        Assert.Equal(1, changes);

        rig.Feed.Reset();
        Assert.Equal(2, changes);
    }

    // Responses that arrive after the selection changed.

    [Fact]
    public async Task LateAnswerAfterDisableIsDiscarded()
    {
        var rig = new Rig();
        rig.OnRequest = () => rig.Enabled = false;

        await rig.TickAsync();

        Assert.Single(rig.Requests);
        Assert.Null(rig.Feed.Latest);
    }

    [Fact]
    public async Task LateAnswerAfterServiceChangeIsDiscarded()
    {
        var rig = new Rig();
        rig.OnRequest = () => rig.Provider = "kraken";

        await rig.TickAsync();

        Assert.Single(rig.Requests);
        Assert.Null(rig.Feed.Latest);
    }

    [Fact]
    public async Task AgeOfUsesGivenSnapshot()
    {
        var rig = new Rig();
        await rig.TickAsync();
        RateSnapshot snapshot = Assert.IsType<RateSnapshot>(rig.Feed.Latest);

        rig.Advance(120_000);

        Assert.InRange(rig.Feed.AgeOf(snapshot), TimeSpan.FromSeconds(119.9), TimeSpan.FromSeconds(120.1));
    }
}
