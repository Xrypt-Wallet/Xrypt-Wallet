using System.Net;
using Xrypt.Engine.Pricing;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>AntiGravity C4: a connection that breaks while the rate body is read (HttpIOException, an IOException)
/// left the fetch as an unexpected exception, so the feed neither marked the failure nor waited before the next try. It
/// is now a failed fetch like any other.</summary>
public class AGC4RateBodyResetTests
{
    /// <summary>A body that breaks off after the headers, as a reset connection does.</summary>
    private sealed class BrokenBody : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new IOException("The connection was reset.");

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(new IOException("The connection was reset."));

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class BrokenHandler : HttpMessageHandler
    {
        public int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new BrokenBody()) });
        }
    }

    [Fact]
    public async Task ABrokenBodyIsAFailedFetch()
    {
        using var handler = new BrokenHandler();
        var fetcher = new RateFetcher(_ => new HttpClient(handler, disposeHandler: false));

        RateException ex = await Assert.ThrowsAsync<RateException>(
            () => fetcher.FetchAsync(new CoinGeckoAdapter(), "USD", "127.0.0.1:9050", CancellationToken.None));

        Assert.Equal("The service was unreachable.", ex.Message);
        Assert.Equal(1, handler.Requests);
    }

    [Fact]
    public async Task TheFeedMarksABrokenBodyAsFailed()
    {
        using var handler = new BrokenHandler();
        long now = 1_000_000;
        using var feed = new RateFeed(() => true, () => "coingecko", () => "USD",
            _ => Task.FromResult<string?>("127.0.0.1:9050"),
            new RateFetcher(_ => new HttpClient(handler, disposeHandler: false)),
            () => now,
            bound => bound / 2);

        await feed.TickAsync(true, CancellationToken.None);

        Assert.True(feed.LastFailed);
        Assert.Null(feed.Latest);
        Assert.Equal(1, handler.Requests);
    }
}
