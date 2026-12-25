using System.Text;
using Xrypt.App.Browser;
using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.App.Tests;

/// <summary>Covers the app's end of the Browser link channel over a real pipe (Windows) or socket (elsewhere).</summary>
public sealed class CompanionServerTests : IDisposable
{
    private readonly string _data = Directory.CreateTempSubdirectory("xrt-srv-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_data, recursive: true); } catch (IOException) { }
    }

    private static readonly byte[] Status = CompanionProtocol.Serialize(new CompanionRequest("q", CompanionRequestType.Status, CompanionCaller.Chrome));

    [Fact]
    public async Task AFloodOfConnectionsIsRefusedPastTwentyASecond()
    {
        CompanionEndpoint endpoint = CompanionEndpoint.ForDataDirectory(_data);
        int handled = 0;
        await using var server = new CompanionServer(endpoint, _ =>
        {
            Interlocked.Increment(ref handled);
            return Task.FromResult(CompanionProtocol.Ok("q"));
        });
        server.Start();

        var replies = new List<string>();
        for (int i = 0; i < 40; i++)
        {
            byte[]? reply = await CompanionClient.SendAsync(endpoint, Status, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
            replies.Add(Encoding.UTF8.GetString(reply!));
        }

        // 40 connections well inside a second on a fast machine; a slow one may cross into the next second once.
        Assert.InRange(handled, 20, 39);
        Assert.Contains(replies, r => r.Contains("too-many", StringComparison.Ordinal));
        Assert.Equal(40 - handled, replies.Count(r => r.Contains("too-many", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task ACallerThePeerCheckRefusesIsNeitherReadNorAnswered()
    {
        CompanionEndpoint endpoint = CompanionEndpoint.ForDataDirectory(_data);
        int handled = 0;
        await using var server = new CompanionServer(endpoint, _ =>
        {
            Interlocked.Increment(ref handled);
            return Task.FromResult(CompanionProtocol.Ok("q"));
        }, acceptPeer: _ => false);
        server.Start();

        Exception closed = await Assert.ThrowsAnyAsync<Exception>(() =>
            CompanionClient.SendAsync(endpoint, Status, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5)));
        Assert.True(closed is InvalidDataException or IOException, closed.GetType().Name); // closed with no reply
        Assert.Equal(0, handled);
    }

    /// <summary>The longest link of characters that take six bytes each on the channel arrives whole.</summary>
    [Theory]
    [InlineData(0x65E5)]
    [InlineData(0x2B)]
    public async Task TheLongestLinkArrivesWhole(int codePoint)
    {
        const string Head = "monero:44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A?tx_description=";
        string uri = Head + new string((char)codePoint, CompanionProtocol.MaxUriLength - Head.Length);
        CompanionEndpoint endpoint = CompanionEndpoint.ForDataDirectory(_data);
        string? got = null;
        await using var server = new CompanionServer(endpoint, request =>
        {
            got = request.Uri;
            return Task.FromResult(CompanionProtocol.Ok("q"));
        });
        server.Start();

        byte[] line = CompanionProtocol.Serialize(new CompanionRequest("q", CompanionRequestType.Pay, CompanionCaller.Chrome, uri));
        byte[]? reply = await CompanionClient.SendAsync(endpoint, line, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
        Assert.Contains("\"ok\":true", Encoding.UTF8.GetString(reply!), StringComparison.Ordinal);
        Assert.Equal(uri, got);
    }

    [Fact]
    public async Task ByDefaultThisProgramIsServed()
    {
        // On Linux and macOS the default check reads the caller's program: this test process calls itself.
        CompanionEndpoint endpoint = CompanionEndpoint.ForDataDirectory(_data);
        await using var server = new CompanionServer(endpoint, _ => Task.FromResult(CompanionProtocol.Ok("q")));
        server.Start();

        byte[]? reply = await CompanionClient.SendAsync(endpoint, Status, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
        Assert.Contains("\"ok\":true", Encoding.UTF8.GetString(reply!), StringComparison.Ordinal);
    }
}
