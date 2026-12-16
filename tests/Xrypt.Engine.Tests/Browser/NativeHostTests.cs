using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

/// <summary>Covers the native messaging host: browser framing, who may start it, and what it forwards.</summary>
public class NativeHostTests
{
    private const string Address = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

    private static byte[] Frame(string json)
    {
        byte[] body = Encoding.UTF8.GetBytes(json);
        byte[] framed = new byte[body.Length + 4];
        BinaryPrimitives.WriteUInt32LittleEndian(framed, (uint)body.Length);
        body.CopyTo(framed, 4);
        return framed;
    }

    private static List<JsonElement> Replies(byte[] output)
    {
        var replies = new List<JsonElement>();
        int at = 0;
        while (at < output.Length)
        {
            int length = (int)BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(at));
            replies.Add(JsonDocument.Parse(output.AsMemory(at + 4, length)).RootElement.Clone());
            at += 4 + length;
        }

        return replies;
    }

    [Fact]
    public async Task FramingRoundTripsAndEndsCleanly()
    {
        var stream = new MemoryStream();
        await NativeMessaging.WriteAsync(stream, "{\"a\":1}"u8.ToArray());
        await NativeMessaging.WriteAsync(stream, "{}"u8.ToArray());
        stream.Position = 0;

        Assert.Equal("{\"a\":1}", Encoding.UTF8.GetString((await NativeMessaging.ReadAsync(stream))!));
        Assert.Equal("{}", Encoding.UTF8.GetString((await NativeMessaging.ReadAsync(stream))!));
        Assert.Null(await NativeMessaging.ReadAsync(stream));
    }

    [Fact]
    public async Task OversizedOrTruncatedMessagesThrow()
    {
        byte[] huge = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(huge, NativeMessaging.MaxIncomingBytes + 1);
        await Assert.ThrowsAsync<InvalidDataException>(() => NativeMessaging.ReadAsync(new MemoryStream(huge)));

        byte[] cut = Frame("{\"v\":1}")[..6];
        await Assert.ThrowsAsync<InvalidDataException>(() => NativeMessaging.ReadAsync(new MemoryStream(cut)));
        await Assert.ThrowsAsync<InvalidDataException>(() => NativeMessaging.ReadAsync(new MemoryStream(new byte[] { 1, 0 })));
    }

    [Fact]
    public async Task LinesAreBounded()
    {
        var ok = new MemoryStream();
        await CompanionWire.WriteLineAsync(ok, "{\"x\":1}"u8.ToArray());
        ok.Position = 0;
        Assert.Equal("{\"x\":1}", Encoding.UTF8.GetString((await CompanionWire.ReadLineAsync(ok, 100))!));
        Assert.Null(await CompanionWire.ReadLineAsync(ok, 100));

        await Assert.ThrowsAsync<InvalidDataException>(() => CompanionWire.ReadLineAsync(new MemoryStream(new byte[200]), 100));
        await Assert.ThrowsAsync<InvalidDataException>(() => CompanionWire.ReadLineAsync(new MemoryStream("{}"u8.ToArray()), 100));
        await Assert.ThrowsAsync<ArgumentException>(() => CompanionWire.WriteLineAsync(new MemoryStream(), "a\nb"u8.ToArray()));
    }

    [Theory]
    [InlineData(new[] { "chrome-extension://iaepljanlbkpnjlngdaahjpjpjdbebej/" }, CompanionCaller.Chrome)]
    [InlineData(new[] { "chrome-extension://iaepljanlbkpnjlngdaahjpjpjdbebej/", "--parent-window=0" }, CompanionCaller.Chrome)]
    [InlineData(new[] { "C:\\x\\xrypt.bridge.firefox.json", "bridge@xrypt.invalid" }, CompanionCaller.Firefox)]
    [InlineData(new[] { "/home/u/.mozilla/native-messaging-hosts/xrypt.bridge.json", "bridge@xrypt.invalid" }, CompanionCaller.Firefox)]
    public void TheAllowedExtensionsAreRecognized(string[] args, CompanionCaller expected)
    {
        Assert.Equal(expected, NativeHost.TryIdentifyCaller(args, out bool host));
        Assert.True(host);
    }

    [Theory]
    [InlineData(new[] { "chrome-extension://aaaabbbbccccddddeeeeffffgggghhhh/" }, true)]
    [InlineData(new[] { "chrome-extension://iaepljanlbkpnjlngdaahjpjpjdbebej" }, true)]
    [InlineData(new[] { "chrome-extension://iaepljanlbkpnjlngdaahjpjpjdbebej/", "--something-else" }, true)]
    [InlineData(new[] { "/tmp/x.json", "evil@example.com" }, true)]
    [InlineData(new string[0], false)]
    [InlineData(new[] { "monero:" + Address }, false)]
    [InlineData(new[] { "--help" }, false)]
    public void AnythingElseIsRefused(string[] args, bool looksLikeHost)
    {
        Assert.Null(NativeHost.TryIdentifyCaller(args, out bool host));
        Assert.Equal(looksLikeHost, host);
    }

    [Fact]
    public async Task RequestsReachTheAppWithTheCallerTheHostEstablished()
    {
        string? seen = null;
        var host = new NativeHost(CompanionCaller.Firefox,
            (line, _) =>
            {
                seen = Encoding.UTF8.GetString(line);
                return Task.FromResult<byte[]?>(CompanionProtocol.Ok("r1", w => w.WriteString("state", "locked")));
            },
            launchApp: () => throw new InvalidOperationException("must not start the app for a status request"));

        var output = new MemoryStream();
        int code = await host.RunAsync(new MemoryStream(Frame("""{"v":1,"id":"r1","type":"status","via":"chrome"}""")), output);

        Assert.Equal(0, code);
        Assert.Equal("""{"v":1,"id":"r1","type":"status","via":"firefox"}""", seen);
        JsonElement reply = Assert.Single(Replies(output.ToArray()));
        Assert.True(reply.GetProperty("ok").GetBoolean());
        Assert.Equal("locked", reply.GetProperty("state").GetString());
    }

    [Fact]
    public async Task BadRequestsAreAnsweredWithoutBotheringTheApp()
    {
        var host = new NativeHost(CompanionCaller.Chrome,
            (_, _) => throw new InvalidOperationException("must not be forwarded"),
            launchApp: () => false);

        var output = new MemoryStream();
        await host.RunAsync(new MemoryStream(Frame("""{"v":1,"id":"q","type":"sign","tx":"..."}""")), output);

        JsonElement reply = Assert.Single(Replies(output.ToArray()));
        Assert.False(reply.GetProperty("ok").GetBoolean());
        Assert.Equal("q", reply.GetProperty("id").GetString());
        Assert.Equal(CompanionErrors.UnknownType, reply.GetProperty("error").GetProperty("code").GetString());
    }

    [Fact]
    public async Task APaymentStartsTheAppWhenItIsNotRunning()
    {
        bool started = false;
        int attempts = 0;
        var host = new NativeHost(CompanionCaller.Chrome,
            (_, _) =>
            {
                attempts++;
                return Task.FromResult(started && attempts >= 3 ? CompanionProtocol.Ok("p", w => w.WriteString("result", "after-unlock")) : null);
            },
            launchApp: () => started = true,
            startWait: TimeSpan.FromSeconds(10));

        byte[] reply = await host.HandleAsync(Encoding.UTF8.GetBytes($$"""{"v":1,"id":"p","type":"pay","uri":"monero:{{Address}}"}"""));

        Assert.True(started);
        Assert.True(JsonDocument.Parse(reply).RootElement.GetProperty("ok").GetBoolean());
    }

    [Fact]
    public async Task StatusAndReceiveNeverStartTheApp()
    {
        var host = new NativeHost(CompanionCaller.Chrome,
            (_, _) => Task.FromResult<byte[]?>(null),
            launchApp: () => throw new InvalidOperationException("must not start the app"));

        foreach (string type in new[] { "status", "receive" })
        {
            JsonElement reply = JsonDocument.Parse(await host.HandleAsync(Encoding.UTF8.GetBytes($$"""{"v":1,"id":"x","type":"{{type}}"}"""))).RootElement;
            Assert.Equal(CompanionErrors.NotRunning, reply.GetProperty("error").GetProperty("code").GetString());
        }
    }

    [Fact]
    public async Task AReplyThatIsNotForThisRequestIsNotPassedOn()
    {
        var host = new NativeHost(CompanionCaller.Chrome,
            (_, _) => Task.FromResult<byte[]?>(CompanionProtocol.Ok("someone-else", w => w.WriteString("address", Address))),
            launchApp: () => false);

        JsonElement reply = JsonDocument.Parse(await host.HandleAsync("""{"v":1,"id":"mine","type":"receive"}"""u8.ToArray())).RootElement;
        Assert.False(reply.GetProperty("ok").GetBoolean());
        Assert.Equal("mine", reply.GetProperty("id").GetString());
        Assert.False(reply.TryGetProperty("address", out _));
    }

    [Fact]
    public async Task ShowStartsTheAppAndAFailedStartReportsNotRunning()
    {
        bool started = false;
        var host = new NativeHost(CompanionCaller.Chrome,
            (_, _) => Task.FromResult(started ? CompanionProtocol.Ok("s") : null),
            launchApp: () => started = true,
            startWait: TimeSpan.FromSeconds(10));
        Assert.True(JsonDocument.Parse(await host.HandleAsync("""{"v":1,"id":"s","type":"show"}"""u8.ToArray())).RootElement.GetProperty("ok").GetBoolean());
        Assert.True(started);

        var cannot = new NativeHost(CompanionCaller.Chrome, (_, _) => Task.FromResult<byte[]?>(null), launchApp: () => false);
        JsonElement reply = JsonDocument.Parse(await cannot.HandleAsync("""{"v":1,"id":"s","type":"show"}"""u8.ToArray())).RootElement;
        Assert.Equal(CompanionErrors.NotRunning, reply.GetProperty("error").GetProperty("code").GetString());
    }

    [Fact]
    public async Task ARunningAppThatIsBusyIsWaitedForNeverStartedTwice()
    {
        int attempts = 0;
        var host = new NativeHost(CompanionCaller.Firefox,
            (_, _) => Task.FromResult(++attempts >= 3 ? CompanionProtocol.Ok("p", w => w.WriteString("result", "shown")) : null),
            launchApp: () => throw new InvalidOperationException("a copy is running: it must not be started again"),
            startWait: TimeSpan.FromSeconds(10),
            appRunning: () => true);
        JsonElement paid = JsonDocument.Parse(await host.HandleAsync(Encoding.UTF8.GetBytes($$"""{"v":1,"id":"p","type":"pay","uri":"monero:{{Address}}"}"""))).RootElement;
        Assert.Equal("shown", paid.GetProperty("result").GetString());

        var busy = new NativeHost(CompanionCaller.Chrome, (_, _) => Task.FromResult<byte[]?>(null), launchApp: () => false, appRunning: () => true);
        JsonElement status = JsonDocument.Parse(await busy.HandleAsync("""{"v":1,"id":"b","type":"status"}"""u8.ToArray())).RootElement;
        Assert.Equal(CompanionErrors.NotReady, status.GetProperty("error").GetProperty("code").GetString());
    }

    [Fact]
    public async Task HostClosesAfterTwentyRequestsInOneMinute()
    {
        int forwarded = 0;
        var host = new NativeHost(CompanionCaller.Chrome, (_, _) =>
        {
            forwarded++;
            return Task.FromResult<byte[]?>(CompanionProtocol.Ok("q", w => w.WriteString("state", "locked")));
        }, () => false);
        byte[] message = Frame("""{"v":1,"id":"q","type":"status"}""");
        using var input = new MemoryStream(Enumerable.Repeat(message, 100).SelectMany(m => m).ToArray());
        using var output = new MemoryStream();
        Assert.Equal(0, await host.RunAsync(input, output));
        Assert.Equal(20, forwarded);
        Assert.Equal(21, Replies(output.ToArray()).Count());
    }

    [Fact]
    public async Task TwoMessagesInOneRunGetTwoReplies()
    {
        var host = new NativeHost(CompanionCaller.Chrome,
            (line, _) => Task.FromResult<byte[]?>(CompanionProtocol.Ok(JsonDocument.Parse(line).RootElement.GetProperty("id").GetString()!, w => w.WriteString("state", "locked"))),
            launchApp: () => false);
        byte[] input = [.. Frame("""{"v":1,"id":"one","type":"status"}"""), .. Frame("""{"v":1,"id":"two","type":"status"}""")];
        var output = new MemoryStream();

        Assert.Equal(0, await host.RunAsync(new MemoryStream(input), output));
        Assert.Equal(new[] { "one", "two" }, Replies(output.ToArray()).Select(r => r.GetProperty("id").GetString()).ToArray());
    }

    [Fact]
    public async Task WhatGoesWrongBecomesAFixedRefusal()
    {
        // A reply that is not UTF-8, and an exception whose text must not reach the browser.
        byte[] notUtf8 = Encoding.UTF8.GetBytes("""{"v":1,"id":"x","ok":true,"state":"locked"}""");
        notUtf8[^4] = 0xC3;
        var garbled = new NativeHost(CompanionCaller.Chrome, (_, _) => Task.FromResult<byte[]?>(notUtf8), launchApp: () => false);
        JsonElement refused = JsonDocument.Parse(await garbled.HandleAsync("""{"v":1,"id":"x","type":"status"}"""u8.ToArray())).RootElement;
        Assert.Equal(CompanionErrors.Failed, refused.GetProperty("error").GetProperty("code").GetString());

        var failing = new NativeHost(CompanionCaller.Chrome, (_, _) => throw new TimeoutException("C:\\Data\\someone\\secret detail"), launchApp: () => false);
        string reply = Encoding.UTF8.GetString(await failing.HandleAsync("""{"v":1,"id":"y","type":"status"}"""u8.ToArray()));
        Assert.DoesNotContain("secret", reply, StringComparison.Ordinal);
        Assert.Contains(CompanionErrors.Failed, reply, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ABrowserThatStopsReadingEndsTheHostQuietly()
    {
        var host = new NativeHost(CompanionCaller.Chrome, (_, _) => Task.FromResult<byte[]?>(CompanionProtocol.Ok("q")), launchApp: () => false);
        Assert.Equal(1, await host.RunAsync(new MemoryStream(Frame("""{"v":1,"id":"q","type":"show"}""")), new ClosedStream()));
    }

    /// <summary>Stands in for the browser end of the pipe after it has closed.</summary>
    private sealed class ClosedStream : MemoryStream
    {
        public override void Write(byte[] buffer, int offset, int count) => throw new IOException("The pipe is being closed.");

        public override void Write(ReadOnlySpan<byte> buffer) => throw new IOException("The pipe is being closed.");

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => throw new IOException("The pipe is being closed.");

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => throw new IOException("The pipe is being closed.");
    }

    [Fact]
    public async Task AnOversizedFrameGetsOneErrorAndEndsTheHost()
    {
        byte[] header = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(header, uint.MaxValue);
        var host = new NativeHost(CompanionCaller.Chrome, (_, _) => Task.FromResult<byte[]?>(null), () => false);
        var output = new MemoryStream();

        Assert.Equal(1, await host.RunAsync(new MemoryStream(header), output));
        Assert.Equal(CompanionErrors.TooLarge, Assert.Single(Replies(output.ToArray())).GetProperty("error").GetProperty("code").GetString());
    }
}
