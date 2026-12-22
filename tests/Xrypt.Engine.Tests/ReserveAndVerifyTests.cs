using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

public sealed class ReserveAndVerifyTests : IDisposable
{
    private readonly FakeWalletRpc _server = new();
    private readonly MoneroRpcClient _rpc;
    private readonly MoneroWalletService _wallet;

    public ReserveAndVerifyTests()
    {
        _rpc = new MoneroRpcClient(_server.Endpoint);
        _wallet = new MoneroWalletService("unused");
        _wallet.AttachRpcForTesting(_rpc);
    }

    public void Dispose()
    {
        _wallet.DisposeAsync().AsTask().GetAwaiter().GetResult();
        _rpc.Dispose();
        _server.Dispose();
    }

    [Fact]
    public void ProvableSumSkipsSpentAndFrozenKeepsLocked()
    {
        // This mirrors the wallet2 get_reserve_proof selection: unspent and unfrozen, with locked coins included.
        OwnedOutput[] outputs =
        [
            new() { Amount = 1_500_000_000_000UL, Spent = false, Unlocked = true, Frozen = false },
            new() { Amount = 1_000_000_000_000UL, Spent = false, Unlocked = true, Frozen = false },
            new() { Amount = 5_000_000_000_000UL, Spent = true, Unlocked = true, Frozen = false },
            new() { Amount = 7_000_000_000_000UL, Spent = false, Unlocked = false, Frozen = false },
            new() { Amount = 9_000_000_000_000UL, Spent = false, Unlocked = true, Frozen = true },
        ];

        Assert.Equal(9_500_000_000_000UL, MoneroWalletService.SumProvableAccountAtomic(outputs));
    }

    [Fact]
    public async Task VerifyMessageNeedsSpendKeyWhileTypedVerifyReportsView()
    {
        string sigType = "spend";
        bool good = true;
        _server.Handler = (method, _) =>
        {
            Assert.Contains(method, new[] { "validate_address", "verify" });
            return method == "verify" ? new { good, signature_type = sigType } : new { valid = true };
        };

        Assert.True(await _wallet.VerifyMessageAsync("hello", "4addr", "SigV2spend"));
        Assert.Equal((true, "spend"), await _wallet.VerifyMessageWithTypeAsync("hello", "4addr", "SigV2spend"));

        sigType = "view";
        Assert.False(await _wallet.VerifyMessageAsync("hello", "4addr", "SigV2view"));
        Assert.Equal((true, "view"), await _wallet.VerifyMessageWithTypeAsync("hello", "4addr", "SigV2view"));

        sigType = "";
        Assert.False(await _wallet.VerifyMessageAsync("hello", "4addr", "SigV2unknown"));
        Assert.Equal((true, ""), await _wallet.VerifyMessageWithTypeAsync("hello", "4addr", "SigV2unknown"));

        good = false;
        sigType = "spend";
        Assert.False(await _wallet.VerifyMessageAsync("hello", "4addr", "SigV2bad"));
        Assert.Equal((false, ""), await _wallet.VerifyMessageWithTypeAsync("hello", "4addr", "SigV2bad"));
    }

    /// <summary>The verify, transfer and sweep_all calls of wallet-rpc look text that is no address up in DNS, past every
    /// route. Such text is refused after validate_address, which looks nothing up, and never reaches them.</summary>
    [Fact]
    public async Task TextThatIsNoAddressNeverReachesACallThatLooksItUp()
    {
        bool isAddress = false;
        _server.Handler = (method, p) =>
        {
            Assert.Equal("validate_address", method);
            Assert.False(p.GetProperty("allow_openalias").GetBoolean());
            Assert.False(p.GetProperty("any_net_type").GetBoolean());
            return new { valid = isAddress && p.GetProperty("address").GetString() == "4addr" };
        };

        Func<string, Task>[] calls =
        [
            a => _rpc.VerifyAsync("m", a, "SigV2"),
            a => _rpc.TransferAsync(a, 1),
            a => _rpc.PrepareTransferAsync([(a, 1UL)], 0, 0),
            a => _rpc.PrepareSweepAllAsync(a, 0, 0),
        ];
        foreach (Func<string, Task> call in calls)
        {
            var ex = await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => call("name.example"));
            Assert.Contains("invalid address", ex.Message, StringComparison.Ordinal);
        }

        // One bad address among several is enough, whatever its place.
        isAddress = true;
        await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => _rpc.PrepareTransferAsync([("4addr", 1UL), ("name.example", 1UL)], 0, 0));
        Assert.All(_server.Calls, c => Assert.Equal("validate_address", c.Method));
    }

    /// <summary>The scan summary reads every account, counts frozen and locked coins as unspent, and does not pass a coin
    /// list that disagrees with the balance of its account.</summary>
    [Fact]
    public async Task ScanSummaryCoversEveryAccountAndChecksTheBalance()
    {
        ulong secondBalance = 7;
        _server.Handler = (method, p) => method switch
        {
            "get_height" => new { height = 900UL },
            "get_transfers" => p.GetProperty("all_accounts").GetBoolean()
                ? new
                {
                    @in = new[] { new { type = "in", height = 100UL }, new { type = "block", height = 300UL } },
                    @out = new[] { new { type = "out", height = 200UL } },
                    pool = new[] { new { type = "pool", height = 0UL } },
                }
                : throw new InvalidOperationException("one account only"),
            "get_accounts" => new { subaddress_accounts = new[] { new { account_index = 0, balance = 5UL }, new { account_index = 1, balance = secondBalance } } },
            "get_address" => new { address = "4a", addresses = Enumerable.Range(0, p.GetProperty("account_index").GetInt32() == 0 ? 341 : 1).Select(i => new { address = "4a", address_index = i }) },
            "incoming_transfers" => p.GetProperty("account_index").GetInt32() == 0
                ? new { transfers = new[] { Coin(5, 300, frozen: false, unlocked: true), Coin(9, 250, frozen: true, unlocked: true) } }
                : new { transfers = new[] { Coin(7, 120, frozen: false, unlocked: false) } },
            _ => throw new InvalidOperationException(method),
        };

        WalletScan scan = await _wallet.ReadScanAsync();
        Assert.True(scan.IsConsistent);
        Assert.Equal(900UL, scan.Height);
        Assert.Equal(new ulong[] { 120, 250, 300 }, scan.UnspentHeights.Order());
        Assert.Equal(new ulong[] { 100, 200, 300 }, scan.HistoryHeights.Order());
        Assert.Equal(200UL, scan.LastSend);
        Assert.False(scan.HasUnconfirmedSend); // a payment on its way in spends nothing
        Assert.Equal((341u, 1u), (scan.AddressCounts[0], scan.AddressCounts[1]));

        secondBalance = 8; // the backend counts a coin it did not list
        Assert.False((await _wallet.ReadScanAsync()).IsConsistent);

        static object Coin(ulong amount, ulong height, bool frozen, bool unlocked) =>
            new { amount, block_height = height, frozen, unlocked, spent = false };
    }

    [Fact]
    public async Task WholeAccountProofIsScopedToAccount()
    {
        _server.Handler = (method, _) => method switch
        {
            "incoming_transfers" => new
            {
                transfers = new[]
                {
                    new { amount = 1_500_000_000_000UL, spent = false, unlocked = true, frozen = false },
                    new { amount = 750_000_000_000UL, spent = false, unlocked = true, frozen = false },
                    new { amount = 9_000_000_000_000UL, spent = false, unlocked = true, frozen = true },
                    new { amount = 4_000_000_000_000UL, spent = false, unlocked = false, frozen = false },
                    new { amount = 2_000_000_000_000UL, spent = true, unlocked = true, frozen = false },
                },
            },
            "get_reserve_proof" => new { signature = "ReserveProofV2_acct2" },
            _ => throw new InvalidOperationException("Unexpected RPC method: " + method),
        };

        string proof = await _wallet.GetReserveProofAsync(null, 2, "acct-2");

        Assert.Equal("ReserveProofV2_acct2", proof);
        Assert.Equal(2, _server.Calls.Count);

        (string firstMethod, string firstParams) = _server.Calls[0];
        Assert.Equal("incoming_transfers", firstMethod);
        using (JsonDocument incomingDoc = JsonDocument.Parse(firstParams))
        {
            Assert.Equal("available", incomingDoc.RootElement.GetProperty("transfer_type").GetString());
            Assert.Equal(2u, incomingDoc.RootElement.GetProperty("account_index").GetUInt32());
        }

        (string secondMethod, string secondParams) = _server.Calls[1];
        Assert.Equal("get_reserve_proof", secondMethod);
        using (JsonDocument proofDoc = JsonDocument.Parse(secondParams))
        {
            Assert.False(proofDoc.RootElement.GetProperty("all").GetBoolean());
            Assert.Equal(2u, proofDoc.RootElement.GetProperty("account_index").GetUInt32());
            // 1.5 + 0.75 unlocked plus 4 locked; the frozen 9 and the spent 2 are excluded.
            Assert.Equal(6_250_000_000_000UL, proofDoc.RootElement.GetProperty("amount").GetUInt64());
            Assert.Equal("acct-2", proofDoc.RootElement.GetProperty("message").GetString());
        }
    }

    [Fact]
    public async Task EmptyAccountProofThrowsWithoutWideningScope()
    {
        _server.Handler = (method, _) => method switch
        {
            "incoming_transfers" => new { transfers = Array.Empty<object>() },
            _ => throw new InvalidOperationException("Unexpected RPC method: " + method),
        };

        await Assert.ThrowsAsync<InvalidOperationException>(() => _wallet.GetReserveProofAsync(null, 1, "empty"));

        Assert.Single(_server.Calls);
        Assert.Equal("incoming_transfers", _server.Calls[0].Method);
    }

    [Fact]
    public async Task AllAccountsProofSetsAllFlag()
    {
        _server.Handler = (method, _) => method switch
        {
            "get_reserve_proof" => new { signature = "ReserveProofV2_all" },
            _ => throw new InvalidOperationException("Unexpected RPC method: " + method),
        };

        string proof = await _wallet.GetAllAccountsReserveProofAsync("whole wallet");

        Assert.Equal("ReserveProofV2_all", proof);
        Assert.Single(_server.Calls);
        Assert.Equal("get_reserve_proof", _server.Calls[0].Method);
        using JsonDocument doc = JsonDocument.Parse(_server.Calls[0].ParamsJson);
        Assert.True(doc.RootElement.GetProperty("all").GetBoolean());
        Assert.Equal("whole wallet", doc.RootElement.GetProperty("message").GetString());
    }

    private sealed class FakeWalletRpc : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public FakeWalletRpc()
        {
            _listener.Start();
            int port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            Endpoint = new Uri($"http://127.0.0.1:{port}");
            _loop = Task.Run(AcceptLoopAsync);
        }

        public Uri Endpoint { get; }

        public Func<string, JsonElement, object>? Handler { get; set; }

        public List<(string Method, string ParamsJson)> Calls { get; } = [];

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (SocketException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }

                try
                {
                    await HandleClientAsync(client, _cts.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
                {
                    // a single broken connection must not stop the server for the rest of the test
                }
            }
        }

        private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
        {
            using TcpClient owned = client;
            using NetworkStream stream = owned.GetStream();
            byte[]? body = await ReadHttpBodyAsync(stream, ct).ConfigureAwait(false);
            if (body is null)
            {
                return;
            }

            string id = "1";
            object result = new { };
            object? error = null;
            using (JsonDocument req = JsonDocument.Parse(body))
            {
                id = req.RootElement.TryGetProperty("id", out JsonElement idEl) ? idEl.GetString() ?? "1" : "1";
                string method = req.RootElement.GetProperty("method").GetString() ?? string.Empty;
                JsonElement p = req.RootElement.TryGetProperty("params", out JsonElement pEl) ? pEl : default;
                Calls.Add((method, p.ValueKind == JsonValueKind.Undefined ? "{}" : p.GetRawText()));
                if (Handler is not null)
                {
                    try
                    {
                        result = Handler(method, p);
                    }
                    catch (Exception ex)
                    {
                        // A JSON-RPC error makes the client throw right away, instead of waiting for its timeout with
                        // the real failure hidden.
                        error = new { code = -32603, message = ex.GetType().Name + ": " + ex.Message };
                    }
                }
            }

            byte[] payload = error is null
                ? JsonSerializer.SerializeToUtf8Bytes(new { jsonrpc = "2.0", id, result })
                : JsonSerializer.SerializeToUtf8Bytes(new { jsonrpc = "2.0", id, error });
            string head = string.Create(
                CultureInfo.InvariantCulture,
                $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n");
            byte[] headBytes = Encoding.ASCII.GetBytes(head);
            await stream.WriteAsync(headBytes, ct).ConfigureAwait(false);
            await stream.WriteAsync(payload, ct).ConfigureAwait(false);
        }

        private static async Task<byte[]?> ReadHttpBodyAsync(NetworkStream stream, CancellationToken ct)
        {
            using var raw = new MemoryStream();
            byte[] chunk = new byte[4096];
            int headerEnd = -1;
            while (headerEnd < 0)
            {
                int read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false);
                if (read == 0)
                {
                    return null;
                }

                raw.Write(chunk, 0, read);
                headerEnd = FindSequence(raw.ToArray(), "\r\n\r\n"u8);
            }

            byte[] snapshot = raw.ToArray();
            string headerText = Encoding.ASCII.GetString(snapshot, 0, headerEnd);
            int bodyStart = headerEnd + 4;
            int contentLength = -1;
            bool isChunked = false;
            foreach (string line in headerText.Split("\r\n"))
            {
                if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                {
                    contentLength = int.Parse(line["Content-Length:".Length..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture);
                }
                else if (line.StartsWith("Transfer-Encoding:", StringComparison.OrdinalIgnoreCase)
                         && line.Contains("chunked", StringComparison.OrdinalIgnoreCase))
                {
                    isChunked = true;
                }
            }

            if (isChunked)
            {
                return await ReadChunkedBodyAsync(stream, snapshot.AsMemory(bodyStart).ToArray(), ct).ConfigureAwait(false);
            }

            if (contentLength < 0)
            {
                return [];
            }

            while ((int)raw.Length - bodyStart < contentLength)
            {
                int read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                raw.Write(chunk, 0, read);
            }

            byte[] finalBytes = raw.ToArray();
            int len = Math.Min(contentLength, finalBytes.Length - bodyStart);
            return finalBytes.AsSpan(bodyStart, len).ToArray();
        }

        private static async Task<byte[]> ReadChunkedBodyAsync(NetworkStream stream, byte[] initial, CancellationToken ct)
        {
            using var buf = new MemoryStream();
            buf.Write(initial);
            using var decoded = new MemoryStream();
            byte[] tmp = new byte[4096];
            int pos = 0;

            while (true)
            {
                int lineEnd;
                while (true)
                {
                    byte[] arr = buf.ToArray();
                    lineEnd = FindSequence(arr.AsSpan(pos), "\r\n"u8);
                    if (lineEnd >= 0)
                    {
                        lineEnd += pos;
                        break;
                    }

                    int read = await stream.ReadAsync(tmp, ct).ConfigureAwait(false);
                    if (read == 0)
                    {
                        return decoded.ToArray();
                    }

                    buf.Write(tmp, 0, read);
                }

                string sizeLine = Encoding.ASCII.GetString(buf.ToArray(), pos, lineEnd - pos);
                int semi = sizeLine.IndexOf(';', StringComparison.Ordinal);
                if (semi >= 0)
                {
                    sizeLine = sizeLine[..semi];
                }

                int size = int.Parse(sizeLine.Trim(), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                pos = lineEnd + 2;
                if (size == 0)
                {
                    return decoded.ToArray();
                }

                while ((int)buf.Length - pos < size + 2)
                {
                    int read = await stream.ReadAsync(tmp, ct).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }

                    buf.Write(tmp, 0, read);
                }

                decoded.Write(buf.ToArray(), pos, size);
                pos += size + 2;
            }
        }

        private static int FindSequence(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle) =>
            haystack.IndexOf(needle);

        public void Dispose()
        {
            _cts.Cancel();
            _listener.Stop();
            try { _loop.GetAwaiter().GetResult(); } catch (OperationCanceledException) { } catch (SocketException) { } catch (ObjectDisposedException) { }
            _listener.Dispose();
            _cts.Dispose();
        }
    }
}
