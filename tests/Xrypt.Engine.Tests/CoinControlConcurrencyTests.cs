using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

public sealed class CoinControlConcurrencyTests
{
    private static readonly string KeyImageA = new('a', 64);
    private static readonly string KeyImageB = new('b', 64);

    [Fact]
    public async Task ApplyFrozenWaitsAndSkipsFailedFreeze()
    {
        using var server = new ConcurrentFreezeRpcServer();
        using var rpc = new MoneroRpcClient(server.Endpoint);
        await using var wallet = new MoneroWalletService("unused");
        wallet.AttachRpcForTesting(rpc);

        var firstStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirst = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int freezeCalls = 0;

        server.AsyncHandler = async (method, _) =>
        {
            if (method == "freeze" && Interlocked.Increment(ref freezeCalls) == 1)
            {
                firstStarted.TrySetResult();
                bool succeed = await releaseFirst.Task.ConfigureAwait(false);
                if (!succeed)
                {
                    return (null, new { code = -32000, message = "not found yet" });
                }
            }
            else if (method == "freeze")
            {
                return (null, new { code = -32000, message = "still not found" });
            }

            return (new { }, null);
        };

        Task setTask = wallet.SetFrozenAsync(KeyImageA, frozen: true);
        await firstStarted.Task;

        Task<int> applyTask = wallet.ApplyFrozenAsync([KeyImageA]);
        await Task.Delay(80);
        Assert.False(applyTask.IsCompleted);

        releaseFirst.SetResult(false);

        await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => setTask);
        Assert.Equal(0, await applyTask);
        Assert.Equal(2, server.Calls.Count(c => c.Method == "freeze"));
    }

    [Fact]
    public async Task ApplyFrozenWaitsAndSkipsDuplicateCall()
    {
        using var server = new ConcurrentFreezeRpcServer();
        using var rpc = new MoneroRpcClient(server.Endpoint);
        await using var wallet = new MoneroWalletService("unused");
        wallet.AttachRpcForTesting(rpc);

        var firstStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        server.AsyncHandler = async (method, _) =>
        {
            if (method == "freeze")
            {
                firstStarted.TrySetResult();
                await releaseFirst.Task.ConfigureAwait(false);
            }

            return (new { }, null);
        };

        Task setTask = wallet.SetFrozenAsync(KeyImageA, frozen: true);
        await firstStarted.Task;

        Task<int> applyTask = wallet.ApplyFrozenAsync([KeyImageA]);
        await Task.Delay(80);
        Assert.False(applyTask.IsCompleted);

        releaseFirst.SetResult();

        await setTask;
        Assert.Equal(1, await applyTask);
        Assert.Single(server.Calls, c => c.Method == "freeze");
    }

    [Fact]
    public async Task ThawUnlistedSparesActiveFreezes()
    {
        using var server = new ConcurrentFreezeRpcServer();
        using var rpc = new MoneroRpcClient(server.Endpoint);
        await using var wallet = new MoneroWalletService("unused");
        wallet.AttachRpcForTesting(rpc);

        var freezeStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFreeze = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        server.AsyncHandler = async (method, _) =>
        {
            if (method == "freeze")
            {
                freezeStarted.TrySetResult();
                await releaseFreeze.Task.ConfigureAwait(false);
            }

            return (new { }, null);
        };

        Task setTask = wallet.SetFrozenAsync(KeyImageA, frozen: true);
        await freezeStarted.Task;

        OwnedOutput[] coins =
        [
            new() { KeyImage = KeyImageA, Frozen = true },
            new() { KeyImage = KeyImageB, Frozen = true },
        ];
        Task<int> thawTask = wallet.ThawUnlistedAsync(coins, keyImages: []);
        await Task.Delay(80);
        Assert.False(thawTask.IsCompleted);

        releaseFreeze.SetResult();
        await setTask;

        int thawed = await thawTask;
        Assert.Equal(1, thawed);
        Assert.True(coins[0].Frozen);
        Assert.False(coins[1].Frozen);
        Assert.Single(server.Calls, c => c.Method == "thaw");
        Assert.Contains(KeyImageB, server.Calls.Single(c => c.Method == "thaw").ParamsJson, StringComparison.Ordinal);
    }

    internal sealed class ConcurrentFreezeRpcServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public ConcurrentFreezeRpcServer()
        {
            _listener.Start();
            int port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            Endpoint = new Uri($"http://127.0.0.1:{port}");
            _loop = Task.Run(AcceptLoopAsync);
        }

        public Uri Endpoint { get; }

        public Func<string, JsonElement, Task<(object? Result, object? Error)>>? AsyncHandler { get; set; }

        public ConcurrentQueue<(string Method, string ParamsJson)> Calls { get; } = new();

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
                {
                    break;
                }

                _ = Task.Run(() => HandleClientSafeAsync(client, _cts.Token), CancellationToken.None);
            }
        }

        private async Task HandleClientSafeAsync(TcpClient client, CancellationToken ct)
        {
            try
            {
                await HandleClientAsync(client, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
            {
                // expected on teardown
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

            string id;
            string method;
            string paramsJson;
            using (JsonDocument req = JsonDocument.Parse(body))
            {
                id = req.RootElement.TryGetProperty("id", out JsonElement idEl) ? idEl.GetString() ?? "1" : "1";
                method = req.RootElement.GetProperty("method").GetString() ?? string.Empty;
                JsonElement p = req.RootElement.TryGetProperty("params", out JsonElement pEl) ? pEl : default;
                paramsJson = p.ValueKind == JsonValueKind.Undefined ? "{}" : p.GetRawText();
                Calls.Enqueue((method, paramsJson));
            }

            object? result;
            object? error;
            using (JsonDocument paramDoc = JsonDocument.Parse(paramsJson))
            {
                (result, error) = AsyncHandler is null
                    ? (new { }, (object?)null)
                    : await AsyncHandler(method, paramDoc.RootElement).ConfigureAwait(false);
            }

            byte[] payload = error is null
                ? JsonSerializer.SerializeToUtf8Bytes(new { jsonrpc = "2.0", id, result })
                : JsonSerializer.SerializeToUtf8Bytes(new { jsonrpc = "2.0", id, error });
            string head = string.Create(
                CultureInfo.InvariantCulture,
                $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n");
            await stream.WriteAsync(Encoding.ASCII.GetBytes(head), ct).ConfigureAwait(false);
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
                headerEnd = raw.GetBuffer().AsSpan(0, (int)raw.Length).IndexOf("\r\n\r\n"u8);
            }

            byte[] snapshot = raw.ToArray();
            string headerText = Encoding.ASCII.GetString(snapshot, 0, headerEnd);
            int bodyStart = headerEnd + 4;
            int contentLength = -1;
            foreach (string line in headerText.Split("\r\n"))
            {
                if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                {
                    contentLength = int.Parse(line["Content-Length:".Length..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture);
                }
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
            return finalBytes.AsSpan(bodyStart, Math.Min(contentLength, finalBytes.Length - bodyStart)).ToArray();
        }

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
