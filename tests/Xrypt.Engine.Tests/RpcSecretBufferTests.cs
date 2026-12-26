using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// A key, a seed or a wallet password in a call to the backend passes through buffers of .NET and of the TLS library that keep
/// what they last held. Such a call has a connection of its own, over which something longer follows, and the shared array its
/// answer was decrypted in is cleared.
/// </summary>
public sealed class RpcSecretBufferTests
{
    private const string Endless = "never answered";

    public static TheoryData<string> SecretCalls => ["query_key", "open_wallet", "open_wallet, typed", "create_wallet", "restore_deterministic_wallet", "restore_deterministic_wallet, typed", "generate_from_keys"];

    [Theory]
    [MemberData(nameof(SecretCalls))]
    public async Task ACallWithASecretIsFollowedByALongerOneOverItsOwnConnection(string call)
    {
        await using var server = new Server();
        using MoneroRpcClient rpc = server.Connect();
        await rpc.GetHeightAsync();
        await CallAsync(rpc, call);
        await rpc.GetHeightAsync();

        IGrouping<int, Exchange>[] connections = [.. server.Exchanges.GroupBy(e => e.Connection)];
        Assert.Equal(["get_height", "get_height"], connections[0].Select(e => e.Method));
        Exchange[] own = [.. Assert.Single(connections, c => c.Key != connections[0].Key)];
        Assert.Equal([call.Split(',')[0], "get_version"], own.Select(e => e.Method));
        Assert.True(own[1].Request >= Math.Max(4096, own[0].Request), $"the request that follows has {own[1].Request} bytes");
        Assert.True(own[1].Answer >= Math.Max(4096, own[0].Answer), $"its answer has {own[1].Answer} bytes");
    }

    /// <summary>Keys are asked for while other calls run beside, as the timers of a wallet do. Their text is nowhere in the
    /// process afterwards. The answer comes from this process too, from an array that is cleared. A collection in these
    /// milliseconds can move a buffer and leave the old place as it was, which nothing here prevents, so such a round is
    /// made again.</summary>
    [Fact]
    public async Task NoCopyOfAKeyStaysInMemory()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        await using var server = new Server();
        using MoneroRpcClient rpc = server.Connect();
        for (int round = 0; round < 10; round++)
        {
            server.NewKey();
            GC.Collect();
            int collections = GC.CollectionCount(0);
            using var stop = new CancellationTokenSource();
            Task[] beside = [.. Enumerable.Range(0, 3).Select(_ => Task.Run(async () =>
            {
                while (!stop.IsCancellationRequested)
                {
                    await rpc.GetHeightAsync();
                    await Task.Delay(1);
                }
            }))];
            await AskForTheKeyAsync(rpc, server);
            await stop.CancelAsync();
            await Task.WhenAll(beside);
            if (GC.CollectionCount(0) != collections)
            {
                round--;
                continue;
            }

            // Half of it each time, since what covers an answer only in part would leave the end of it.
            int half = server.MaskedKey.Length / 2;
            Assert.Empty(KeyDerivationMemoryTests.CopiesInMemory(server.MaskedKey[..half], server.Mask[..half]));
            Assert.Empty(KeyDerivationMemoryTests.CopiesInMemory(server.MaskedKey[half..], server.Mask[half..]));
        }
    }

    [Fact]
    public async Task ABackendThatEndsAfterTheAnswerDoesNotLoseIt()
    {
        await using var server = new Server { EndsAfterASecret = true };
        using MoneroRpcClient rpc = server.Connect();
        Assert.Equal(server.MaskedKey.Length, (await rpc.QueryKeyAsync("spend_key")).Key.Length);
    }

    /// <summary>A lock closes the client. That ends a call with a secret as it ends any other, and none begins after it.</summary>
    [Fact]
    public async Task ClosingTheClientEndsACallWithASecret()
    {
        await using var server = new Server();
        MoneroRpcClient rpc = server.Connect();
        Task<QueryKeyResult> call = rpc.QueryKeyAsync(Endless);
        await server.EndlessAsked.Task.WaitAsync(TimeSpan.FromSeconds(60));
        rpc.Dispose();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call.WaitAsync(TimeSpan.FromSeconds(60)));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => rpc.QueryKeyAsync("spend_key"));
    }

    private static async Task AskForTheKeyAsync(MoneroRpcClient rpc, Server server)
    {
        string key = (await rpc.QueryKeyAsync("spend_key").ConfigureAwait(false)).Key;
        Assert.True(key.Select((c, i) => c == (server.MaskedKey[i] ^ server.Mask[i])).All(same => same));
        new Vault.WalletCredentials { SpendKey = key }.WipeSecrets();
    }

    private static Task CallAsync(MoneroRpcClient rpc, string call)
    {
        static CharSecret Typed() => new("typed password");
        return call switch
        {
            "query_key" => rpc.QueryKeyAsync("spend_key"),
            "open_wallet" => rpc.OpenWalletAsync("w", "password"),
            "open_wallet, typed" => rpc.OpenWalletAsync("w", Typed()),
            "create_wallet" => rpc.CreateWalletAsync("w", "password"),
            "restore_deterministic_wallet" => rpc.RestoreDeterministicWalletAsync("w", "password", "alpha bravo", 1),
            "restore_deterministic_wallet, typed" => rpc.RestoreDeterministicWalletAsync("w", Typed(), "alpha bravo", 1, Typed()),
            _ => rpc.GenerateFromKeysAsync("w", "password", "address", "view", "spend", 1),
        };
    }

    private sealed record Exchange(int Connection, string Method, int Request, int Answer);

    /// <summary>Answers over TLS and keeps its connections open, as wallet-rpc does.</summary>
    private sealed class Server : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        private readonly X509Certificate2 _certificate;
        private readonly Task _accepting;

        public Server()
        {
            using RSA key = RSA.Create(2048);
            using X509Certificate2 made = new CertificateRequest("CN=session", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            _certificate = X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null); // Windows serves TLS only with a loaded key
            NewKey();
            _listener.Start();
            _accepting = AcceptAsync();
        }

        /// <summary>The key that query_key gives, as 64 letters. Masked, so that the tests hold no clear copy either.</summary>
        public byte[] MaskedKey { get; } = new byte[64];

        public byte[] Mask { get; } = RandomNumberGenerator.GetBytes(64);

        public void NewKey()
        {
            for (int i = 0; i < MaskedKey.Length; i++)
            {
                MaskedKey[i] = (byte)("0123456789abcdef"[RandomNumberGenerator.GetInt32(16)] ^ Mask[i]);
            }
        }

        public bool EndsAfterASecret { get; init; }

        public ConcurrentQueue<Exchange> Exchanges { get; } = new();

        public TaskCompletionSource EndlessAsked { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public MoneroRpcClient Connect() =>
            new(new Uri($"https://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/"), (NetworkCredential?)null, NodePin.Of(_certificate));

        private async Task AcceptAsync()
        {
            var serving = new List<Task>();
            try
            {
                for (int number = 0; ; number++)
                {
                    serving.Add(ServeAsync(await _listener.AcceptTcpClientAsync(_stop.Token), number));
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                await Task.WhenAll(serving);
            }
        }

        private async Task ServeAsync(TcpClient client, int connection)
        {
            try
            {
                using (client)
                await using (var tls = new SslStream(client.GetStream()))
                {
                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = _certificate }, _stop.Token);
                    byte[] request = new byte[64 * 1024];
                    while (await ReadAsync(tls, request) is { } body)
                    {
                        using JsonDocument asked = JsonDocument.Parse(request.AsMemory(body.Start, body.Length));
                        string method = asked.RootElement.GetProperty("method").GetString()!, id = asked.RootElement.GetProperty("id").GetString()!;
                        bool isKey = method == "query_key";
                        if (isKey && asked.RootElement.GetProperty("params").GetProperty("key_type").GetString() == Endless)
                        {
                            EndlessAsked.TrySetResult();
                            await Task.Delay(Timeout.Infinite, _stop.Token);
                        }

                        byte[] answer = Answer(id, isKey);
                        Exchanges.Enqueue(new Exchange(connection, method, body.Start + body.Length, answer.Length));
                        await tls.WriteAsync(answer, _stop.Token);
                        CryptographicOperations.ZeroMemory(answer);
                        if (EndsAfterASecret && isKey)
                        {
                            _listener.Stop();
                            return;
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or AuthenticationException or OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // the client closed the connection, or the test is over
            }
        }

        private byte[] Answer(string id, bool isKey)
        {
            string start = $"{{\"id\":\"{id}\",\"jsonrpc\":\"2.0\",\"result\":{{\"height\":1{(isKey ? ",\"key\":\"" : string.Empty)}", end = isKey ? "\"}}" : "}}";
            int length = start.Length + (isKey ? MaskedKey.Length : 0) + end.Length;
            string head = $"HTTP/1.1 200 Ok\r\nServer: Epee-based\r\nContent-Length: {length}\r\nContent-Type: application/json\r\nAccept-Ranges: bytes\r\n\r\n";
            byte[] answer = GC.AllocateArray<byte>(head.Length + length, pinned: true);
            int at = Encoding.ASCII.GetBytes(head + start, answer);
            for (int i = 0; isKey && i < MaskedKey.Length; i++)
            {
                answer[at++] = (byte)(MaskedKey[i] ^ Mask[i]);
            }

            Encoding.ASCII.GetBytes(end, answer.AsSpan(at));
            return answer;
        }

        /// <summary>Reads one request into <paramref name="into"/> and returns where its body lies, or null at the end.</summary>
        private async Task<(int Start, int Length)?> ReadAsync(SslStream tls, byte[] into)
        {
            for (int have = 0; ;)
            {
                int read = await tls.ReadAsync(into.AsMemory(have), _stop.Token);
                if (read == 0)
                {
                    return null;
                }

                have += read;
                int start = into.AsSpan(0, have).IndexOf("\r\n\r\n"u8) + 4;
                if (start < 4)
                {
                    continue;
                }

                string line = Encoding.ASCII.GetString(into, 0, start).Split("\r\n").First(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
                int length = int.Parse(line.AsSpan(line.IndexOf(':') + 1), CultureInfo.InvariantCulture);
                if (have >= start + length)
                {
                    return (start, length);
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            await _accepting;
            _certificate.Dispose();
            _stop.Dispose();
        }
    }
}
