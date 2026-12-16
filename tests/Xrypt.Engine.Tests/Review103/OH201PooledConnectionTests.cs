using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>
/// Checks that no connection made before the port owner check carries a secret. Another account can hold the
/// backend's port for a moment, accept the readiness poll, give the port back so the real child binds it, and only then
/// answer. The listener table then shows only the child, so every check passes, and a session client that reused the
/// pooled connection would send the seed to that account. A stand-in for wallet-rpc (a small Python server that keeps
/// retrying its bind, as the real one binds seconds after it starts) plays the child. Linux only, where the trick works
/// (SO_REUSEADDR beside a socket that no longer listens).
/// </summary>
public sealed class OH201PooledConnectionTests : IDisposable
{
    private const string Python = "/usr/bin/python3";
    private readonly string _dir = Directory.CreateTempSubdirectory("xroh201_").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static bool CanRun => OperatingSystem.IsLinux() && File.Exists(Python) && File.Exists("/proc/net/tcp");

    // Binds the port from --rpc-bind-port with SO_REUSEADDR, retrying while another socket listens there, and then
    // answers every JSON-RPC request with a plain result, on as many keep-alive requests as a connection sends. Like
    // wallet-rpc it serves TLS with the session key and certificate given by --rpc-ssl-private-key and
    // --rpc-ssl-certificate, read at startup. Each request is logged as "connection method" to requests.log beside the
    // script, so a test can tell which TLS connection carried which call.
    private const string ChildScript = """
        import itertools, os, re, socket, ssl, sys, threading, time
        log = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'requests.log')
        lock = threading.Lock()
        ids = itertools.count(1)
        args = sys.argv
        port = int(args[args.index('--rpc-bind-port') + 1])
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(args[args.index('--rpc-ssl-certificate') + 1], args[args.index('--rpc-ssl-private-key') + 1])
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        deadline = time.time() + 30
        while True:
            try:
                s.bind(('127.0.0.1', port)); break
            except OSError:
                if time.time() > deadline: sys.exit(3)
                time.sleep(0.01)
        s.listen(8)
        def serve(c):
            try:
                c = tls.wrap_socket(c, server_side=True)
            except (OSError, ssl.SSLError):
                return
            cid = next(ids)
            f = c.makefile('rb')
            while True:
                if not f.readline(): return
                n = 0
                while True:
                    l = f.readline()
                    if l in (b'\r\n', b''): break
                    if l.lower().startswith(b'content-length:'): n = int(l.split(b':')[1])
                m = re.search(rb'"method"\s*:\s*"([a-z_]+)"', f.read(n))
                with lock:
                    with open(log, 'a') as out: out.write('%d %s\n' % (cid, m.group(1).decode() if m else '?'))
                body = b'{"jsonrpc":"2.0","id":"0","result":{"version":65562}}'
                c.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
        while True:
            c, _ = s.accept()
            threading.Thread(target=serve, args=(c,), daemon=True).start()
        """;

    private string StandIn(string script)
    {
        string py = Path.Combine(_dir, "child.py");
        File.WriteAllText(py, script);
        string bin = Path.Combine(_dir, "monero-wallet-rpc");
        File.WriteAllText(bin, $"#!/bin/sh\nexec {Python} {py} \"$@\"\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(bin, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        return bin;
    }

    private static WalletCredentials Secrets(string mnemonic) => new()
    {
        Kind = WalletKind.Seed,
        Network = MoneroNetwork.Mainnet,
        Mnemonic = mnemonic,
        DaemonAddress = "http://127.0.0.1:1",
        EphemeralWalletPassword = "FILEPASSWORD0123",
    };

    [Fact]
    public async Task SeedNeverTravelsOverTheReadinessConnection()
    {
        if (!CanRun)
        {
            return;
        }

        string bin = StandIn(ChildScript);
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(1);
        int port = ((IPEndPoint)listener.LocalEndPoint!).Port;

        await using var backend = new MoneroProcessManager(bin, new WalletRpcOptions { FixedPortForTesting = port });
        const string marker = "oh201-canary";
        Task<MoneroRpcClient> start = backend.StartFromSeedAsync(Secrets(marker + " seed words that must never leave"));

        // Accept the readiness poll, then give the port back, as the other account does.
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using Socket held = await listener.AcceptAsync(timeout.Token);
        listener.Close();

        // Since 1.0.9 the session client pins the child's per-session certificate, so the holder sees a TLS
        // ClientHello and no request at all. It records every byte, answers in plain HTTP once the child listens (as
        // before), and the client then moves on to the child.
        var received = new List<byte>();
        await using var stream = new NetworkStream(held, ownsSocket: false);
        var chunk = new byte[16_384];
        int first = await stream.ReadAsync(chunk, timeout.Token);
        received.AddRange(chunk.AsSpan(0, first).ToArray());

        // Answer only once the child listens, so the listener table shows the child alone.
        while (!ChildListens(port))
        {
            await Task.Delay(10, timeout.Token);
        }

        await AnswerAsync(stream, timeout.Token);
        Task kept = Task.Run(async () =>
        {
            try
            {
                int n;
                while ((n = await stream.ReadAsync(chunk, timeout.Token)) > 0)
                {
                    lock (received)
                    {
                        received.AddRange(chunk.AsSpan(0, n).ToArray());
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or SocketException)
            {
                // the client closed the connection
            }
        });

        using (MoneroRpcClient client = await start.WaitAsync(timeout.Token))
        {
            await client.GetHeightAsync(timeout.Token); // a later call has to go to the child too
        }

        await backend.StopAsync();
        await Task.WhenAny(kept, Task.Delay(2000));

        string seen;
        lock (received)
        {
            Assert.True(received.Count >= 2 && received[0] == 0x16 && received[1] == 0x03, "the first bytes are a TLS handshake record");
            seen = Encoding.Latin1.GetString(received.ToArray());
        }

        foreach (string never in new[] { "json_rpc", "get_version", "restore_deterministic_wallet", marker, "FILEPASSWORD0123", "get_height" })
        {
            Assert.DoesNotContain(never, seen, StringComparison.Ordinal);
        }

        // The probe and the session clients stay separate on the child's side too: the readiness poll that reached
        // the child and the restore that carries the seed arrive on different TLS connections, so no connection made
        // before the owner check is reused for a secret.
        string[][] calls = File.ReadAllLines(Path.Combine(_dir, "requests.log")).Select(l => l.Split(' ')).ToArray();
        string probe = calls.First(c => c[1] == "get_version")[0];
        string restore = calls.First(c => c[1] == "restore_deterministic_wallet")[0];
        Assert.NotEqual(probe, restore);
        Assert.DoesNotContain(calls, c => c[0] == probe && c[1] != "get_version");
    }

    /// <summary>R5: a program on the backend port that completes TLS with a certificate of its own (not the session's)
    /// is refused at the handshake, and the launch reports the port as taken at once instead of polling for a minute.
    /// The child never binds, as when another program took its port first.</summary>
    [Fact]
    public async Task AnotherCertificateOnThePortIsAPortTaken()
    {
        if (!CanRun)
        {
            return;
        }

        string bin = StandIn("import time\ntime.sleep(60)\n");
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=127.0.0.1", key, System.Security.Cryptography.HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var impostor = new TcpListener(IPAddress.Loopback, 0);
        impostor.Start();
        int port = ((IPEndPoint)impostor.LocalEndpoint).Port;
        var handshakes = 0;
        var bodies = new ConcurrentQueue<string>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    TcpClient client = await impostor.AcceptTcpClientAsync(cts.Token);
                    _ = Task.Run(async () =>
                    {
                        using (client)
                        using (var tls = new System.Net.Security.SslStream(client.GetStream()))
                        {
                            try
                            {
                                Interlocked.Increment(ref handshakes);
                                await tls.AuthenticateAsServerAsync(certificate);
                                var buffer = new byte[4096];
                                int n = await tls.ReadAsync(buffer, cts.Token);
                                bodies.Enqueue(Encoding.UTF8.GetString(buffer, 0, n));
                            }
                            catch (Exception ex) when (ex is IOException or System.Security.Authentication.AuthenticationException or OperationCanceledException)
                            {
                                // the client refused the certificate
                            }
                        }
                    });
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // the test is over
            }
        });

        try
        {
            await using var backend = new MoneroProcessManager(bin, new WalletRpcOptions { FixedPortForTesting = port });
            var watch = Stopwatch.StartNew();
            await Assert.ThrowsAsync<BackendPortTakenException>(() => backend.StartFromSeedAsync(Secrets("r5 seed words that must never leave")));
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), watch.Elapsed.ToString());
            Assert.True(Volatile.Read(ref handshakes) >= 1);
            Assert.DoesNotContain(bodies, b => b.Length > 0); // no request crossed the refused handshake
        }
        finally
        {
            cts.Cancel();
            impostor.Stop();
        }
    }

    /// <summary>OH2-03: a listener that accepts the readiness poll and never answers holds each attempt only for
    /// <see cref="MoneroProcessManager.ReadinessAttemptTimeout"/>, so a child that could not bind is noticed in seconds
    /// rather than after the client's five-minute timeout.</summary>
    [Fact]
    public async Task SilentListenerStallsOneAttemptOnly()
    {
        if (!CanRun)
        {
            return;
        }

        // The child reports what the real one prints when its port is taken, and exits, a moment after the first poll.
        string bin = StandIn("import sys, time\ntime.sleep(0.5)\nsys.stderr.write('Failed to bind the RPC server: address already in use\\n')\nsys.exit(1)\n");
        using var silent = new TcpListener(IPAddress.Loopback, 0);
        silent.Start();
        int port = ((IPEndPoint)silent.LocalEndpoint).Port;
        var accepted = new ConcurrentQueue<TcpClient>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    accepted.Enqueue(await silent.AcceptTcpClientAsync(cts.Token)); // and never answer
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // the test is over
            }
        });

        try
        {
            await using var backend = new MoneroProcessManager(bin, new WalletRpcOptions { FixedPortForTesting = port });
            var watch = Stopwatch.StartNew();
            Task<MoneroRpcClient> start = backend.StartFromSeedAsync(Secrets("oh203 seed words"));
            Task first = await Task.WhenAny(start, Task.Delay(TimeSpan.FromSeconds(30)));
            Assert.Same(start, first);
            await Assert.ThrowsAsync<BackendPortTakenException>(() => start);
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(30), watch.Elapsed.ToString());
        }
        finally
        {
            cts.Cancel();
            silent.Stop();
            foreach (TcpClient c in accepted)
            {
                c.Dispose();
            }
        }
    }

    private static bool ChildListens(int port)
    {
        string hex = ":" + port.ToString("X4", CultureInfo.InvariantCulture);
        return File.ReadAllLines("/proc/net/tcp").Skip(1)
            .Select(l => l.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .Any(f => f.Length > 3 && f[1].EndsWith(hex, StringComparison.Ordinal) && f[3] == "0A");
    }

    private static async Task AnswerAsync(NetworkStream stream, CancellationToken ct)
    {
        const string body = "{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"result\":{\"version\":65562}}";
        byte[] reply = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\n\r\n{body}");
        await stream.WriteAsync(reply, ct);
    }
}
