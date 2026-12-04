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
    // answers every JSON-RPC request with a plain result, on as many keep-alive requests as a connection sends.
    private const string ChildScript = """
        import socket, sys, threading, time
        port = int(sys.argv[sys.argv.index('--rpc-bind-port') + 1])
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
            f = c.makefile('rb')
            while True:
                if not f.readline(): return
                n = 0
                while True:
                    l = f.readline()
                    if l in (b'\r\n', b''): break
                    if l.lower().startswith(b'content-length:'): n = int(l.split(b':')[1])
                f.read(n)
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

        var bodies = new ConcurrentQueue<string>();
        await using var stream = new NetworkStream(held, ownsSocket: false);
        bodies.Enqueue(await ReadRequestAsync(stream, timeout.Token) ?? string.Empty);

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
                while (await ReadRequestAsync(stream, timeout.Token) is { } body)
                {
                    bodies.Enqueue(body);
                    await AnswerAsync(stream, timeout.Token);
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

        Assert.Contains("get_version", bodies.First(), StringComparison.Ordinal);
        Assert.DoesNotContain(bodies, b => b.Contains("restore_deterministic_wallet", StringComparison.Ordinal));
        Assert.DoesNotContain(bodies, b => b.Contains(marker, StringComparison.Ordinal));
        Assert.DoesNotContain(bodies, b => b.Contains("FILEPASSWORD0123", StringComparison.Ordinal));
        Assert.DoesNotContain(bodies, b => b.Contains("get_height", StringComparison.Ordinal));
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

    /// <summary>Reads one HTTP request and returns its body, or null when the connection closed.</summary>
    private static async Task<string?> ReadRequestAsync(NetworkStream stream, CancellationToken ct)
    {
        var head = new List<byte>();
        var one = new byte[1];
        while (head.Count < 16_384)
        {
            if (await stream.ReadAsync(one, ct) == 0)
            {
                return null;
            }

            head.Add(one[0]);
            int n = head.Count;
            if (n >= 4 && head[n - 4] == '\r' && head[n - 3] == '\n' && head[n - 2] == '\r' && head[n - 1] == '\n')
            {
                break;
            }
        }

        int length = 0;
        foreach (string line in Encoding.ASCII.GetString(head.ToArray()).Split("\r\n"))
        {
            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
            {
                length = int.Parse(line["Content-Length:".Length..].Trim(), CultureInfo.InvariantCulture);
            }
        }

        byte[] body = new byte[length];
        await stream.ReadExactlyAsync(body, ct);
        return Encoding.UTF8.GetString(body);
    }
}
