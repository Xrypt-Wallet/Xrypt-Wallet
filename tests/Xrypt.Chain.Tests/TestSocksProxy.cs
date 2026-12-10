using System.Net;
using System.Net.Sockets;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Stands in for Tor as a local SOCKS proxy that connects wherever it is asked and counts the clients.
/// monero-wallet-rpc speaks SOCKS4 or 4a to its --proxy, the program's node probes speak SOCKS4a too, and Tor accepts both
/// on one port. It supports CONNECT without authentication and, for the leak tests, records each requested destination
/// and every byte carried, separately per direction of each connection.
/// </summary>
internal sealed class TestSocksProxy : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _accepting;
    private readonly List<ProxyTarget> _targets = [];
    private readonly List<MemoryStream> _carried = [];
    private int _socks4;
    private int _socks5;

    /// <summary>Host names the proxy connects to another host instead, as a stand-in for a name only the proxy
    /// resolves (a node reached by name through Tor).</summary>
    private readonly IReadOnlyDictionary<string, string> _names;

    public TestSocksProxy(IReadOnlyDictionary<string, string>? names = null)
    {
        _names = names ?? new Dictionary<string, string>();
        _listener.Start();
        _accepting = AcceptAsync();
    }

    /// <summary>Gets the proxy as host:port, the form the program and wallet-rpc receive.</summary>
    public string Address => $"127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

    /// <summary>Gets the number of SOCKS4 connections, the kind monero-wallet-rpc makes.</summary>
    public int Socks4Connections => Volatile.Read(ref _socks4);

    /// <summary>Gets the number of SOCKS5 connections, the kind the program's downloads make (its node probes speak SOCKS4a).</summary>
    public int Socks5Connections => Volatile.Read(ref _socks5);

    /// <summary>Gets the requested destination of each connection, in order.</summary>
    public IReadOnlyList<ProxyTarget> Targets
    {
        get
        {
            lock (_targets)
            {
                return [.. _targets];
            }
        }
    }

    /// <summary>Gets the carried bytes, one array per direction of each connection, so a secret split across reads
    /// is still contiguous in its direction.</summary>
    public IReadOnlyList<byte[]> Carried
    {
        get
        {
            lock (_carried)
            {
                return [.. _carried.Select(m => m.ToArray())];
            }
        }
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(_stop.Token);
                _ = Task.Run(() => ServeAsync(client));
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
        {
            // the proxy was stopped
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                NetworkStream stream = client.GetStream();
                byte[] version = new byte[1];
                await stream.ReadExactlyAsync(version, _stop.Token);
                ProxyTarget target = version[0] switch
                {
                    4 => await ReadSocks4RequestAsync(stream),
                    5 => await ReadSocks5RequestAsync(stream),
                    _ => throw new InvalidDataException("not SOCKS"),
                };
                lock (_targets)
                {
                    _targets.Add(target);
                }

                using var upstream = new TcpClient();
                await upstream.ConnectAsync(_names.TryGetValue(target.Host, out string? mapped) ? mapped : target.Host, target.Port, _stop.Token);
                if (version[0] == 4)
                {
                    Interlocked.Increment(ref _socks4);
                    await stream.WriteAsync(new byte[] { 0, 0x5A, 0, 0, 0, 0, 0, 0 }, _stop.Token);
                }
                else
                {
                    Interlocked.Increment(ref _socks5);
                    await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, _stop.Token);
                }

                NetworkStream other = upstream.GetStream();
                await Task.WhenAny(PumpAsync(stream, other), PumpAsync(other, stream));
            }
            catch (Exception ex) when (ex is IOException or SocketException or InvalidDataException or OperationCanceledException or ObjectDisposedException)
            {
                // a failing connection affects only itself
            }
        }
    }

    /// <summary>Relays one direction and keeps a copy of every byte.</summary>
    private async Task PumpAsync(Stream from, Stream to)
    {
        var kept = new MemoryStream();
        lock (_carried)
        {
            _carried.Add(kept);
        }

        byte[] buffer = new byte[16 * 1024];
        int read;
        while ((read = await from.ReadAsync(buffer, _stop.Token)) > 0)
        {
            lock (_carried)
            {
                kept.Write(buffer, 0, read);
            }

            await to.WriteAsync(buffer.AsMemory(0, read), _stop.Token);
        }
    }

    /// <summary>Reads a SOCKS4 request after the version byte: command, port, IPv4 address, user id and, for SOCKS4a
    /// (address 0.0.0.x), the host name.</summary>
    private async Task<ProxyTarget> ReadSocks4RequestAsync(NetworkStream stream)
    {
        byte[] head = new byte[7];
        await stream.ReadExactlyAsync(head, _stop.Token);
        if (head[0] != 1)
        {
            throw new InvalidDataException("not CONNECT");
        }

        int port = (head[1] << 8) | head[2];
        var address = new IPAddress(head.AsSpan(3, 4));
        await ReadUntilNulAsync(stream); // user id
        bool byName = head[3] == 0 && head[4] == 0 && head[5] == 0 && head[6] != 0;
        return new ProxyTarget(byName ? await ReadUntilNulAsync(stream) : address.ToString(), port, byName);
    }

    /// <summary>Reads a SOCKS5 handshake after the version byte: the offered methods (answered with no authentication) and then the request.</summary>
    private async Task<ProxyTarget> ReadSocks5RequestAsync(NetworkStream stream)
    {
        byte[] count = new byte[1];
        await stream.ReadExactlyAsync(count, _stop.Token);
        await stream.ReadExactlyAsync(new byte[count[0]], _stop.Token);
        await stream.WriteAsync(new byte[] { 5, 0 }, _stop.Token);

        byte[] request = new byte[4];
        await stream.ReadExactlyAsync(request, _stop.Token);
        if (request[0] != 5 || request[1] != 1)
        {
            throw new InvalidDataException("not CONNECT");
        }

        string host;
        switch (request[3])
        {
            case 1:
                byte[] v4 = new byte[4];
                await stream.ReadExactlyAsync(v4, _stop.Token);
                host = new IPAddress(v4).ToString();
                break;
            case 3:
                byte[] length = new byte[1];
                await stream.ReadExactlyAsync(length, _stop.Token);
                byte[] name = new byte[length[0]];
                await stream.ReadExactlyAsync(name, _stop.Token);
                host = System.Text.Encoding.ASCII.GetString(name);
                break;
            case 4:
                byte[] v6 = new byte[16];
                await stream.ReadExactlyAsync(v6, _stop.Token);
                host = new IPAddress(v6).ToString();
                break;
            default:
                throw new InvalidDataException("unknown address type");
        }

        byte[] portBytes = new byte[2];
        await stream.ReadExactlyAsync(portBytes, _stop.Token);
        return new ProxyTarget(host, (portBytes[0] << 8) | portBytes[1], request[3] == 3);
    }

    private async Task<string> ReadUntilNulAsync(NetworkStream stream)
    {
        var text = new System.Text.StringBuilder();
        byte[] one = new byte[1];
        while (text.Length < 256)
        {
            await stream.ReadExactlyAsync(one, _stop.Token);
            if (one[0] == 0)
            {
                return text.ToString();
            }

            text.Append((char)one[0]);
        }

        throw new InvalidDataException("name too long");
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        try { await _accepting; } catch { /* stopped */ }
        _stop.Dispose();
    }
}

/// <summary>Records where a connection asked the proxy to go; <paramref name="ByName"/> is true when it passed a host name
/// for the proxy to resolve (SOCKS4a or the SOCKS5 domain form) instead of an address it resolved itself.</summary>
internal sealed record ProxyTarget(string Host, int Port, bool ByName);
