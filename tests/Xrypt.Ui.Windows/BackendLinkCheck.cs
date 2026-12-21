using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;

namespace Xrypt.Ui;

/// <summary>
/// Looks at the port of the monero-wallet-rpc that the app started, while the scenario uses it. The app speaks only TLS to
/// it, so the wallet steps of the scenario fail when that link breaks. They would all still pass if the server also
/// answered in plain HTTP, and this is the check for that.
/// </summary>
internal static class BackendLinkCheck
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(5);

    /// <summary>Probes every new port monero-wallet-rpc listens on until <paramref name="over"/> is canceled, and returns
    /// what was wrong. A run in which no port was ever seen speaking TLS is a failure too.</summary>
    internal static async Task<List<string>> WatchAsync(Action<string> log, CancellationToken over)
    {
        var problems = new List<string>();
        var done = new HashSet<int>();
        int tls = 0;
        while (!over.IsCancellationRequested)
        {
            foreach (int port in ListeningPorts().Where(p => !done.Contains(p)))
            {
                if (await AnswersPlainHttpAsync(port))
                {
                    problems.Add($"monero-wallet-rpc answers plain HTTP on port {port}");
                    done.Add(port);
                }
                else if (await SpeaksTlsAsync(port))
                {
                    // A port that did neither is left for the next round: the server may be starting or stopping.
                    log($"  monero-wallet-rpc on port {port}: TLS, and no answer to plain HTTP");
                    done.Add(port);
                    tls++;
                }
            }

            await Task.Delay(TimeSpan.FromSeconds(1), over).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }

        if (tls == 0)
        {
            problems.Add("the monero-wallet-rpc of the app was never seen serving TLS");
        }

        return problems;
    }

    /// <summary>The loopback ports on which a monero-wallet-rpc listens, from netstat, which names the owner of each.
    /// A listener is told apart by its empty remote address, because netstat translates the state column.</summary>
    private static List<int> ListeningPorts()
    {
        var owners = new HashSet<string>(StringComparer.Ordinal);
        foreach (Process p in Process.GetProcessesByName("monero-wallet-rpc"))
        {
            using (p)
            {
                owners.Add(p.Id.ToString(CultureInfo.InvariantCulture));
            }
        }

        var ports = new List<int>();
        if (owners.Count == 0)
        {
            return ports;
        }

        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netstat.exe"), "-ano -p TCP")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
        };
        using Process netstat = Process.Start(start)!;
        while (netstat.StandardOutput.ReadLine() is { } line)
        {
            string[] part = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (part.Length >= 4 && part[2] == "0.0.0.0:0" && owners.Contains(part[^1])
                && IPEndPoint.TryParse(part[1], out IPEndPoint? local) && IPAddress.IsLoopback(local.Address))
            {
                ports.Add(local.Port);
            }
        }

        netstat.WaitForExit();
        return ports;
    }

    private static async Task<bool> AnswersPlainHttpAsync(int port)
    {
        try
        {
            using var limit = new CancellationTokenSource(Patience);
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, port, limit.Token);
            NetworkStream stream = tcp.GetStream();
            await stream.WriteAsync("GET /get_version HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"u8.ToArray(), limit.Token);
            var head = new byte[5];
            int read = await stream.ReadAtLeastAsync(head, head.Length, throwOnEndOfStream: false, limit.Token);
            return head.AsSpan(0, read).SequenceEqual("HTTP/"u8);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
        {
            return false;
        }
    }

    private static async Task<bool> SpeaksTlsAsync(int port)
    {
        try
        {
            using var limit = new CancellationTokenSource(Patience);
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, port, limit.Token);

            // Which certificate it is stays the business of the app, which pins the one it made for the session.
            using var secured = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            await secured.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "127.0.0.1" }, limit.Token);
            return true;
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or AuthenticationException)
        {
            return false;
        }
    }
}
