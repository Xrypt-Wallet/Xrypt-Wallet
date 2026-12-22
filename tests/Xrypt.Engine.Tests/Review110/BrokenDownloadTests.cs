using System.Net;
using System.Net.Sockets;
using System.Text;
using Xrypt.Engine.Provisioning;
using Xunit;

namespace Xrypt.Engine.Tests.Provisioning;

/// <summary>A connection that breaks during a download is reported as one. The runtime reports it as an IOException, which
/// used to read as a fault of the install folder, or left the installer as it was.</summary>
[Collection(PinPolicyCollection.Name)]
public sealed class BrokenDownloadTests : IDisposable
{
    private const string Channel = "https://u.example.test/r/";
    private const string Distribution = "https://d.example.test/t/";
    private readonly string _root = StagingFolder.NewPath("xrt-broken-");
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly TestPgp _pgp = new();
    private readonly Dictionary<string, byte[]> _whole = [];

    public BrokenDownloadTests()
    {
        _listener.Start();
        _ = Task.Run(ServeHalfAnswersAsync);
    }

    public void Dispose()
    {
        _listener.Stop();
        _pgp.Dispose();
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { }
    }

    /// <summary>Announces 5,000 bytes, sends 1,000 and closes the connection.</summary>
    private async Task ServeHalfAnswersAsync()
    {
        try
        {
            while (true)
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync();
                NetworkStream stream = client.GetStream();
                _ = await stream.ReadAsync(new byte[4096]);
                await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n"));
                await stream.WriteAsync(new byte[1000]);
            }
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException or IOException)
        {
            // the test is over
        }
    }

    /// <summary>Answers the addresses in <paramref name="whole"/> itself and sends the rest to the server above.</summary>
    private sealed class Router(Dictionary<string, byte[]> whole, Uri broken) : DelegatingHandler(new SocketsHttpHandler { UseProxy = false })
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (whole.TryGetValue(request.RequestUri!.ToString(), out byte[]? body))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) });
            }

            request.RequestUri = broken;
            return base.SendAsync(request, cancellationToken);
        }
    }

    private Router Network() => new(_whole, new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/"));

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ABrokenWalletRpcDownloadIsNoFolderFault(bool duringArchive)
    {
        if (duringArchive)
        {
            _whole["https://example.test/hashes.txt"] =
                Encoding.UTF8.GetBytes(_pgp.ClearSign(["## CLI", new string('a', 64) + "  monero-linux-x64-v0.18.9.9.tar.bz2"]));
        }

        var installer = new WalletRpcInstaller(_root, null)
        {
            HashListUrl = new Uri("https://example.test/hashes.txt"),
            DownloadBase = new Uri("https://dl.example.test/cli/"),
            TrustedKeysForTesting = [_pgp.Key],
            HandlerForTesting = Network,
            PlatformForTesting = "linux-x64",
        };
        Says((await Assert.ThrowsAsync<WalletRpcInstallException>(() => installer.InstallAsync(null, default))).Message);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ABrokenTorDownloadIsNoFolderFault(bool duringArchive)
    {
        const string Version = "15.0.30", Platform = "linux-x86_64";
        if (duringArchive)
        {
            byte[] sums = Encoding.UTF8.GetBytes(new string('a', 64) + "  " + TorReleaseList.BundleFileName(Platform, Version) + "\n");
            _whole[Channel + TorReleaseList.UpdateJsonName(Platform)] = Encoding.UTF8.GetBytes("{\"version\":\"" + Version + "\"}");
            _whole[$"{Distribution}{Version}/sha256sums-signed-build.txt"] = sums;
            _whole[$"{Distribution}{Version}/sha256sums-signed-build.txt.asc"] = Encoding.ASCII.GetBytes(_pgp.DetachedSign(sums));
        }

        var installer = new TorInstaller(_root, null)
        {
            UpdateChannel = new Uri(Channel),
            Distribution = new Uri(Distribution),
            TrustedKeysForTesting = [_pgp.Key],
            HandlerForTesting = Network,
            PlatformForTesting = Platform,
        };
        Says((await Assert.ThrowsAsync<TorInstallException>(() => installer.InstallAsync(null, default))).Message);
    }

    private static void Says(string message)
    {
        Assert.Contains("The connection ended early.", message, StringComparison.Ordinal);
        Assert.DoesNotContain("install folder", message, StringComparison.Ordinal);
    }
}
