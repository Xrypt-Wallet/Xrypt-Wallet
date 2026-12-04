using System.Text;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that backup nodes are kept in the vault in a field every slot writes whatever it holds, so the field reveals
/// nothing about which password is real. A payload without the field reads as the current node alone, and moving to a
/// backup rotates the list in its own order, never at random and never straight back.
/// </summary>
public sealed class BackupNodesPayloadTests
{
    private const string A = "http://127.0.0.1:38081";
    private const string B = "http://stagenet.community.rino.io:38081";
    private const string C = "http://node.monerodevs.org:38089";
    private const string D = "http://node.example.org:38089";
    private const string E = "https://other.example.net:38081";

    [Fact]
    public void BackupNodesSurviveRoundTripInOrder()
    {
        var wallet = new WalletCredentials { Mnemonic = "words", DaemonAddress = A, BackupNodes = { C, B } };

        WalletProfile back = SlotContent.Deserialize(SlotContent.Serialize(WalletProfile.OfOne(wallet)), out int version);

        Assert.Equal(SlotContent.CurrentVersion, version);
        Assert.Equal(A, back.Wallets[0].DaemonAddress);
        Assert.Equal(new[] { C, B }, back.Wallets[0].BackupNodes);
    }

    [Fact]
    public void NodesFieldIsWrittenWhenEmpty()
    {
        string json = Encoding.UTF8.GetString(SlotContent.Serialize(WalletProfile.OfOne(new WalletCredentials { Mnemonic = "w" })));
        Assert.Contains("\"nodes\":[]", json, StringComparison.Ordinal);
    }

    [Fact]
    public void PayloadWithoutNodesFieldReadsAsCurrentNodeOnly()
    {
        byte[] old = Encoding.UTF8.GetBytes(
            """{"v":1,"wipeOther":false,"active":"x","wallets":[{"id":"x","name":"W","type":0,"network":1,"mnemonic":"m","daemonAddress":"http://127.0.0.1:38081","frozen":[],"payments":{}}],"contacts":[]}""");

        WalletProfile p = SlotContent.Deserialize(old, out _);

        Assert.Equal(A, p.Wallets[0].DaemonAddress);
        Assert.Empty(p.Wallets[0].BackupNodes);
    }

    [Fact]
    public void UnknownFieldsAreSkippedByTheReader()
    {
        // A reader that does not know a field skips it. The same holds here: unknown fields still let the slot open.
        byte[] later = Encoding.UTF8.GetBytes(
            """{"v":1,"active":"x","wallets":[{"id":"x","type":0,"network":1,"mnemonic":"m","daemonAddress":"http://127.0.0.1:38081","nodes":[],"later":{"a":[1,2]}}],"contacts":[],"laterToo":true}""");

        WalletProfile p = SlotContent.Deserialize(later, out _);

        Assert.Equal(A, p.Wallets[0].DaemonAddress);
    }

    [Fact]
    public void UnusableBackupEntriesAreDropped()
    {
        string tooLong = "http://" + new string('a', WalletCredentials.MaxNodeAddressLength) + ".example:18081";
        string junk = "{\"v\":1,\"active\":\"x\",\"wallets\":[{\"id\":\"x\",\"type\":0,\"network\":1,\"mnemonic\":\"m\",\"daemonAddress\":\"" + A + "\",\"nodes\":[" +
                      $"\"{A}\",\"{B}\",\"{B.ToUpperInvariant()}\",\"{B}/\",\"\",\"ftp://node.example:21\",\"http://node.example:18081@127.0.0.1:18081\",\"{tooLong}\"," +
                      $"\"  {C}  \",\"{D}\",\"{E}\",\"http://fifth.example.org:38081\"" +
                      "]}],\"contacts\":[]}";

        WalletProfile p = SlotContent.Deserialize(Encoding.UTF8.GetBytes(junk), out _);

        Assert.Equal(new[] { B, C, D, E }, p.Wallets[0].BackupNodes);
        Assert.Equal(WalletCredentials.MaxBackupNodes, p.Wallets[0].BackupNodes.Count);
    }

    [Fact]
    public void BackupRotationFollowsListOrder()
    {
        var wallet = new WalletCredentials { DaemonAddress = A, BackupNodes = { B, C, D } };

        wallet.UseBackupNode(0); // A stops answering, so B takes over
        Assert.Equal(B, wallet.DaemonAddress);
        Assert.Equal(new[] { C, D, A }, wallet.BackupNodes); // A is retried only after the others

        wallet.UseBackupNode(1); // B stops and C does not answer either, so D takes over
        Assert.Equal(D, wallet.DaemonAddress);
        Assert.Equal(new[] { A, B, C }, wallet.BackupNodes);

        Assert.Throws<ArgumentOutOfRangeException>(() => wallet.UseBackupNode(3));
        Assert.Throws<ArgumentOutOfRangeException>(() => wallet.UseBackupNode(-1));
    }

    [Fact]
    public void ManuallyChosenBackupTradesPlacesWithCurrentNode()
    {
        var wallet = new WalletCredentials { DaemonAddress = A, BackupNodes = { B, C } };

        wallet.UseNode(C + "/");
        Assert.Equal(C + "/", wallet.DaemonAddress);
        Assert.Equal(new[] { B, A }, wallet.BackupNodes);

        wallet.UseNode(D); // an address outside the list simply replaces the current node
        Assert.Equal(D, wallet.DaemonAddress);
        Assert.Equal(new[] { B, A }, wallet.BackupNodes);
    }

    [Fact]
    public void SameNodeIgnoresCaseAndTrailingSlash()
    {
        Assert.True(WalletCredentials.SameNode(B, B.ToUpperInvariant() + "/"));
        Assert.False(WalletCredentials.SameNode(B, C));
        Assert.Empty(WalletCredentials.CleanBackupNodes([B + "/"], B));
    }

    [Theory]
    [InlineData("http://node.example.org:80/", "http://node.example.org:80")] // an address needs its port (S1-01)
    [InlineData("https://node.example.org:443/", "HTTPS://Node.Example.org:443")]
    [InlineData("http://localhost:18081", "http://127.0.0.1:18081/")]
    [InlineData("http://[::1]:18081", "http://[0:0:0:0:0:0:0:1]:18081")]
    public void SameNodeIgnoresDefaultPortAndLocalName(string a, string b)
    {
        Assert.True(WalletCredentials.SameNode(a, b));
        Assert.Empty(WalletCredentials.CleanBackupNodes([b], a));
    }

    [Theory]
    [InlineData("http://node.example.org", "https://node.example.org")] // a different scheme
    [InlineData("http://node.example.org", "http://node.example.org:443")] // 443 is not the http default
    [InlineData("http://127.0.0.1:18081", "http://127.0.0.1:18082")]
    [InlineData("http://127.0.0.1:18081", "http://127.0.0.2:18081")]
    public void DistinctNodesCompareUnequal(string a, string b) => Assert.False(WalletCredentials.SameNode(a, b));

    [Fact]
    public void FullBackupListFitsEasilyInASlot()
    {
        string labels = string.Join('.', Enumerable.Repeat(new string('a', 40), 5));
        var wallet = new WalletCredentials
        {
            Mnemonic = "w",
            BackupNodes = Enumerable.Range(0, WalletCredentials.MaxBackupNodes).Select(i => $"http://n{i}.{labels}.org:38081").ToList(),
        };
        Assert.Equal(WalletCredentials.MaxBackupNodes, WalletCredentials.CleanBackupNodes(wallet.BackupNodes, wallet.DaemonAddress).Count);

        int withList = SlotContent.Serialize(WalletProfile.OfOne(wallet)).Length;
        int without = SlotContent.Serialize(WalletProfile.OfOne(new WalletCredentials { Mnemonic = "w" })).Length;
        Assert.True(withList - without <= (WalletCredentials.MaxNodeAddressLength + 3) * WalletCredentials.MaxBackupNodes, $"{withList - without} bytes");
    }

    [Fact]
    public void RotationIsSavedAndReadBackForEitherPassword()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"xrtnodes_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            string path = Path.Combine(dir, "wallets.dat");
            var fast = new VaultCipher.Argon2Parameters(19_456, 2, 1);
            using (PinnedSecret main = PinnedSecret.FromPassword("main-password-123".ToCharArray()))
            using (PinnedSecret duress = PinnedSecret.FromPassword("duress-password-456".ToCharArray()))
            {
                VaultStore.Create(path, main,
                    new WalletCredentials { Network = MoneroNetwork.Stagenet, Mnemonic = "real words", DaemonAddress = A, BackupNodes = { B, C } },
                    duress,
                    new WalletCredentials { Network = MoneroNetwork.Stagenet, Mnemonic = "decoy words", DaemonAddress = A, BackupNodes = { C, B } },
                    fast);
            }

            foreach ((string password, string next, string[] after) in new[] { ("main-password-123", B, new[] { C, A }), ("duress-password-456", C, new[] { B, A }) })
            {
                using (PinnedSecret pw = PinnedSecret.FromPassword(password.ToCharArray()))
                using (OpenVault session = VaultStore.Load(path).OpenSession(pw)!)
                {
                    session.Profile.Wallets[0].UseBackupNode(0); // the state a move to the first backup saves
                    session.Save();
                }

                using PinnedSecret again = PinnedSecret.FromPassword(password.ToCharArray());
                using OpenVault reopened = VaultStore.Load(path).OpenSession(again)!;
                Assert.Equal(next, reopened.Profile.Wallets[0].DaemonAddress);
                Assert.Equal(after, reopened.Profile.Wallets[0].BackupNodes);
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    [Theory]
    [InlineData("{\"height\":5,\"nettype\":\"stagenet\"}", "stagenet")]
    [InlineData("{\"height\":5,\"nettype\":\"fakechain\"}", "fakechain")]
    [InlineData("{\"height\":5}", null)]
    [InlineData("{\"height\":5,\"nettype\":7}", null)]
    public async Task ProbeReportsTheNodeNetworkType(string body, string? netType)
    {
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        Task serve = Task.Run(async () =>
        {
            using System.Net.Sockets.TcpClient client = await listener.AcceptTcpClientAsync();
            System.Net.Sockets.NetworkStream stream = client.GetStream();
            var reader = new StreamReader(stream, Encoding.ASCII);
            while (!string.IsNullOrEmpty(await reader.ReadLineAsync()))
            {
                // skips the request line and headers
            }

            byte[] content = Encoding.UTF8.GetBytes(body);
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {content.Length}\r\nConnection: close\r\n\r\n"));
            await stream.WriteAsync(content);
        });
        try
        {
            DaemonProbe probe = await MoneroDiagnostics.ProbeDaemonInfoAsync(
                $"http://127.0.0.1:{((System.Net.IPEndPoint)listener.LocalEndpoint).Port}", null);
            await serve.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(netType, probe.NetType);
            Assert.Equal(5UL, probe.Height);
        }
        finally
        {
            listener.Stop();
        }
    }
}
