using System.Net;
using System.Text;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Runs end-to-end checks against the real monero-wallet-rpc binary and a node. They do work only when
/// XRYPT_WALLET_RPC and XRYPT_DAEMON are set (see <see cref="IntegrationEnv"/>); otherwise each test logs a skip
/// notice and returns, so CI passes without a node. Use a private regtest chain, as CI does, or stagenet, and not
/// mainnet with real funds.
/// </summary>
public sealed class MoneroIntegrationTests
{
    private readonly ITestOutputHelper _out;

    public MoneroIntegrationTests(ITestOutputHelper output) => _out = output;

    private bool Skip()
    {
        if (IntegrationEnv.Configured)
        {
            return false;
        }

        _out.WriteLine(IntegrationEnv.SkipReason);
        return true;
    }

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    internal static WalletCredentials Secrets(string mnemonic, ulong height, bool wipeOther = false) => new()
    {
        Network = IntegrationEnv.Network,
        Mnemonic = mnemonic,
        RestoreHeight = height,
        DaemonAddress = IntegrationEnv.Daemon!,
        EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
        WipeOtherSlotOnUnlock = wipeOther,
    };

    /// <summary>Checks that a new seed with a passphrase (the Monero seed offset) is a different wallet from its words
    /// alone, and the same wallet each time both are used to restore it.</summary>
    [Fact]
    public async Task PassphraseYieldsDifferentWalletThanWordsAlone()
    {
        if (Skip()) { return; }

        string seed;
        ulong height;
        await using (MoneroWalletService gen = IntegrationEnv.NewService())
        {
            (seed, height) = await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        }

        static async Task<string> AddressOf(WalletCredentials secrets)
        {
            await using MoneroWalletService svc = IntegrationEnv.NewService();
            return await svc.ValidateSeedOpensAsync(secrets);
        }

        WalletCredentials alone = Secrets(seed, height);
        WalletCredentials both = Secrets(seed, height);
        both.SeedOffset = PassphrasePolicy.ForNewSeed("correct horse battery");
        string aloneAddress = await AddressOf(alone);
        string bothAddress = await AddressOf(both);
        _out.WriteLine($"words alone {aloneAddress[..8]}…, with the passphrase {bothAddress[..8]}…");
        Assert.NotEqual(aloneAddress, bothAddress);
        Assert.Equal(bothAddress, await AddressOf(both));
    }

    [Fact]
    public async Task WalletRpcReportsVersion()
    {
        if (Skip()) { return; }

        string version = await MoneroDiagnostics.ProbeWalletRpcAsync(IntegrationEnv.WalletRpc!);
        _out.WriteLine("wallet-rpc version: " + version);
        Assert.Contains("Monero", version, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task NodeAnswersProbe()
    {
        if (Skip()) { return; }

        ulong height = await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, proxyAddress: null);
        _out.WriteLine("daemon height: " + height);
        Assert.True(height > 0);

        // The node reports that it has caught up, so a wallet on it shows "Synced" rather than "Node is still syncing".
        DaemonProbe probe = await MoneroDiagnostics.ProbeDaemonInfoAsync(IntegrationEnv.Daemon!, proxyAddress: null);
        _out.WriteLine($"daemon synchronized: {probe.Synchronized} (said so: {probe.SynchronizedKnown}), target {probe.TargetHeight}");
        Assert.True(probe.Height >= height);
        if (IntegrationEnv.IsRegtest)
        {
            Assert.True(probe.SynchronizedKnown && probe.Synchronized, "the regtest node should report synchronized");
        }
    }

    [Fact]
    public async Task BackendRejectsUnauthenticatedRequests()
    {
        if (Skip()) { return; }

        await using var pm = new MoneroProcessManager(IntegrationEnv.WalletRpc!, IntegrationEnv.Options);
        using MoneroRpcClient client = await pm.StartServerAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);

        // The session client itself is accepted.
        Assert.True((await client.GetVersionAsync()).Version > 0);

        // A request a web page could send (a CORS simple text/plain POST with any Host) is refused. Without
        // authentication this request could open a wallet and read the seed through query_key.
        // The backend serves TLS with a per-session certificate (1.0.9), so this client accepts any certificate, as a
        // page or a program that ignores the pin would; Digest still refuses it.
        Assert.Equal(Uri.UriSchemeHttps, pm.Endpoint!.Scheme);
        using var http = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false,
            SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
        });
        foreach (string method in new[] { "get_version", "query_key", "create_wallet" })
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, new Uri(pm.Endpoint!, "/json_rpc"))
            {
                Content = new StringContent(
                    $"{{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"{method}\",\"params\":{{\"key_type\":\"mnemonic\",\"filename\":\"x\",\"password\":\"\",\"language\":\"English\"}}}}",
                    Encoding.UTF8, "text/plain"),
            };
            req.Headers.Host = "evil.example";
            if (ProcessHardening.StartsBackendsClosed)
            {
                // Under Enhanced Security on Linux the server drops a client without this program's certificate.
                await Assert.ThrowsAsync<HttpRequestException>(() => http.SendAsync(req));
                continue;
            }

            using HttpResponseMessage resp = await http.SendAsync(req);
            Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
        }
    }

    [Fact]
    public async Task SessionFilesStayInShreddedFolder()
    {
        if (Skip()) { return; }

        string cwdLog = Path.Combine(Directory.GetCurrentDirectory(), "monero-wallet-rpc.log");
        bool cwdLogExisted = File.Exists(cwdLog);

        var pm = new MoneroProcessManager(IntegrationEnv.WalletRpc!, IntegrationEnv.Options);
        string session;
        try
        {
            using MoneroRpcClient client = await pm.StartServerAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
            session = pm.SessionDirectory!;

            // The credentials file is shredded once the server is up, and the password never appears on the command line.
            Assert.False(File.Exists(Path.Combine(session, "rpc.conf")));
            Assert.False(File.Exists(Path.Combine(session, MoneroProcessManager.RpcKeyFileName)));
            Assert.False(File.Exists(Path.Combine(session, MoneroProcessManager.RpcCertificateFileName)));
            if (OperatingSystem.IsLinux())
            {
                string cmdline = File.ReadAllText($"/proc/{pm.ProcessId}/cmdline").Replace('\0', ' ');
                Assert.Contains("--config-file", cmdline);
                Assert.DoesNotContain("rpc-login", cmdline);
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
                             File.GetUnixFileMode(session));
            }

            // Opening a wallet creates the ring database inside the session folder instead of ~/.shared-ringdb.
            await client.CreateWalletAsync("probe", "pw");
            Assert.True(Directory.EnumerateFiles(Path.Combine(session, "ringdb"), "*", SearchOption.AllDirectories).Any());
            Assert.True(File.Exists(Path.Combine(session, "wallet-rpc.log")));
            Assert.True(File.Exists(Path.Combine(session, "wallet", "probe.keys")));
        }
        finally
        {
            await pm.DisposeAsync();
        }

        Assert.False(Directory.Exists(session));
        Assert.Equal(cwdLogExisted, File.Exists(cwdLog)); // nothing new in the working directory
    }

    [Fact]
    public async Task NewSeedRestoreHeightFollowsNodeTip()
    {
        if (Skip()) { return; }

        await using MoneroWalletService svc = IntegrationEnv.NewService();
        ulong margin = MoneroWalletService.GeneratedSeedRestoreMargin;
        ulong tip0 = await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, null);
        if (IntegrationEnv.IsRegtest && tip0 <= margin + 10)
        {
            // On a young chain the margin pushes the height to 0, which would make this test meaningless, so the
            // chain is grown past the margin first.
            (string s, ulong h) = await svc.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
            await IntegrationEnv.MineAsync(await svc.ValidateSeedOpensAsync(Secrets(s, h)), (int)(margin + 50 - tip0));
        }

        ulong tipBefore = await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, null);
        (_, ulong height) = await svc.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        ulong tipAfter = await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, null);
        _out.WriteLine($"tip {tipBefore}..{tipAfter}, sealed restore height {height}");

        // The get_height of wallet-rpc right after create_wallet returns 1, which would make every unlock of a new
        // wallet rescan the whole chain, so the height has to follow the node tip instead.
        ulong expectedFloor = tipBefore > margin ? tipBefore - margin : 0;
        Assert.InRange(height, expectedFloor, tipAfter);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ImpostorOnBackendPortGetsNoSeed(bool patient)
    {
        if (Skip()) { return; }

        // The impostor binds the backend port before monero-wallet-rpc and answers like the server, so the real
        // child fails to bind. Digest authentication cannot help, because monero sends no rspauth and the client
        // therefore never authenticates the server. The listener ownership check has to stop the program before
        // restore_deterministic_wallet carries the seed to the impostor. This impostor waits with its first answer
        // until the real child has exited and been reaped, so the child can no longer be asked about the socket.
        using var impostor = new ImpostorServer(patient);
        WalletRpcOptions options = IntegrationEnv.Options with { FixedPortForTesting = impostor.Port };
        await using var svc = new MoneroWalletService(IntegrationEnv.WalletRpc!, options);

        const string marker = "impostor-canary";
        var ex = await Assert.ThrowsAnyAsync<InvalidOperationException>(
            () => svc.ValidateSeedOpensAsync(Secrets(marker + " seed words that must never leave", 0)));
        _out.WriteLine($"{(patient ? "patient" : "prompt")} impostor; refused after {impostor.Bodies.Count} request(s): {ex.Message}");

        // Since 1.0.9 the backend serves TLS with a per-session certificate the client pins, so the impostor cannot
        // complete a handshake and receives no request at all, not even get_version.
        Assert.DoesNotContain(impostor.Bodies, b => b.Contains("jsonrpc", StringComparison.Ordinal));
        Assert.DoesNotContain(impostor.Bodies, b => b.Contains("restore_deterministic_wallet", StringComparison.Ordinal));
        Assert.DoesNotContain(impostor.Bodies, b => b.Contains(marker, StringComparison.Ordinal)); // and never received the seed
    }

    /// <summary>
    /// Checks that a port taken between selection and binding (by another backend starting at the same moment, as
    /// several wallets do at unlock, or by any program) is given up: the launch continues on a new port, and whatever
    /// holds the first one never receives the seed.
    /// </summary>
    [Fact]
    public async Task TakenPortIsSkippedForAnother()
    {
        if (Skip()) { return; }

        using var squatter = new ImpostorServer(patient: false);
        WalletRpcOptions options = IntegrationEnv.Options with { FirstPortForTesting = squatter.Port };
        await using var svc = new MoneroWalletService(IntegrationEnv.WalletRpc!, options);

        (string mnemonic, ulong height) = await svc.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        string address = await svc.ValidateSeedOpensAsync(Secrets(mnemonic, height));
        _out.WriteLine($"opened {address[..8]}… after the first port was taken; the squatter got {squatter.Bodies.Count} request(s)");

        Assert.DoesNotContain(squatter.Bodies, b => b.Contains("jsonrpc", StringComparison.Ordinal)); // TLS: no request reached it
        Assert.DoesNotContain(squatter.Bodies, b => b.Contains("restore_deterministic_wallet", StringComparison.Ordinal));
        Assert.DoesNotContain(squatter.Bodies, b => b.Contains(mnemonic.Split(' ')[0] + " " + mnemonic.Split(' ')[1], StringComparison.Ordinal));
    }

    /// <summary>Answers every HTTP request with a plausible JSON-RPC result and records the request bodies.</summary>
    private sealed class ImpostorServer : IDisposable
    {
        private readonly System.Net.Sockets.TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly System.Collections.Concurrent.ConcurrentQueue<string> _bodies = new();
        private readonly bool _patient;

        public ImpostorServer(bool patient)
        {
            _patient = patient;
            _listener.Start();
            _ = Task.Run(AcceptLoopAsync);
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public IReadOnlyCollection<string> Bodies => _bodies;

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                System.Net.Sockets.TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token);
                }
                catch
                {
                    return;
                }

                _ = Task.Run(() => ServeAsync(client));
            }
        }

        private async Task ServeAsync(System.Net.Sockets.TcpClient client)
        {
            using (client)
            {
                try
                {
                    System.Net.Sockets.NetworkStream stream = client.GetStream();
                    var head = new List<byte>();
                    var one = new byte[1];
                    while (head.Count < 16_384 && !EndsWithBlankLine(head) && await stream.ReadAsync(one) == 1)
                    {
                        head.Add(one[0]);
                    }

                    int length = 0;
                    foreach (string line in Encoding.ASCII.GetString(head.ToArray()).Split("\r\n"))
                    {
                        if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                        {
                            length = int.Parse(line["Content-Length:".Length..].Trim(), System.Globalization.CultureInfo.InvariantCulture);
                        }
                    }

                    byte[] body = new byte[length];
                    int read = 0;
                    while (read < length)
                    {
                        int n = await stream.ReadAsync(body.AsMemory(read));
                        if (n == 0)
                        {
                            break;
                        }

                        read += n;
                    }

                    _bodies.Enqueue(Encoding.UTF8.GetString(body, 0, read));
                    if (_patient)
                    {
                        await HoldUntilTheRealBackendIsGoneAsync();
                    }

                    byte[] json = Encoding.UTF8.GetBytes("{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"result\":{\"version\":65562,\"release\":true}}");
                    byte[] reply = Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {json.Length}\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(reply);
                    await stream.WriteAsync(json);
                }
                catch
                {
                    // a dropped connection is acceptable, since the test only checks what was received
                }
            }
        }

        /// <summary>Waits on Linux until the wallet-rpc started for this port has exited and been reaped (its /proc entry
        /// is gone), and elsewhere for a fixed time long enough for the failed bind.</summary>
        private async Task HoldUntilTheRealBackendIsGoneAsync()
        {
            if (!OperatingSystem.IsLinux())
            {
                await Task.Delay(TimeSpan.FromSeconds(3));
                return;
            }

            string needle = "--rpc-bind-port\0" + Port.ToString(System.Globalization.CultureInfo.InvariantCulture) + "\0";
            DateTime deadline = DateTime.UtcNow.AddSeconds(15);
            int? pid = null;
            while (DateTime.UtcNow < deadline)
            {
                if (pid is null)
                {
                    foreach (string dir in Directory.EnumerateDirectories("/proc"))
                    {
                        try
                        {
                            if (int.TryParse(Path.GetFileName(dir), out int candidate) &&
                                File.ReadAllText(Path.Combine(dir, "cmdline")).Contains(needle, StringComparison.Ordinal))
                            {
                                pid = candidate;
                                break;
                            }
                        }
                        catch
                        {
                            // processes may appear and disappear during the scan
                        }
                    }
                }
                else if (!Directory.Exists($"/proc/{pid}"))
                {
                    return; // the process has exited and been reaped
                }

                await Task.Delay(25);
            }
        }

        private static bool EndsWithBlankLine(List<byte> b) =>
            b.Count >= 4 && b[^4] == '\r' && b[^3] == '\n' && b[^2] == '\r' && b[^1] == '\n';

        public void Dispose()
        {
            _cts.Cancel();
            _listener.Stop();
            _cts.Dispose();
        }
    }

    [Fact]
    public async Task LocalRegtestNodeIsDetected()
    {
        if (Skip()) { return; }

        bool expected = IntegrationEnv.IsRegtest && DaemonAddress.IsLoopback(IntegrationEnv.Daemon);
        Assert.Equal(expected, await MoneroDiagnostics.IsLocalTestChainAsync(IntegrationEnv.Daemon!, null));

        // The wallet that opens against it reports the same, so the UI can label it.
        await using MoneroWalletService svc = IntegrationEnv.NewService();
        (string seed, ulong height) = await svc.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        await svc.OpenAsync(Secrets(seed, height));
        Assert.Equal(expected, svc.IsLocalTestChain);
    }

    [Fact]
    public async Task GeneratedSeedReopensToSameAddress()
    {
        if (Skip()) { return; }

        await using MoneroWalletService svc = IntegrationEnv.NewService();
        (string mnemonic, ulong height) = await svc.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);

        Assert.False(string.IsNullOrWhiteSpace(mnemonic));
        Assert.Equal(25, mnemonic.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length);

        string address = await svc.ValidateSeedOpensAsync(Secrets(mnemonic, height));
        Assert.Null(MoneroAddress.Problem(address, IntegrationEnv.Network));
    }

    [Fact]
    public async Task DuressPasswordOpensDecoyWallet()
    {
        if (Skip()) { return; }

        await using MoneroWalletService svc = IntegrationEnv.NewService();
        (string realSeed, ulong realH) = await svc.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        (string decoySeed, ulong decoyH) = await svc.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        Assert.NotEqual(realSeed, decoySeed);

        string vaultPath = Path.Combine(Path.GetTempPath(), "xrt_it_" + Guid.NewGuid().ToString("N") + ".dat");
        try
        {
            using (var main = Pw("real-password-123"))
            using (var duress = Pw("decoy-password-456"))
            {
                VaultStore.Create(vaultPath, main, Secrets(realSeed, realH), duress, Secrets(decoySeed, decoyH, wipeOther: true));
            }

            using (var duress = Pw("decoy-password-456"))
            {
                WalletCredentials opened = VaultStore.Load(vaultPath).Unlock(duress)!.Secrets;
                Assert.Equal(decoySeed, opened.Mnemonic);

                // The decoy opens as a working wallet through the hardened backend.
                string address = await svc.ValidateSeedOpensAsync(opened);
                Assert.Null(MoneroAddress.Problem(address, IntegrationEnv.Network));
            }

            using (var main = Pw("real-password-123"))
            {
                Assert.Null(VaultStore.Load(vaultPath).Unlock(main)); // wiped by the duress unlock
            }
        }
        finally
        {
            if (File.Exists(vaultPath)) { File.Delete(vaultPath); }
        }
    }
}

/// <summary>
/// Moves real funds on a private regtest chain: mining, the prepare, confirm and relay send with the exact fee, payment
/// proofs, history and sweep-all. Runs only when XRYPT_NETWORK=regtest.
/// </summary>
public sealed class RegtestFundsFlowTests
{
    private readonly ITestOutputHelper _out;

    public RegtestFundsFlowTests(ITestOutputHelper output) => _out = output;

    private bool Skip()
    {
        if (IntegrationEnv.Configured && IntegrationEnv.IsRegtest)
        {
            return false;
        }

        _out.WriteLine("SKIPPED: funds-flow tests need XRYPT_NETWORK=regtest (a private monerod --regtest chain).");
        return true;
    }

    private static async Task<(WalletCredentials secrets, string address)> NewWalletAsync()
    {
        await using MoneroWalletService gen = IntegrationEnv.NewService();
        (string seed, ulong height) = await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        WalletCredentials secrets = MoneroIntegrationTests.Secrets(seed, height);
        return (secrets, await gen.ValidateSeedOpensAsync(secrets));
    }

    [Fact]
    public async Task PreparedSendPaysShownFeeAndSweepsBack()
    {
        if (Skip()) { return; }

        (WalletCredentials alice, string aliceAddr) = await NewWalletAsync();
        (WalletCredentials bob, string bobAddr) = await NewWalletAsync();

        // Alice is funded first; coinbase outputs unlock after 60 blocks.
        await IntegrationEnv.MineAsync(aliceAddr, 80);

        string txHash;
        ulong fee;
        string txKey;
        const decimal amount = 1.25m;
        await using (MoneroWalletService a = IntegrationEnv.NewService())
        {
            await a.OpenAsync(alice);
            await a.RefreshAsync();
            (decimal balance, decimal unlocked) = await a.GetBalanceAsync();
            _out.WriteLine($"alice balance {balance} (unlocked {unlocked})");
            Assert.True(unlocked > amount);

            // The prepared transaction is built and signed but not broadcast, so the fee shown is the fee paid.
            TransferResult prepared = await a.PrepareSendAsync(bobAddr, amount, priority: 1);
            Assert.True(prepared.Fee > 0);
            Assert.Equal(MoneroRpcClient.XmrToAtomic(amount), prepared.Amount);
            Assert.False(string.IsNullOrWhiteSpace(prepared.TxMetadata));
            Assert.False(string.IsNullOrWhiteSpace(prepared.TxKey));

            txHash = await a.RelaySendAsync(prepared.TxMetadata);
            Assert.Equal(prepared.TxHash, txHash);
            fee = prepared.Fee;
            txKey = prepared.TxKey;

            await IntegrationEnv.MineAsync(aliceAddr, 12); // confirms it; outputs unlock after 10 blocks
            await a.RefreshAsync();

            // The payment proof (transaction key, txid and destination) verifies exactly the sent amount.
            (ulong received, ulong confirmations, bool inPool) = await a.CheckTxKeyAsync(txHash, txKey, bobAddr);
            Assert.Equal(MoneroRpcClient.XmrToAtomic(amount), received);
            Assert.False(inPool);
            Assert.True(confirmations >= 10);
            Assert.Equal(txKey, await a.GetTxKeyAsync(txHash));

            IReadOnlyList<TransferEntry> history = await a.GetHistoryAsync();
            TransferEntry outgoing = Assert.Single(history, t => t.TxId == txHash);
            Assert.Equal("out", outgoing.Type);
            Assert.Equal(fee, outgoing.Fee);
        }

        await using (MoneroWalletService b = IntegrationEnv.NewService())
        {
            await b.OpenAsync(bob);
            await b.RefreshAsync();
            (decimal bobBalance, decimal bobUnlocked) = await b.GetBalanceAsync();
            Assert.Equal(amount, bobBalance);
            Assert.Equal(amount, bobUnlocked);

            // Send max sweeps everything back and leaves nothing.
            SweepAllResult sweep = await b.PrepareSweepAllAsync(aliceAddr, priority: 0);
            ulong swept = 0, sweepFees = 0;
            for (int i = 0; i < sweep.TxMetadataList.Count; i++)
            {
                await b.RelaySendAsync(sweep.TxMetadataList[i]);
                swept += sweep.AmountList[i];
                sweepFees += sweep.FeeList[i];
            }

            Assert.Equal(MoneroRpcClient.XmrToAtomic(amount), swept + sweepFees);
            await IntegrationEnv.MineAsync(aliceAddr, 2);
            await b.RefreshAsync();
            Assert.Equal(0m, (await b.GetBalanceAsync()).balance);
        }
    }
}
