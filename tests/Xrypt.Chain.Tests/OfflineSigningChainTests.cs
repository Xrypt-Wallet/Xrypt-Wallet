using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Runs offline signing between two separate monero-wallet-rpc processes on a private regtest chain: a watch-only wallet
/// with a node, and the full wallet in a backend without one. The watch-only wallet needs monerod on this computer under
/// this account, as the program does.
/// </summary>
public sealed class OfflineSigningChainTests(ITestOutputHelper output)
{
    [Fact]
    public async Task PaymentIsPreparedOnlineSignedOfflineAndBroadcast()
    {
        if (Skip()) { return; }

        using var trap = new ConnectionTrap();
        (WalletCredentials full, WalletCredentials watch) = await NewPairAsync(trap.Address);
        await using MoneroWalletService payee = IntegrationEnv.NewService();
        (string words, ulong height) = await payee.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        await payee.OpenAsync(MoneroIntegrationTests.Secrets(words, height));
        string alice = await payee.GetPrimaryAddressAsync();
        string bob = await payee.NewSubaddressAsync("bob");

        await using MoneroWalletService online = IntegrationEnv.NewService();
        await online.OpenAsync(watch);
        var watcher = new OfflineSigning(online, IntegrationEnv.Network);
        await FundAsync(online, watch.Address, alice);

        // Wallet-rpc would build this payment, so Xrypt has to refuse it.
        OfflineSigningException refused = await Assert.ThrowsAsync<OfflineSigningException>(() => watcher.PrepareAsync([(alice, 1m)], 0, 1));
        Assert.Equal(OfflineProblem.KeyImagesMissing, refused.Problem);
        string outputs = await watcher.ExportOutputsAsync();

        string keyImages;
        await using (MoneroWalletService offline = OfflineService())
        {
            await offline.OpenAsync(full);
            Assert.Equal(watch.Address, await offline.GetPrimaryAddressAsync());
            var signer = new OfflineSigning(offline, IntegrationEnv.Network);
            Assert.True(await signer.ImportOutputsAsync(outputs) > 0);
            keyImages = await signer.ExportKeyImagesAsync();
        }

        KeyImageImport imported = await watcher.ImportKeyImagesAsync(keyImages);
        output.WriteLine($"{imported.Count} key images, {imported.Unspent} XMR unspent, {imported.Spent} spent");
        Assert.True(imported.Count > 0 && imported.Unspent > 0 && imported.Spent == 0);

        UnsignedPayment unsigned = await watcher.PrepareAsync([(alice, 1m), (bob, 2m)], 0, 1);
        Assert.Equal(3_000_000_000_000ul, unsigned.Amount);

        // A new session of the signing wallet needs this one file only, because it carries the coins. It has more than one
        // address, as a wallet has once it was used, so the open creates them before it lets the backend scan.
        full.SubaddressCounts[0] = 3;
        string signedFile;
        PaymentReview review;
        await using (MoneroWalletService offline = OfflineService())
        {
            await offline.OpenAsync(full);
            var signer = new OfflineSigning(offline, IntegrationEnv.Network);
            review = await signer.ReviewAsync(unsigned.FileText);
            Assert.Equal(string.Empty, review.Refusal);
            Assert.Equal(new[] { (alice, 1_000_000_000_000ul), (bob, 2_000_000_000_000ul) }.Order(), review.Recipients.Select(r => (r.Address, r.Amount)).Order());
            Assert.All(review.Recipients, r => Assert.False(r.IsOwn || r.IsForeignChange));
            Assert.Equal(unsigned.Fee, review.Fee);
            Assert.True(review.Change > 0);
            Assert.Equal((0ul, string.Empty, 0u), (review.UnlockTime, review.PaymentId, review.ExtraDummyOutputs));
            signedFile = await signer.SignAsync(review);

            // The same file again is noticed, and so is a second payment to the same people.
            Assert.Equal(RepeatedPayment.SameCoins, (await signer.ReviewAsync(unsigned.FileText)).Repeated);

            // Files of a session without a node never replace those of a wallet that synced.
            Assert.Null(await offline.TakeFilesAsync());
        }

        SignedPayment signed = await watcher.ReadSignedAsync(signedFile);
        Assert.Equal(review.Fee, signed.Fee);
        Assert.Equal(review.Recipients.Select(r => (r.Address, r.Amount)), signed.Recipients.Select(r => (r.Address, r.Amount)));

        Assert.Equal(signed.TxId, await watcher.BroadcastAsync(signed));
        Assert.Equal(signed.TxId, await watcher.BroadcastAsync(signed)); // after an unknown outcome, the same file again pays once
        await IntegrationEnv.MineAsync(alice, 11);
        await CoinControlTests.EventuallyAsync(async () =>
        {
            await payee.RefreshAsync();
            return (await payee.GetHistoryAsync()).Where(t => t.TxId == signed.TxId).Aggregate(0ul, (sum, t) => sum + t.Amount) == 3_000_000_000_000;
        // two entries, one per address
        }, "the payment to arrive once");
        (ulong received, _, _) = await payee.CheckTxKeyAsync(signed.TxId, signed.TxKey, bob);
        Assert.Equal(2_000_000_000_000ul, received);

        // The change needs no new key images, because the signed payment brought its own.
        await CoinControlTests.EventuallyAsync(async () =>
        {
            await online.RefreshAsync();
            return (await online.GetCoinsAsync(0)).Any(c => c.TxHash == signed.TxId && c.Unlocked);
        }, "the change to unlock");
        Assert.True((await watcher.PrepareAsync([(alice, 1m)], 0, 1)).Fee > 0);
        Assert.Equal(0, trap.Connections);

        // Remember sync progress keeps the key images with the files of the wallet, and only there.
        using WalletFiles? files = await online.TakeFilesAsync();
        Assert.NotNull(files);
        await using MoneroWalletService next = IntegrationEnv.NewService();
        await next.OpenAsync(watch, files);
        Assert.True(next.Resumed);
        Assert.True((await new OfflineSigning(next, IntegrationEnv.Network).PrepareAsync([(alice, 1m)], 0, 1)).Fee > 0);
    }

    [Fact]
    public async Task ChangeReturnsOnlyToAnAccountTheVaultSaved()
    {
        if (Skip()) { return; }

        using var trap = new ConnectionTrap();
        (WalletCredentials full, WalletCredentials watch) = await NewPairAsync(trap.Address);
        await using MoneroWalletService online = IntegrationEnv.NewService();
        await online.OpenAsync(watch);
        var watcher = new OfflineSigning(online, IntegrationEnv.Network);
        (uint index, string account) = await online.NewAccountAsync();
        Assert.Equal(1u, index);
        await FundAsync(online, watch.Address, watch.Address);

        // Coins in account 1: monerod mines to main addresses only, so the same wallet, open elsewhere, moves them there.
        await using (MoneroWalletService elsewhere = IntegrationEnv.NewService())
        {
            await elsewhere.OpenAsync(MoneroIntegrationTests.Secrets(full.Mnemonic, 0));
            await elsewhere.RefreshAsync();
            await elsewhere.RelaySendAsync((await elsewhere.PrepareSendAsync([(account, 5m)], 0, 1)).TxMetadata);
        }

        await IntegrationEnv.MineAsync(watch.Address, 12);
        await online.RefreshAsync();
        Assert.Contains((await online.GetAccountsAsync()).Accounts, a => a.AccountIndex == 1 && a.UnlockedBalance == MoneroRpcClient.XmrToAtomic(5m));
        string outputs = await watcher.ExportOutputsAsync();

        await using (MoneroWalletService offline = OfflineService())
        {
            await offline.OpenAsync(full);
            var signer = new OfflineSigning(offline, IntegrationEnv.Network, full.SavedAddresses);
            await signer.ImportOutputsAsync(outputs);

            // The import added account 1 to the backend. The vault does not know it.
            Assert.Equal(2, (await offline.GetAccountsAsync()).Accounts.Count);
            await watcher.ImportKeyImagesAsync(await signer.ExportKeyImagesAsync());
            string payment = (await watcher.PrepareAsync([(watch.Address, 1m)], 1, 1)).FileText;
            PaymentReview refused = await signer.ReviewAsync(payment);
            Assert.Contains("account #1, which is not saved", refused.Refusal, StringComparison.Ordinal);
            Assert.Equal(0ul, refused.Change);

            full.SubaddressCounts[1] = 1;
            PaymentReview review = await signer.ReviewAsync(payment);
            Assert.Equal((string.Empty, 1u), (review.Refusal, review.ChangeAccount));
            Assert.True(review.Change > 0 && review.Recipients.Single().IsOwn);
            Assert.StartsWith("xrypt-offline 1 signed-payment", await signer.SignAsync(review), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task SigningSideOpensNoConnection()
    {
        if (Skip()) { return; }

        using var node = new ConnectionTrap();
        using var proxy = new ConnectionTrap();
        (WalletCredentials full, WalletCredentials watch) = await NewPairAsync(node.Address);
        await using MoneroWalletService online = IntegrationEnv.NewService();
        await online.OpenAsync(watch);
        await FundAsync(online, watch.Address, watch.Address);
        string outputs = await new OfflineSigning(online, IntegrationEnv.Network).ExportOutputsAsync();

        // The node of the wallet and the proxy are both traps, so a backend that used either would be counted.
        var options = new WalletRpcOptions { Offline = true, ProxyAddress = proxy.Address["http://".Length..] };
        await using var pm = new MoneroProcessManager(IntegrationEnv.WalletRpc!, options);
        using MoneroRpcClient rpc = await pm.StartFromSeedAsync(full);
        Assert.True(pm.PassedOffline);
        // A backend closed by Enhanced Security hides its sockets from this program too, so only the traps count then.
        bool closed = ProcessHardening.StartsBackendsClosed;
        var remote = new HashSet<string>(StringComparer.Ordinal);
        using var stop = new CancellationTokenSource();
        Task watching = Task.Run(async () =>
        {
            while (!closed && !stop.IsCancellationRequested)
            {
                remote.UnionWith(RemoteEnds(pm.ProcessId!.Value, pm.Endpoint!.Port));
                await Task.Delay(20);
            }
        });

        await using (var service = new MoneroWalletService(IntegrationEnv.WalletRpc!, options))
        {
            service.AttachRpcForTesting(rpc);
            var signer = new OfflineSigning(service, IntegrationEnv.Network);
            await signer.ImportOutputsAsync(outputs);
            await signer.ExportKeyImagesAsync();
            try { await rpc.RefreshAsync(); } catch (MoneroRpcClient.MoneroRpcException) { /* it has no node */ }
            await Task.Delay(TimeSpan.FromSeconds(25)); // longer than the timed refresh of wallet-rpc (20 s)
        }

        await stop.CancelAsync();
        await watching;
        output.WriteLine($"other ends seen: {(closed ? "not visible" : remote.Count == 0 ? "none" : string.Join(", ", remote))}; node trap {node.Connections}, proxy trap {proxy.Connections}");
        Assert.Empty(remote);
        Assert.Equal((0, 0), (node.Connections, proxy.Connections));

        // A seed made offline asks nobody for the height either.
        await using var generator = new MoneroWalletService(IntegrationEnv.WalletRpc!, options);
        (string words, ulong height) = await generator.GenerateNewSeedAsync(IntegrationEnv.Network, node.Address);
        Assert.Equal(25, words.Split(' ').Length);
        Assert.Equal(0ul, height);
        Assert.Equal((0, 0), (node.Connections, proxy.Connections));
    }

    [Fact]
    public async Task FilesOfAnotherWalletKindOrNetworkAndChangedFilesAreRefused()
    {
        if (Skip()) { return; }

        using var trap = new ConnectionTrap();
        (WalletCredentials full, WalletCredentials watch) = await NewPairAsync(trap.Address);
        (WalletCredentials stranger, _) = await NewPairAsync(trap.Address);
        await using MoneroWalletService online = IntegrationEnv.NewService();
        await online.OpenAsync(watch);
        var watcher = new OfflineSigning(online, IntegrationEnv.Network);
        await FundAsync(online, watch.Address, watch.Address);

        await using MoneroWalletService offline = OfflineService();
        await offline.OpenAsync(full);
        var signer = new OfflineSigning(offline, IntegrationEnv.Network);
        await signer.ImportOutputsAsync(await watcher.ExportOutputsAsync());
        string keyImages = await signer.ExportKeyImagesAsync();
        await watcher.ImportKeyImagesAsync(keyImages);

        string first = (await NewPairAsync(trap.Address)).Watch.Address;
        string second = (await NewPairAsync(trap.Address)).Watch.Address;
        string payment = (await watcher.PrepareAsync([(first, 1m)], 0, 1)).FileText;
        string other = (await watcher.PrepareAsync([(second, 4m)], 0, 1)).FileText;

        await RefusedAsync(OfflineProblem.WrongKind, () => signer.ReviewAsync(keyImages));
        await RefusedAsync(OfflineProblem.WrongKind, () => watcher.ReadSignedAsync(payment));
        await RefusedAsync(OfflineProblem.WrongNetwork, () => new OfflineSigning(offline, MoneroNetwork.Stagenet).ReviewAsync(payment));
        await RefusedAsync(OfflineProblem.Damaged, () => signer.ReviewAsync(payment[..(payment.Length / 2)]));
        await using (MoneroWalletService strange = OfflineService())
        {
            await strange.OpenAsync(stranger);
            await RefusedAsync(OfflineProblem.WrongWallet, () => new OfflineSigning(strange, IntegrationEnv.Network).ReviewAsync(payment));
        }

        // Whoever controls the watch-only computer holds the view key and can write a file that opens. Here the set of
        // one payment replaces that of another: the review shows what the set pays, whatever the file was meant to be.
        using PinnedSecret viewKey = new(Convert.FromHexString(watch.ViewKey));
        string swapped = Rewrite(payment, viewKey, p => p["set"] = Payload(other, viewKey)["set"]!.GetValue<string>());
        PaymentReview shown = await signer.ReviewAsync(swapped);
        Assert.Equal((second, 4_000_000_000_000ul), (shown.Recipients.Single().Address, shown.Recipients.Single().Amount));

        // A set or outputs changed inside a file that opens are refused by wallet-rpc, and its text is not repeated.
        static void Flip(JsonObject p, string name)
        {
            string hex = p[name]!.GetValue<string>();
            int at = hex.Length / 2;
            p[name] = hex[..at] + (hex[at] == '0' ? '1' : '0') + hex[(at + 1)..];
        }

        await RefusedAsync(OfflineProblem.Refused, () => signer.ReviewAsync(Rewrite(payment, viewKey, p => Flip(p, "set"))));
        await RefusedAsync(OfflineProblem.Refused, () => signer.ReviewAsync(Rewrite(payment, viewKey, p => Flip(p, "outputs"))));

        // A signed payment that was changed is never broadcast.
        string signedFile = await signer.SignAsync(await signer.ReviewAsync(payment));
        using PinnedSecret signedPayload = OfflineFile.Read(signedFile, OfflineFileKind.SignedPayment, IntegrationEnv.Network, viewKey);
        JsonObject changed = JsonNode.Parse(signedPayload.Span)!.AsObject();
        Flip(changed, "set");
        SignedPayment broken = await watcher.ReadSignedAsync(OfflineFile.Write(OfflineFileKind.SignedPayment, IntegrationEnv.Network, viewKey,
            Encoding.UTF8.GetBytes(changed.ToJsonString())));
        await RefusedAsync(OfflineProblem.Damaged, () => watcher.BroadcastAsync(broken));
        Assert.Equal(0, trap.Connections);
    }

    /// <summary>Checks that the log of the backend, which a crash could leave behind, names no key image and no set, also
    /// after refused imports, whose error text quotes them.</summary>
    [Fact]
    public async Task BackendLogsNameNoKeyImage()
    {
        if (Skip()) { return; }

        using var trap = new ConnectionTrap();
        (WalletCredentials full, WalletCredentials watch) = await NewPairAsync(trap.Address);
        await using var onlineProcess = new MoneroProcessManager(IntegrationEnv.WalletRpc!, IntegrationEnv.Options);
        using MoneroRpcClient online = await onlineProcess.StartFromSeedAsync(watch);
        await IntegrationEnv.MineAsync(watch.Address, 2);
        await CoinControlTests.EventuallyAsync(async () =>
        {
            await online.RefreshAsync();
            return (await online.GetBalanceAsync()).Balance > 0;
        }, "the mined coins to arrive");
        string outputs = (await online.ExportOutputsAsync()).Outputs;

        await using var offlineProcess = new MoneroProcessManager(IntegrationEnv.WalletRpc!, new WalletRpcOptions { Offline = true });
        using MoneroRpcClient offline = await offlineProcess.StartFromSeedAsync(full);
        await offline.ImportOutputsAsync(outputs);
        List<SignedKeyImage> images = (await offline.ExportKeyImagesAsync()).Images;
        Assert.NotEmpty(images);

        var forged = images.Select(i => new SignedKeyImage { KeyImage = i.KeyImage, Signature = new string('0', 128) }).ToList();
        var refused = await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => online.ImportKeyImagesAsync(forged));
        Assert.Contains(images[0].KeyImage, refused.Message, StringComparison.OrdinalIgnoreCase); // the reason OfflineSigning replaces the text
        await online.ImportKeyImagesAsync(images);
        await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => offline.ImportOutputsAsync(outputs[..^2] + (outputs.EndsWith('0') ? "11" : "00")));
        await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => offline.DescribeTransferAsync(outputs));

        foreach (MoneroProcessManager backend in new[] { onlineProcess, offlineProcess })
        {
            string log = Path.Combine(backend.SessionDirectory!, "wallet-rpc.log");
            string text = string.Empty;
            if (File.Exists(log))
            {
                using var stream = new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream, Encoding.Latin1);
                text = await reader.ReadToEndAsync();
            }

            output.WriteLine($"log of {text.Length} characters");
            Assert.DoesNotContain(outputs[..64], text, StringComparison.OrdinalIgnoreCase);
            Assert.All(images, i => Assert.DoesNotContain(i.KeyImage, text, StringComparison.OrdinalIgnoreCase));
        }
    }

    private static JsonObject Payload(string file, PinnedSecret viewKey)
    {
        using PinnedSecret payload = OfflineFile.Read(file, OfflineFileKind.UnsignedPayment, IntegrationEnv.Network, viewKey);
        return JsonNode.Parse(payload.Span)!.AsObject();
    }

    private static string Rewrite(string file, PinnedSecret viewKey, Action<JsonObject> change)
    {
        JsonObject payload = Payload(file, viewKey);
        change(payload);
        return OfflineFile.Write(OfflineFileKind.UnsignedPayment, IntegrationEnv.Network, viewKey, Encoding.UTF8.GetBytes(payload.ToJsonString()));
    }

    private static async Task RefusedAsync(OfflineProblem problem, Func<Task> step)
    {
        OfflineSigningException refused = await Assert.ThrowsAsync<OfflineSigningException>(step);
        Assert.Equal(problem, refused.Problem);
        Assert.DoesNotMatch("[0-9a-fA-F]{32}", refused.Message);
    }

    private bool Skip()
    {
        if (IntegrationEnv.Configured && IntegrationEnv.IsRegtest)
        {
            return false;
        }

        output.WriteLine(IntegrationEnv.SkipReason + " (needs a regtest node: coins are mined on demand)");
        return true;
    }

    private static MoneroWalletService OfflineService() => new(IntegrationEnv.WalletRpc!, new WalletRpcOptions { Offline = true });

    /// <summary>Makes a wallet and its watch-only copy. The full wallet names <paramref name="unusedNode"/>, which nothing
    /// may contact.</summary>
    private static async Task<(WalletCredentials Full, WalletCredentials Watch)> NewPairAsync(string unusedNode)
    {
        await using MoneroWalletService offline = OfflineService();
        (string words, _) = await offline.GenerateNewSeedAsync(IntegrationEnv.Network, unusedNode);
        WalletCredentials full = MoneroIntegrationTests.Secrets(words, 0);
        full.DaemonAddress = unusedNode;
        await offline.OpenAsync(full);
        (string viewKey, _) = await offline.GetPrivateKeysAsync();
        return (full, new WalletCredentials
        {
            Kind = WalletKind.ViewOnly,
            Network = IntegrationEnv.Network,
            Address = await offline.GetPrimaryAddressAsync(),
            ViewKey = viewKey,
            DaemonAddress = IntegrationEnv.Daemon!,
            EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
        });
    }

    /// <summary>Mines a few coins to <paramref name="address"/> and enough blocks to <paramref name="later"/> to unlock them.</summary>
    private static async Task FundAsync(MoneroWalletService wallet, string address, string later)
    {
        await IntegrationEnv.MineAsync(address, 3);
        await IntegrationEnv.MineAsync(later, 80); // 60 unlock them, and the rest gives a new chain enough outputs for a ring
        await CoinControlTests.EventuallyAsync(async () =>
        {
            await wallet.RefreshAsync();
            return (await wallet.GetBalanceAsync()).unlocked > 10m;
        }, "the mined coins to unlock");
    }

    /// <summary>Returns the other ends of every TCP and UDP socket of the process, except clients of its own RPC port.</summary>
    private static IEnumerable<string> RemoteEnds(int processId, int rpcPort)
    {
        if (!OperatingSystem.IsLinux())
        {
            yield break; // the traps still count there
        }

        var inodes = new HashSet<string>(StringComparer.Ordinal);
        foreach (string fd in Directory.EnumerateFileSystemEntries($"/proc/{processId}/fd"))
        {
            string? target = null;
            try { target = new FileInfo(fd).LinkTarget; } catch (IOException) { /* closed since it was listed */ }
            if (target?.StartsWith("socket:[", StringComparison.Ordinal) == true)
            {
                inodes.Add(target[8..^1]);
            }
        }

        foreach (string table in new[] { "tcp", "tcp6", "udp", "udp6" })
        {
            foreach (string line in File.ReadLines($"/proc/{processId}/net/{table}").Skip(1))
            {
                string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                bool isRpc = table == "tcp" && f[1].EndsWith(":" + rpcPort.ToString("X4", System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal);
                if (inodes.Contains(f[9]) && !isRpc)
                {
                    yield return $"{table} {f[1]} to {f[2]}";
                }
            }
        }
    }

    /// <summary>Listens where a node or proxy would, and counts who connects.</summary>
    private sealed class ConnectionTrap : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private int _connections;

        public ConnectionTrap()
        {
            _listener.Start();
            _ = Task.Run(async () =>
            {
                try
                {
                    while (true)
                    {
                        using TcpClient client = await _listener.AcceptTcpClientAsync();
                        Interlocked.Increment(ref _connections);
                    }
                }
                catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
                {
                    // disposed
                }
            });
        }

        public string Address => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

        public int Connections => Volatile.Read(ref _connections);

        public void Dispose() => _listener.Stop();
    }
}
