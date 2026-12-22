using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Covers payments built from coins the user chose. Every other coin of the account is frozen in the backend for the
/// build and thawed right after, the vault frozen list stays untouched, the result is checked against the choice
/// through the key images wallet-rpc reports, and a failed, canceled or thaw-less build leaves nothing frozen that the
/// next reconcile would not thaw.
/// </summary>
public sealed class ChosenCoinsTests
{
    private static readonly string A = new('a', 64);
    private static readonly string B = new('b', 64);
    private static readonly string C = new('c', 64);
    private static readonly string D = new('d', 64); // frozen and on the vault frozen list
    private static readonly string M = new('e', 64); // still maturing

    private static (FakeWallet Server, MoneroRpcClient Rpc, MoneroWalletService Wallet) Open()
    {
        var server = new FakeWallet();
        server.Add(A, 3_000_000_000_000, subaddress: 1);
        server.Add(B, 2_000_000_000_000, subaddress: 2);
        server.Add(C, 1_000_000_000_000, subaddress: 0);
        server.Add(D, 5_000_000_000_000, subaddress: 3, frozen: true);
        server.Add(M, 4_000_000_000_000, subaddress: 1, unlocked: false);
        var rpc = new MoneroRpcClient(server.Endpoint);
        var wallet = new MoneroWalletService("unused");
        wallet.AttachRpcForTesting(rpc);
        return (server, rpc, wallet);
    }

    private static Task<TransferResult> Prepare(MoneroWalletService wallet) =>
        wallet.PrepareSendAsync([(new string('4', 95), 1m)], 0, 0);

    [Fact]
    public async Task BuildSpendsOnlyChosenCoinsAndThawsOthers()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            server.OnTransfer = s =>
            {
                // During the build wallet-rpc may pick only the chosen coin; the maturing one is held back as well in
                // case it matures meanwhile.
                Assert.Equal(new[] { A }, s.Spendable());
                return Built([A]);
            };

            TransferResult built = await wallet.BuildFromCoinsAsync(0, [A], [D], () => Prepare(wallet), MoneroWalletService.SpentBy);

            Assert.Equal(new[] { A }, MoneroWalletService.SpentBy(built));
            Assert.Equal(new[] { D }, server.FrozenNow());
            Assert.Equal(new[] { B, C, M }, server.Calls("freeze").Order());
            Assert.Equal(new[] { B, C, M }, server.Calls("thaw").Order());
        }
    }

    [Fact]
    public async Task SweepFromChosenCoinsSpendsOnlyThem()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            server.OnSweep = s =>
            {
                Assert.Equal(new[] { A, C }, s.Spendable());
                return new
                {
                    tx_hash_list = new[] { new string('1', 64), new string('2', 64) },
                    tx_key_list = new[] { new string('3', 64), new string('4', 64) },
                    amount_list = new[] { 1UL, 2UL },
                    fee_list = new[] { 1UL, 1UL },
                    tx_metadata_list = new[] { "m1", "m2" },
                    spent_key_images_list = new[] { new { key_images = new[] { A } }, new { key_images = new[] { C.ToUpperInvariant() } } },
                };
            };

            SweepAllResult sweep = await wallet.BuildFromCoinsAsync(0, [A, C], [D],
                () => wallet.PrepareSweepAllAsync(new string('4', 95), 0, 0), MoneroWalletService.SpentBy);

            Assert.Equal(new[] { A, C }, MoneroWalletService.SpentBy(sweep));
            Assert.Equal(new[] { D }, server.FrozenNow());
            Assert.Equal(new[] { B, M }, server.Calls("freeze").Order());
        }
    }

    [Fact]
    public async Task CrashDuringBuildThawsHeldCoins()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            // The backend fails the build, and then the build throws as a crashing call would.
            server.OnTransfer = _ => throw new FakeRpcError(-1, "internal error");
            await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() =>
                wallet.BuildFromCoinsAsync(0, [A], [D], () => Prepare(wallet), MoneroWalletService.SpentBy));
            Assert.Equal(new[] { D }, server.FrozenNow());

            await Assert.ThrowsAsync<HttpRequestException>(() =>
                wallet.BuildFromCoinsAsync<TransferResult>(0, [A], [D], () => throw new HttpRequestException("connection reset"), MoneroWalletService.SpentBy));
            Assert.Equal(new[] { D }, server.FrozenNow());

            // The gate was released each time, so the user's own freeze goes through immediately.
            await wallet.SetFrozenAsync(B, frozen: true);
            Assert.Equal(new[] { B, D }, server.FrozenNow().Order());
        }
    }

    [Fact]
    public async Task LockDuringBuildStillThawsHeldCoins()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            var building = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var lockNow = new CancellationTokenSource();
            Task<TransferResult> build = wallet.BuildFromCoinsAsync<TransferResult>(0, [A], [D], async () =>
            {
                building.SetResult();
                await Task.Delay(Timeout.Infinite, lockNow.Token);
                throw new InvalidOperationException("unreachable");
            }, MoneroWalletService.SpentBy, lockNow.Token);

            await building.Task;
            Assert.Equal(new[] { B, C, D, M }, server.FrozenNow());
            await lockNow.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => build);
            Assert.Equal(new[] { D }, server.FrozenNow());
        }
    }

    [Fact]
    public async Task ReconcileThawsLeftoversButKeepsVaultFrozen()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            server.OnTransfer = s =>
            {
                s.ThawFails = true; // thaws fail for a while
                return Built([A]);
            };

            await wallet.BuildFromCoinsAsync(0, [A], [D], () => Prepare(wallet), MoneroWalletService.SpentBy);
            Assert.Equal(new[] { B, C, D, M }, server.FrozenNow());

            // The next refresh passes the coins as wallet-rpc lists them and the vault list (D alone).
            server.ThawFails = false;
            IReadOnlyList<OwnedOutput> coins = await wallet.GetCoinsAsync(0);
            Assert.Equal(3, await wallet.ThawUnlistedAsync(coins, [D]));
            Assert.Equal(new[] { D }, server.FrozenNow());
        }
    }

    [Fact]
    public async Task BuildDiscardsPaymentWithUnchosenOrUnknownCoins()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            server.OnTransfer = _ => Built([A, B]);
            InvalidOperationException other = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                wallet.BuildFromCoinsAsync(0, [A], [D], () => Prepare(wallet), MoneroWalletService.SpentBy));
            Assert.Contains("did not choose", other.Message, StringComparison.Ordinal);
            Assert.Equal(new[] { D }, server.FrozenNow());

            server.OnTransfer = _ => new { tx_hash = new string('1', 64), tx_key = new string('2', 64), fee = 1UL, tx_metadata = "m" };
            InvalidOperationException unnamed = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                wallet.BuildFromCoinsAsync(0, [A], [D], () => Prepare(wallet), MoneroWalletService.SpentBy));
            Assert.Contains("did not report which coins", unnamed.Message, StringComparison.Ordinal);
            Assert.Equal(new[] { D }, server.FrozenNow());
        }
    }

    [Fact]
    public async Task UnspendableChoiceIsRejectedBeforeFreezing()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            foreach ((string coin, string says) in new[] { (D, "frozen"), (M, "maturing"), (new string('f', 64), "no longer in this account") })
            {
                InvalidOperationException ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    wallet.BuildFromCoinsAsync(0, [A, coin], [D], () => Prepare(wallet), MoneroWalletService.SpentBy));
                Assert.Contains(says, ex.Message, StringComparison.Ordinal);
            }

            await Assert.ThrowsAsync<ArgumentException>(() => wallet.BuildFromCoinsAsync(0, [], [D], () => Prepare(wallet), MoneroWalletService.SpentBy));
            await Assert.ThrowsAsync<ArgumentException>(() => wallet.BuildFromCoinsAsync(0, ["not a key image"], [D], () => Prepare(wallet), MoneroWalletService.SpentBy));
            Assert.Empty(server.Calls("freeze"));
            Assert.Empty(server.Calls("transfer"));
        }
    }

    [Fact]
    public async Task FailedFreezeStopsBuildAndThawsHeldCoins()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            server.FreezeFailsFor = C;
            InvalidOperationException ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                wallet.BuildFromCoinsAsync(0, [A], [D], () => Prepare(wallet), MoneroWalletService.SpentBy));
            Assert.Contains("could not keep your other coins out", ex.Message, StringComparison.Ordinal);
            Assert.Empty(server.Calls("transfer"));
            Assert.Equal(new[] { D }, server.FrozenNow());
        }
    }

    [Fact]
    public async Task FreezeAndReconcileWaitForBuild()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            var building = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task<TransferResult> build = wallet.BuildFromCoinsAsync(0, [A], [D], async () =>
            {
                building.SetResult();
                await finish.Task;
                return await Prepare(wallet);
            }, MoneroWalletService.SpentBy);
            server.OnTransfer = _ => Built([A]);

            await building.Task;
            Task freeze = wallet.SetFrozenAsync(A, frozen: true);
            Task<int> reconcile = wallet.ThawUnlistedAsync(await wallet.GetCoinsAsync(0), [D]);
            await Task.Delay(100);
            Assert.False(freeze.IsCompleted);
            Assert.False(reconcile.IsCompleted); // otherwise it would thaw the coins held back for the build

            finish.SetResult();
            await build;
            await freeze;
            await reconcile;
            Assert.Equal(new[] { A, D }, server.FrozenNow().Order());
        }
    }

    [Fact]
    public void SpentByReadsReportedKeyImages()
    {
        TransferResult transfer = JsonSerializer.Deserialize<TransferResult>(
            "{\"tx_hash\":\"x\",\"fee\":1,\"spent_key_images\":{\"key_images\":[\"" + A.ToUpperInvariant() + "\",\"" + B + "\",\"" + B + "\"]}}")!;
        Assert.Equal(new[] { A, B }, MoneroWalletService.SpentBy(transfer));
        Assert.Empty(MoneroWalletService.SpentBy(JsonSerializer.Deserialize<TransferResult>("""{"tx_hash":"x","fee":1}""")!));
        Assert.Empty(MoneroWalletService.SpentBy(JsonSerializer.Deserialize<TransferResult>("""{"spent_key_images":null}""")!));

        SweepAllResult sweep = JsonSerializer.Deserialize<SweepAllResult>(
            $$"""{"tx_metadata_list":["m1","m2"],"spent_key_images_list":[{"key_images":["{{A}}"]},{"key_images":["{{C}}"]}]}""")!;
        Assert.Equal(new[] { A, C }, MoneroWalletService.SpentBy(sweep));

        // One sweep transaction without reported coins makes the coins of the whole sweep unknown.
        SweepAllResult partial = JsonSerializer.Deserialize<SweepAllResult>(
            $$"""{"tx_metadata_list":["m1","m2"],"spent_key_images_list":[{"key_images":["{{A}}"]},{"key_images":[]}]}""")!;
        Assert.Empty(MoneroWalletService.SpentBy(partial));
        Assert.Empty(MoneroWalletService.SpentBy(JsonSerializer.Deserialize<SweepAllResult>("""{"tx_metadata_list":["m1"]}""")!));
    }

    [Fact]
    public void CoinsOfMatchesKeyImagesToCoins()
    {
        OwnedOutput[] coins =
        [
            new() { KeyImage = A, SubaddrIndex = new SubaddressIndex { Minor = 1 } },
            new() { KeyImage = B, SubaddrIndex = new SubaddressIndex { Minor = 2 } },
            new() { KeyImage = string.Empty },
        ];

        IReadOnlyList<OwnedOutput> found = MoneroWalletService.CoinsOf([B, new string('9', 64), A.ToUpperInvariant()], coins);
        Assert.Equal(new[] { 2u, 1u }, found.Select(c => c.SubaddrIndex.Minor));
    }

    [Fact]
    public async Task UnexpectedThawErrorReleasesGate()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            server.OnTransfer = _ => Built([A]);
            wallet.ThawCheckForTesting = k =>
            {
                if (k == B)
                {
                    throw new System.ComponentModel.Win32Exception(5, "Access is denied."); // as Process.HasExited may throw
                }
            };

            TransferResult built = await wallet.BuildFromCoinsAsync(0, [A], [D], () => Prepare(wallet), MoneroWalletService.SpentBy);
            Assert.Equal(new[] { A }, MoneroWalletService.SpentBy(built));
            Assert.Equal(new[] { B, D }, server.FrozenNow()); // the coin that threw waits for the next refresh and the rest are thawed

            wallet.ThawCheckForTesting = null;
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await wallet.SetFrozenAsync(C, frozen: true, limit.Token); // the gate is released
            Assert.Equal(1, await wallet.ThawUnlistedAsync(await wallet.GetCoinsAsync(0), [D, C], limit.Token));
            Assert.Equal(new[] { C, D }, server.FrozenNow());
        }
    }

    [Fact]
    public async Task RefusedThawDoesNotStopOthers()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            server.OnTransfer = _ => Built([A]);
            server.ThawFailsFor = B;
            await wallet.BuildFromCoinsAsync(0, [A], [D], () => Prepare(wallet), MoneroWalletService.SpentBy);
            Assert.Equal(new[] { B, D }, server.FrozenNow());
            Assert.Equal(new[] { B, C, M }, server.Calls("thaw").Order());
        }
    }

    [Fact]
    public async Task LeftoverFrozenChoiceIsThawedAndSpent()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            // B was held back for an earlier build whose thaw was lost, so it is frozen in the backend alone.
            server.OnTransfer = s =>
            {
                s.ThawFails = true;
                return Built([A]);
            };
            await wallet.BuildFromCoinsAsync(0, [A], [D], () => Prepare(wallet), MoneroWalletService.SpentBy);
            server.ThawFails = false;
            Assert.Equal(new[] { B, C, D, M }, server.FrozenNow());

            server.OnTransfer = s =>
            {
                Assert.Equal(new[] { B }, s.Spendable());
                return Built([B]);
            };
            TransferResult built = await wallet.BuildFromCoinsAsync(0, [B], [D], () => Prepare(wallet), MoneroWalletService.SpentBy);
            Assert.Equal(new[] { B }, MoneroWalletService.SpentBy(built));
            Assert.Equal(new[] { C, D, M }, server.FrozenNow()); // the other leftovers wait for the reconcile of the next refresh

            // The vault's frozen coin and a coin frozen here are still rejected as frozen.
            await wallet.SetFrozenAsync(C, frozen: true);
            foreach (string coin in new[] { D, C })
            {
                InvalidOperationException ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    wallet.BuildFromCoinsAsync(0, [coin], [D], () => Prepare(wallet), MoneroWalletService.SpentBy));
                Assert.Contains("frozen", ex.Message, StringComparison.Ordinal);
            }

            Assert.Equal(new[] { C, D, M }, server.FrozenNow());
        }
    }

    [Fact]
    public async Task VaultListedCoinStaysFrozenAfterBuild()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            server.OnTransfer = _ => Built([A]);
            // B is on the vault list, but the backend has not frozen it yet when the build lists the coins.
            await wallet.BuildFromCoinsAsync(0, [A], [D, B], () => Prepare(wallet), MoneroWalletService.SpentBy);
            Assert.Equal(new[] { B, D }, server.FrozenNow());
            Assert.DoesNotContain(B, server.Calls("thaw"));
        }
    }

    [Fact]
    public async Task ConfirmedFrozenCoinStaysFrozenAfterBuild()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            await wallet.SetFrozenAsync(B, frozen: true);
            server.ThawDirectly(B); // no longer frozen in the backend, so the build holds it back like any other coin
            server.OnTransfer = _ => Built([A]);
            await wallet.BuildFromCoinsAsync(0, [A], [D], () => Prepare(wallet), MoneroWalletService.SpentBy);
            Assert.Equal(new[] { B, D }, server.FrozenNow());
            Assert.DoesNotContain(B, server.Calls("thaw"));
        }
    }

    [Fact]
    public async Task BuildFromOtherAccountUsesItsCoins()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        string x = new('1', 64), y = new('2', 64), z = new('3', 64);
        server.Add(x, 7_000_000_000_000, subaddress: 3, account: 1);
        server.Add(y, 6_000_000_000_000, subaddress: 0, account: 1);
        server.Add(z, 1_000_000_000_000, subaddress: 4, account: 1);
        using (server)
        using (rpc)
        await using (wallet)
        {
            server.OnSweep = s =>
            {
                Assert.Equal(new[] { x, z }, s.Spendable(account: 1));
                return new
                {
                    tx_hash_list = new[] { new string('8', 64) },
                    tx_key_list = new[] { new string('9', 64) },
                    amount_list = new[] { 1UL },
                    fee_list = new[] { 1UL },
                    tx_metadata_list = new[] { "m" },
                    spent_key_images_list = new[] { new { key_images = new[] { x, z } } },
                };
            };

            SweepAllResult sweep = await wallet.BuildFromCoinsAsync(1, [x, z], [D],
                () => wallet.PrepareSweepAllAsync(new string('4', 95), 1, 0), MoneroWalletService.SpentBy);
            Assert.Equal(new[] { x, z }, MoneroWalletService.SpentBy(sweep));
            Assert.Equal(new[] { y }, server.Calls("freeze")); // only the other coin of this account; account 0 is left alone
            Assert.Equal(new[] { D }, server.FrozenNow());

            IReadOnlyList<OwnedOutput> placed = await wallet.CoinsSpentAsync(1, MoneroWalletService.SpentBy(sweep));
            Assert.Equal(new[] { (1u, 3u), (1u, 4u) }, placed.Select(c => (c.SubaddrIndex.Major, c.SubaddrIndex.Minor)));

            // A coin of account 0 chosen for account 1 is not part of that account.
            InvalidOperationException ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                wallet.BuildFromCoinsAsync(1, [A], [D], () => Prepare(wallet), MoneroWalletService.SpentBy));
            Assert.Contains("no longer in this account", ex.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task CoinsSpentAsyncMakesOneCall()
    {
        (FakeWallet server, MoneroRpcClient rpc, MoneroWalletService wallet) = Open();
        using (server)
        using (rpc)
        await using (wallet)
        {
            var counts = new List<int>();
            foreach (string[] spent in new[] { new[] { A, B }, new[] { new string('9', 64) }, Array.Empty<string>() })
            {
                int before = server.Calls("incoming_transfers").Length;
                await wallet.CoinsSpentAsync(0, spent);
                counts.Add(server.Calls("incoming_transfers").Length - before);
            }

            Assert.Equal(new[] { 1, 1, 1 }, counts);
        }
    }

    private static object Built(string[] spent) => new
    {
        tx_hash = new string('1', 64),
        tx_key = new string('2', 64),
        amount = 1UL,
        fee = 1UL,
        tx_metadata = "metadata",
        spent_key_images = new { key_images = spent },
    };

    private sealed class FakeRpcError(int code, string message) : Exception(message)
    {
        public int Code { get; } = code;
    }

    /// <summary>Simulates a wallet-rpc that tracks frozen flags for incoming_transfers, freeze, thaw, transfer and sweep_all.</summary>
    private sealed class FakeWallet : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        private readonly object _sync = new();
        private readonly List<(string KeyImage, ulong Amount, uint Subaddress, bool Unlocked, uint Account)> _coins = new();
        private readonly HashSet<string> _frozen = new(StringComparer.Ordinal);

        public FakeWallet()
        {
            _listener.Start();
            Endpoint = new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}");
            _loop = Task.Run(AcceptLoopAsync);
        }

        public Uri Endpoint { get; }

        public Func<FakeWallet, object>? OnTransfer { get; set; }

        public Func<FakeWallet, object>? OnSweep { get; set; }

        public volatile bool ThawFails;

        public string? FreezeFailsFor { get; set; }

        public string? ThawFailsFor { get; set; }

        private ConcurrentQueue<(string Method, string KeyImage)> Log { get; } = new();

        public void Add(string keyImage, ulong amount, uint subaddress, bool frozen = false, bool unlocked = true, uint account = 0)
        {
            lock (_sync)
            {
                _coins.Add((keyImage, amount, subaddress, unlocked, account));
                if (frozen)
                {
                    _frozen.Add(keyImage);
                }
            }
        }

        /// <summary>Thaws a coin outside the program, as another tool on the same wallet might.</summary>
        public void ThawDirectly(string keyImage)
        {
            lock (_sync)
            {
                _frozen.Remove(keyImage);
            }
        }

        public string[] Calls(string method) => Log.Where(c => c.Method == method).Select(c => c.KeyImage).ToArray();

        public string[] FrozenNow()
        {
            lock (_sync)
            {
                return _frozen.Order(StringComparer.Ordinal).ToArray();
            }
        }

        /// <summary>Returns the unfrozen coins of <paramref name="account"/> in the order they were added.</summary>
        public string[] Spendable(uint account = 0)
        {
            lock (_sync)
            {
                return _coins.Where(c => c.Account == account && !_frozen.Contains(c.KeyImage)).Select(c => c.KeyImage).ToArray();
            }
        }

        private object Handle(string method, JsonElement p)
        {
            string keyImage = p.ValueKind == JsonValueKind.Object && p.TryGetProperty("key_image", out JsonElement k) ? k.GetString() ?? string.Empty : string.Empty;
            uint account = p.ValueKind == JsonValueKind.Object && p.TryGetProperty("account_index", out JsonElement a) ? a.GetUInt32() : 0;
            Log.Enqueue((method, keyImage));
            switch (method)
            {
                case "incoming_transfers":
                    lock (_sync)
                    {
                        return new
                        {
                            transfers = _coins.Where(c => c.Account == account).Select(c => new
                            {
                                amount = c.Amount,
                                spent = false,
                                frozen = _frozen.Contains(c.KeyImage),
                                unlocked = c.Unlocked,
                                key_image = c.KeyImage,
                                tx_hash = new string('7', 64),
                                block_height = 100UL,
                                subaddr_index = new { major = c.Account, minor = c.Subaddress },
                            }).ToArray(),
                        };
                    }

                case "freeze":
                    if (keyImage == FreezeFailsFor)
                    {
                        throw new FakeRpcError(-1, "freeze failed");
                    }

                    lock (_sync)
                    {
                        _frozen.Add(keyImage);
                    }

                    return new { };
                case "thaw":
                    if (ThawFails || keyImage == ThawFailsFor)
                    {
                        throw new FakeRpcError(-1, "thaw failed");
                    }

                    lock (_sync)
                    {
                        _frozen.Remove(keyImage);
                    }

                    return new { };
                case "validate_address":
                    return new { valid = true };
                case "transfer":
                    return (OnTransfer ?? throw new FakeRpcError(-4, "no transfer expected"))(this);
                case "sweep_all":
                    return (OnSweep ?? throw new FakeRpcError(-4, "no sweep expected"))(this);
                default:
                    return new { };
            }
        }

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

                _ = Task.Run(() => ServeAsync(client, _cts.Token), CancellationToken.None);
            }
        }

        private async Task ServeAsync(TcpClient client, CancellationToken ct)
        {
            try
            {
                using TcpClient owned = client;
                using NetworkStream stream = owned.GetStream();
                byte[]? body = await ReadBodyAsync(stream, ct).ConfigureAwait(false);
                if (body is null)
                {
                    return;
                }

                string id;
                object? result = null;
                object? error = null;
                using (JsonDocument req = JsonDocument.Parse(body))
                {
                    id = req.RootElement.TryGetProperty("id", out JsonElement idEl) ? idEl.GetString() ?? "1" : "1";
                    string method = req.RootElement.GetProperty("method").GetString() ?? string.Empty;
                    JsonElement p = req.RootElement.TryGetProperty("params", out JsonElement pEl) ? pEl : default;
                    try
                    {
                        result = Handle(method, p);
                    }
                    catch (FakeRpcError e)
                    {
                        error = new { code = e.Code, message = e.Message };
                    }
                    catch (Exception e) when (e is Xunit.Sdk.XunitException)
                    {
                        // An assertion failure inside a handler is returned as an error so the test sees it.
                        error = new { code = -99, message = "assertion in fake wallet: " + e.Message };
                    }
                }

                byte[] payload = error is null
                    ? JsonSerializer.SerializeToUtf8Bytes(new { jsonrpc = "2.0", id, result })
                    : JsonSerializer.SerializeToUtf8Bytes(new { jsonrpc = "2.0", id, error });
                string head = string.Create(CultureInfo.InvariantCulture,
                    $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(Encoding.ASCII.GetBytes(head), ct).ConfigureAwait(false);
                await stream.WriteAsync(payload, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
            {
                // expected during teardown
            }
        }

        private static async Task<byte[]?> ReadBodyAsync(NetworkStream stream, CancellationToken ct)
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

            string headers = Encoding.ASCII.GetString(raw.GetBuffer(), 0, headerEnd);
            int length = 0;
            foreach (string line in headers.Split("\r\n"))
            {
                if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                {
                    length = int.Parse(line["Content-Length:".Length..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture);
                }
            }

            int start = headerEnd + 4;
            while ((int)raw.Length - start < length)
            {
                int read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                raw.Write(chunk, 0, read);
            }

            byte[] all = raw.ToArray();
            return all.AsSpan(start, Math.Min(length, all.Length - start)).ToArray();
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
