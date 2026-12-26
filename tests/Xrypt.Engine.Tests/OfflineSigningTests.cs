using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Covers the files that carry offline signing and the checks the signing wallet applies to a decoded payment.
/// The chain tests run the whole exchange with the real monero-wallet-rpc.</summary>
public sealed class OfflineSigningTests
{
    private const string Alice = "42R6nnAPbJfG2gZdhhRxubZH46K7MtjGEJQpp5zfKekkSehPQWi7dppGr4efUGAhpkWDDVNjV3ufd4exvz1e9NzkVFZ4r3F";
    private const string Own = "432HY3t5iZw4j8fm6A28y55hA5Hqw55T8Jb1f3WYFh6xGCQTG6RFBjrhgtHiNEeqFaFQUgNt7vqKsY2UzauAB7m4Q4EFTLk";
    private static readonly string KeyExtra = "01" + new string('a', 64);
    private static readonly byte[] Payload = Encoding.UTF8.GetBytes("{\"outputs\":\"" + new string('c', 4000) + "\"}");

    private static PinnedSecret ViewKey(byte fill) => new(Enumerable.Repeat(fill, 32).ToArray());

    private static string File(OfflineFileKind kind = OfflineFileKind.Outputs, MoneroNetwork network = MoneroNetwork.Mainnet)
    {
        using PinnedSecret key = ViewKey(1);
        return OfflineFile.Write(kind, network, key, Payload);
    }

    private static OfflineProblem ProblemOf(string text, byte wallet = 1)
    {
        using PinnedSecret key = ViewKey(wallet);
        return Assert.Throws<OfflineSigningException>(() => OfflineFile.Read(text, OfflineFileKind.Outputs, MoneroNetwork.Mainnet, key)).Problem;
    }

    [Fact]
    public void AFileComesBackAsItWasWritten()
    {
        string file = File();
        Assert.StartsWith("xrypt-offline 1 outputs mainnet\n", file, StringComparison.Ordinal);
        using PinnedSecret key = ViewKey(1);
        foreach (string text in new[] { file, file.Replace("\n", "\r\n", StringComparison.Ordinal), file.TrimEnd() })
        {
            using PinnedSecret read = OfflineFile.Read(text, OfflineFileKind.Outputs, MoneroNetwork.Mainnet, key);
            Assert.Equal(Payload, read.ToArray());
        }
    }

    [Fact]
    public void AFileShowsNoContentAndCannotBeLinkedToAnother()
    {
        string[] one = File().Split('\n'), two = File().Split('\n');
        Assert.DoesNotContain("outputs\"", Encoding.Latin1.GetString(Convert.FromBase64String(string.Concat(one[1..]))), StringComparison.Ordinal);
        Assert.Equal(one[0], two[0]);
        Assert.NotEqual(one[1], two[1]); // the salt and the wallet mark, which differ for the same wallet
        Assert.NotEqual(one[2], two[2]);
    }

    [Fact]
    public void AFileOfAnotherKindNetworkWalletOrVersionIsRefusedByName()
    {
        Assert.Equal(OfflineProblem.WrongKind, ProblemOf(File(OfflineFileKind.SignedPayment)));
        Assert.Equal(OfflineProblem.WrongNetwork, ProblemOf(File(network: MoneroNetwork.Stagenet)));
        Assert.Equal(OfflineProblem.WrongWallet, ProblemOf(File(), wallet: 2));
        Assert.Equal(OfflineProblem.NewerVersion, ProblemOf(File().Replace("offline 1 ", "offline 2 ", StringComparison.Ordinal)));
        Assert.Equal(OfflineProblem.NotAnOfflineFile, ProblemOf("hello"));
        Assert.Equal(OfflineProblem.NotAnOfflineFile, ProblemOf(string.Empty));
        Assert.Equal(OfflineProblem.NotAnOfflineFile, ProblemOf(new string('x', 1_000_000)));
    }

    [Fact]
    public void AChangedOrCutFileIsRefused()
    {
        string file = File();
        int middle = file.Length / 2;
        Assert.Equal(OfflineProblem.Damaged, ProblemOf(file[..middle] + (file[middle] == 'A' ? 'B' : 'A') + file[(middle + 1)..]));
        Assert.Equal(OfflineProblem.Damaged, ProblemOf(file[..(middle / 4 * 4)]));
        Assert.Equal(OfflineProblem.Damaged, ProblemOf("xrypt-offline 1 outputs mainnet"));
        Assert.Equal(OfflineProblem.Damaged, ProblemOf("xrypt-offline 1 outputs mainnet\n!!!"));
        Assert.Equal(OfflineProblem.Damaged, ProblemOf("xrypt-offline 1 outputs moonnet\nAAAA"));

        // The header is authenticated, so a file relabeled for this kind or network does not open either.
        Assert.Equal(OfflineProblem.Damaged, ProblemOf(File(network: MoneroNetwork.Stagenet).Replace("stagenet", "mainnet", StringComparison.Ordinal)));
        Assert.Equal(OfflineProblem.Damaged, ProblemOf(File(OfflineFileKind.KeyImages).Replace("key-images", "outputs", StringComparison.Ordinal)));
    }

    [Fact]
    public void AnEnormousFileIsRefusedBeforeItIsRead()
    {
        string path = Path.Combine(Path.GetTempPath(), "xrypt-offline-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (FileStream big = System.IO.File.Create(path))
            {
                big.SetLength(OfflineFile.MaxFileBytes + 1L);
            }

            Assert.Equal(OfflineProblem.TooLarge, Assert.Throws<OfflineSigningException>(() => OfflineFile.ReadText(path)).Problem);
        }
        finally
        {
            System.IO.File.Delete(path);
        }

        Assert.Equal(OfflineProblem.TooLarge, ProblemOf(new string('A', OfflineFile.MaxFileBytes + 1)));
    }

    private static TransferDescription Tx(Action<TransferDescription>? change = null)
    {
        var tx = new TransferDescription
        {
            AmountIn = 1000, AmountOut = 990, Fee = 10, ChangeAmount = 690, ChangeAddress = Own, Extra = KeyExtra,
            Recipients = [new TransferDestination { Address = Alice, Amount = 300 }],
            Sources = [new TransferSource { Amount = 1000, GlobalIndex = 7 }],
        };
        change?.Invoke(tx);
        return tx;
    }

    /// <summary>Reviews <paramref name="tx"/> in a wallet whose vault has saved accounts 0 to 2.</summary>
    private static PaymentReview Assess(TransferDescription tx, SubaddressIndex? change = null, bool changeIsForeign = false, params (string Pays, ulong[] Coins)[] signed)
    {
        var memory = new SignedMemory();
        foreach ((string pays, ulong[] coins) in signed)
        {
            memory.Add(pays, coins);
        }

        return OfflineSigning.Assess(tx, tx.Recipients.Select(r => new ReviewedRecipient(r.Address, r.Amount, IsOwn: false)).ToList(),
            changeIsForeign ? null : change ?? new SubaddressIndex(), account => account <= 2 ? 1u : 0u, "aa", MoneroNetwork.Mainnet, memory);
    }

    [Fact]
    public void AnOrdinaryPaymentIsShownExactlyAndAccepted()
    {
        PaymentReview review = Assess(Tx());
        Assert.Equal(string.Empty, review.Refusal);
        Assert.Equal((300ul + 10, 10ul, 690ul), (review.Total, review.Fee, review.Change));
        Assert.Equal((Alice, 300ul), (review.Recipients.Single().Address, review.Recipients.Single().Amount));
        Assert.Equal(RepeatedPayment.None, review.Repeated);

        // Without change, Monero adds one empty output.
        Assert.Equal(string.Empty, Assess(Tx(t => { t.ChangeAmount = 0; t.ChangeAddress = ""; t.DummyOutputs = 1; t.Recipients[0].Amount = 990; })).Refusal);
    }

    [Fact]
    public void ChangeToAnotherWalletIsShownAsAPaymentAndNotSigned()
    {
        PaymentReview review = Assess(Tx(), changeIsForeign: true);
        ReviewedRecipient first = review.Recipients[0];
        Assert.True(first is { IsForeignChange: true, IsOwn: false });
        Assert.Equal((Own, 690ul), (first.Address, first.Amount));
        Assert.Equal((0ul, 1000ul), (review.Change, review.Total));
        Assert.Contains("change", review.Refusal, StringComparison.Ordinal);
    }

    [Fact]
    public void ChangeReturnsOnlyToTheMainAddressOfASavedAccount()
    {
        PaymentReview saved = Assess(Tx(), new SubaddressIndex { Major = 2 });
        Assert.Equal((string.Empty, 690ul, 2u), (saved.Refusal, saved.Change, saved.ChangeAccount));

        // The keys are of this wallet, but nobody who restores it would look there.
        foreach ((SubaddressIndex at, string said) in new[]
                 {
                     (new SubaddressIndex { Major = 3 }, "account #3, which is not saved"), (new SubaddressIndex { Major = 1200 }, "account #1200, which is not saved"),
                     (new SubaddressIndex { Major = 1, Minor = 5000 }, "does not return to an account"),
                 })
        {
            PaymentReview review = Assess(Tx(), at);
            Assert.Contains(said, review.Refusal, StringComparison.Ordinal);
            Assert.Equal((0ul, 1000ul, 0u), (review.Change, review.Total, review.ChangeAccount));
            Assert.True(review.Recipients[0] is { IsForeignChange: true, IsOwn: true, Amount: 690 });
        }
    }

    /// <summary>The backend finds every address asked about at one place, as after an import that added accounts.</summary>
    private static Backend Decoding(uint major, uint minor, int recipients = 1, uint version = 65568)
    {
        string viewKey = string.Concat(Enumerable.Repeat("01", 32));
        string to = string.Join(',', Enumerable.Repeat("{\"address\":\"" + Alice + "\",\"amount\":300}", recipients));
        ulong paid = 300ul * (ulong)recipients;
        return new Backend(method => method switch
        {
            "get_version" => "{\"version\":" + version + "}",
            "query_key" => "{\"key\":\"" + viewKey + "\"}",
            "import_outputs" => "{\"num_imported\":1}",
            "describe_transfer" => "{\"desc\":[{\"amount_in\":" + (paid + 700) + ",\"amount_out\":" + (paid + 690) + ",\"fee\":10,\"change_amount\":690,\"change_address\":\"" + Own
                                   + "\",\"extra\":\"" + KeyExtra + "\",\"recipients\":[" + to + "],\"sources\":[{\"amount\":" + (paid + 700) + ",\"global_index\":7}]}]}",
            "get_address_index" => "{\"index\":{\"major\":" + major + ",\"minor\":" + minor + "}}",
            "get_address" => "{\"address\":\"" + Own + "\",\"addresses\":[{\"address\":\"" + Alice + "\",\"address_index\":" + minor + "}]}",
            _ => throw new InvalidOperationException("asked for " + method),
        });
    }

    private static string PaymentFile()
    {
        using PinnedSecret key = ViewKey(1);
        return OfflineFile.Write(OfflineFileKind.UnsignedPayment, MoneroNetwork.Mainnet, key, Encoding.UTF8.GetBytes("{\"outputs\":\"aa\",\"set\":\"bb\"}"));
    }

    [Fact]
    public async Task AnAccountThatOnlyTheFileAddedIsNotTakenForAnOwnOne()
    {
        using var backend = Decoding(major: 1200, minor: 0);
        await using MoneroWalletService wallet = backend.Open(offline: true);
        var credentials = new WalletCredentials { SubaddressCounts = { [0] = 4, [2] = 1 } };
        PaymentReview review = await new OfflineSigning(wallet, MoneroNetwork.Mainnet, credentials.SavedAddresses).ReviewAsync(PaymentFile());
        Assert.Contains("account #1200, which is not saved", review.Refusal, StringComparison.Ordinal);

        // Without a word from the vault, only the primary address counts.
        using var second = Decoding(major: 1, minor: 0);
        await using MoneroWalletService other = second.Open(offline: true);
        Assert.NotEqual(string.Empty, (await new OfflineSigning(other, MoneroNetwork.Mainnet).ReviewAsync(PaymentFile())).Refusal);
        PaymentReview known = await new OfflineSigning(other, MoneroNetwork.Mainnet, credentials.SavedAddresses).ReviewAsync(PaymentFile());
        Assert.Equal((string.Empty, 1u), (known.Refusal, known.ChangeAccount));
    }

    [Fact]
    public async Task ARecipientIsNamedOwnOnlyAtASavedAddress()
    {
        foreach ((uint minor, bool own) in new[] { (3u, true), (4u, false) })
        {
            using var backend = Decoding(major: 0, minor);
            await using MoneroWalletService wallet = backend.Open(offline: true);
            var credentials = new WalletCredentials { SubaddressCounts = { [0] = 4 } };
            PaymentReview review = await new OfflineSigning(wallet, MoneroNetwork.Mainnet, credentials.SavedAddresses).ReviewAsync(PaymentFile());
            Assert.Equal(own, review.Recipients.Single(r => r.Address == Alice).IsOwn);
        }
    }

    [Fact]
    public async Task ASetWithTooManyRecipientsIsRefusedBeforeEachIsAskedAbout()
    {
        using var backend = Decoding(0, 0, recipients: 17);
        await using MoneroWalletService wallet = backend.Open(offline: true);
        var refused = await Assert.ThrowsAsync<OfflineSigningException>(() => new OfflineSigning(wallet, MoneroNetwork.Mainnet).ReviewAsync(PaymentFile()));
        Assert.Contains("more recipients", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("get_address_index", backend.Asked);
    }

    [Fact]
    public async Task ABackendThatDoesNotCheckSetsIsNotAskedToOpenOne()
    {
        using var backend = Decoding(0, 0, version: 65567); // RPC 1.31, Monero 0.18.5.1
        await using MoneroWalletService wallet = backend.Open(offline: true);
        var refused = await Assert.ThrowsAsync<OfflineSigningException>(() => new OfflineSigning(wallet, MoneroNetwork.Mainnet).ReviewAsync(PaymentFile()));
        Assert.Equal(OfflineProblem.NotAllowedHere, refused.Problem);
        Assert.Contains("too old", refused.Message, StringComparison.Ordinal);
        Assert.Equal(["get_version"], backend.Asked);
    }

    [Fact]
    public void SavedAddressesAreTheOnesAnOpenMakesAgain()
    {
        Assert.Equal([1u, 0u], new uint[] { 0, 1 }.Select(new WalletCredentials().SavedAddresses));
        var some = new WalletCredentials { SubaddressCounts = { [0] = 5, [3] = 2 } };
        Assert.Equal([5u, 1u, 1u, 2u, 0u], new uint[] { 0, 1, 2, 3, 4 }.Select(some.SavedAddresses));
        var most = new WalletCredentials { SubaddressCounts = { [0] = uint.MaxValue, [uint.MaxValue] = 1 } };
        Assert.Equal([10_000u, 1u, 0u, 0u], new uint[] { 0, 999, 1000, uint.MaxValue }.Select(most.SavedAddresses));
    }

    [Fact]
    public void ASetXryptWouldNotPrepareIsNotSigned()
    {
        Assert.Contains("add up", Assess(Tx(t => t.Fee = 11)).Refusal, StringComparison.Ordinal);
        Assert.Contains("add up", Assess(Tx(t => { t.Recipients[0].Amount = ulong.MaxValue; t.Fee = ulong.MaxValue; })).Refusal, StringComparison.Ordinal);
        Assert.Contains("add up", Assess(Tx(t => t.Sources.Clear())).Refusal, StringComparison.Ordinal);
        Assert.Contains("locks", Assess(Tx(t => t.UnlockTime = 3_000_000)).Refusal, StringComparison.Ordinal);
        Assert.Contains("empty outputs", Assess(Tx(t => t.DummyOutputs = 1)).Refusal, StringComparison.Ordinal);
        Assert.Contains("extra data", Assess(Tx(t => t.Extra = KeyExtra + "de0141")).Refusal, StringComparison.Ordinal);
        Assert.Contains("not valid", Assess(Tx(t => t.Recipients[0].Address = Alice[..^1] + "E")).Refusal, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ARefusedSetIsNeverHandedToTheBackend()
    {
        using var backend = new Backend(method => throw new InvalidOperationException("asked for " + method));
        await using MoneroWalletService wallet = backend.Open(offline: true);
        await Assert.ThrowsAsync<OfflineSigningException>(() => new OfflineSigning(wallet, MoneroNetwork.Mainnet).SignAsync(Assess(Tx(t => t.UnlockTime = 5))));
        Assert.Empty(backend.Asked);
    }

    [Fact]
    public void APaymentSignedBeforeIsNoticed()
    {
        string same = $"{Alice} 300";
        Assert.Equal(RepeatedPayment.SameCoins, Assess(Tx(), signed: (same, [7])).Repeated);
        Assert.Equal(RepeatedPayment.PaysAgain, Assess(Tx(), signed: (same, [8])).Repeated);
        Assert.Equal(RepeatedPayment.None, Assess(Tx(), signed: ($"{Alice} 301", [8])).Repeated);

        // It cannot arrive together with the one that shares its coin, but it can with the one that pays the same.
        Assert.Equal(RepeatedPayment.PaysAgain, Assess(Tx(), signed: [("another 5", [7]), (same, [8])]).Repeated);
        Assert.Equal(RepeatedPayment.SameCoins, Assess(Tx(), signed: [("another 5", [7]), (same, [6, 7])]).Repeated);
    }

    [Theory]
    [InlineData("", true)]
    [InlineData("KEY", true)]
    [InlineData("KEY0209010000000000000000", true)] // encrypted payment ID, also the empty one Monero adds
    [InlineData("KEY0401KEYS", true)] // one key per output
    [InlineData("KEY02090100000000000000000209010000000000000000", false)]
    [InlineData("KEY022100ID", false)] // plain payment ID, public on the chain even when it is empty
    [InlineData("KEY02020101", false)]
    [InlineData("KEY03210000", false)] // merge mining tag
    [InlineData("KEY00", false)]
    [InlineData("01aabb", false)]
    [InlineData("zz", false)]
    public void ExtraDataOtherThanKeysAndAPaymentIdIsNoticed(string extra, bool known) =>
        Assert.Equal(known, OfflineSigning.HasOnlyKnownExtra(extra
            .Replace("KEYS", new string('b', 64), StringComparison.Ordinal)
            .Replace("ID", new string('0', 64), StringComparison.Ordinal)
            .Replace("KEY", KeyExtra, StringComparison.Ordinal)));

    [Fact]
    public async Task APaymentIsNotPreparedWhileACoinHasNoKeyImage()
    {
        foreach (string image in new[] { "", "01" + new string('0', 62) })
        {
            using var backend = new Backend(method => method == "incoming_transfers"
                ? "{\"transfers\":[{\"amount\":5,\"unlocked\":true,\"key_image\":\"" + new string('a', 64) + "\"},{\"amount\":5,\"unlocked\":true,\"key_image\":\"" + image + "\"}]}"
                : "{}");
            await using MoneroWalletService wallet = backend.Open(offline: false);
            var refused = await Assert.ThrowsAsync<OfflineSigningException>(() =>
                new OfflineSigning(wallet, MoneroNetwork.Mainnet).PrepareAsync([(Alice, 1m)], 0, 0));
            Assert.Equal(OfflineProblem.KeyImagesMissing, refused.Problem);
            Assert.DoesNotContain("transfer", backend.Asked);
        }
    }

    [Fact]
    public async Task KeyImagesNeverReachANodeThatIsNotTheUsersOwn()
    {
        string viewKey = string.Concat(Enumerable.Repeat("01", 32));
        string images = JsonSerializer.Serialize(new { images = new[] { new { key_image = new string('a', 64), signature = new string('b', 128) } } });
        using PinnedSecret key = ViewKey(1);
        string file = OfflineFile.Write(OfflineFileKind.KeyImages, MoneroNetwork.Mainnet, key, Encoding.UTF8.GetBytes(images));
        using var backend = new Backend(method => method == "query_key" ? "{\"key\":\"" + viewKey + "\"}" : "{\"spent\":0,\"unspent\":0}");
        await using MoneroWalletService wallet = backend.Open(offline: false);
        var refused = await Assert.ThrowsAsync<OfflineSigningException>(() => new OfflineSigning(wallet, MoneroNetwork.Mainnet).ImportKeyImagesAsync(file));
        Assert.Equal(OfflineProblem.NotAllowedHere, refused.Problem);
        Assert.Equal(["query_key", "get_version"], backend.Asked);
    }

    [Fact]
    public async Task ASignedFileWithImpossibleContentIsRefused()
    {
        string viewKey = string.Concat(Enumerable.Repeat("01", 32));
        string id = new('a', 64);
        using var backend = new Backend(_ => "{\"key\":\"" + viewKey + "\"}");
        await using MoneroWalletService wallet = backend.Open(offline: false);
        var signing = new OfflineSigning(wallet, MoneroNetwork.Mainnet);

        string Signed(string to, ulong amount, ulong fee = 5, string set = "aabb", string? txid = null)
        {
            using PinnedSecret key = ViewKey(1);
            string json = JsonSerializer.Serialize(new { set, txid = txid ?? id, tx_key = id, fee, recipients = new[] { new SentDestination { Address = to, Amount = amount } } });
            return OfflineFile.Write(OfflineFileKind.SignedPayment, MoneroNetwork.Mainnet, key, Encoding.UTF8.GetBytes(json));
        }

        SignedPayment good = await signing.ReadSignedAsync(Signed(Alice, 7));
        Assert.Equal((id, 5ul, Alice, 7ul), (good.TxId, good.Fee, good.Recipients[0].Address, good.Recipients[0].Amount));
        foreach (string file in new[]
                 {
                     Signed(Alice, ulong.MaxValue), // more than there is, once the fee is added
                     Signed(Alice[..^1] + (Alice[^1] == '1' ? '2' : '1'), 7), Signed(Alice, 7, set: "not hex"), Signed(Alice, 7, txid: "short"),
                 })
        {
            Assert.Equal(OfflineProblem.Damaged, (await Assert.ThrowsAsync<OfflineSigningException>(() => signing.ReadSignedAsync(file))).Problem);
        }
    }

    [Fact]
    public async Task ABackendErrorIsNeverRepeated()
    {
        string secret = new('d', 64);
        using var backend = new Backend(_ => throw new BackendError("Signature check failed: key image " + secret));
        await using MoneroWalletService wallet = backend.Open(offline: true);
        var refused = await Assert.ThrowsAsync<OfflineSigningException>(() => new OfflineSigning(wallet, MoneroNetwork.Mainnet).ExportKeyImagesAsync());
        Assert.DoesNotContain(secret, refused.ToString(), StringComparison.Ordinal);
        refused = await Assert.ThrowsAsync<OfflineSigningException>(() => new OfflineSigning(wallet, MoneroNetwork.Mainnet).BroadcastAsync(
            new SignedPayment { TxId = secret, TxKey = secret, Fee = 1, Recipients = [], SignedSet = "aa" }));
        Assert.Equal(OfflineProblem.Refused, refused.Problem);
        Assert.DoesNotContain(secret, refused.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AWalletWithANodeSignsNothing()
    {
        using var backend = new Backend(_ => "{}");
        await using MoneroWalletService wallet = backend.Open(offline: false);
        var signing = new OfflineSigning(wallet, MoneroNetwork.Mainnet);
        foreach (Func<Task> step in new Func<Task>[]
                 {
                     () => signing.ImportOutputsAsync(File()), () => signing.ExportKeyImagesAsync(),
                     () => signing.ReviewAsync(File(OfflineFileKind.UnsignedPayment)), () => signing.SignAsync(Assess(Tx())),
                 })
        {
            Assert.Equal(OfflineProblem.NotAllowedHere, (await Assert.ThrowsAsync<OfflineSigningException>(step)).Problem);
        }

        Assert.Empty(backend.Asked);
    }

    [Fact]
    public async Task AnOfflineWalletTakesNoNode()
    {
        using var backend = new Backend(_ => "{}");
        await using MoneroWalletService wallet = backend.Open(offline: true);
        await Assert.ThrowsAsync<InvalidOperationException>(() => wallet.SetDaemonAsync("http://127.0.0.1:18081"));
        Assert.Empty(backend.Asked);
        Assert.Equal("offline=1\n", Encoding.ASCII.GetString(MoneroProcessManager.ConfigFileLines(["--offline"])));
    }

    [Fact]
    public void KeyImagesAndSetsAreBlankedInLogText()
    {
        const string secret = "5ec4e7";
        foreach (string body in new[]
                 {
                     "{\"result\":{\"signed_key_images\":[{\"key_image\":\"5ec4e7\",\"signature\":\"5ec4e7\"}]}}",
                     "{\"result\":{\"outputs_data_hex\":\"5ec4e7\"}}", "{\"params\":{\"tx_data_hex\":\"5ec4e7\"}}",
                     "{\"result\":{\"signed_txset\":\"5ec4e7\",\"unsigned_txset\":\"5ec4e7\",\"tx_key_list\":[\"5ec4e7\"]}}",
                     "{\"result\":{\"spent_key_images\":{\"key_images\":[\"5ec4e7\"]}}}", "{\"x\":{\"key_images\":[\"5ec4e7\"]}}",
                     "{\"transfers\":[{\"key_image\":\"5ec4e7\"}]}",
                 })
        {
            Assert.DoesNotContain(secret, LogScrubber.Redact(body), StringComparison.Ordinal);
        }
    }

    private sealed class BackendError(string message) : Exception(message);

    /// <summary>Answers JSON-RPC calls by method name and notes which were asked.</summary>
    private sealed class Backend : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly Func<string, string> _answer;
        private MoneroRpcClient? _rpc;

        public Backend(Func<string, string> answer)
        {
            _answer = answer;
            _listener.Start();
            _ = Task.Run(AcceptAsync);
        }

        public System.Collections.Concurrent.ConcurrentQueue<string> Asked { get; } = new();

        public MoneroWalletService Open(bool offline)
        {
            _rpc = new MoneroRpcClient(new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}"));
            var wallet = new MoneroWalletService("unused", new WalletRpcOptions { Offline = offline });
            wallet.AttachRpcForTesting(_rpc);
            return wallet;
        }

        private async Task AcceptAsync()
        {
            try
            {
                while (true)
                {
                    TcpClient client = await _listener.AcceptTcpClientAsync(_cts.Token);
                    _ = Task.Run(() => ServeAsync(client));
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // the test is over
            }
        }

        private async Task ServeAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    NetworkStream stream = client.GetStream();
                    var received = new List<byte>();
                    byte[] buffer = new byte[16 * 1024];
                    while (true)
                    {
                        int read = await stream.ReadAsync(buffer, _cts.Token);
                        if (read == 0)
                        {
                            return;
                        }

                        received.AddRange(buffer.AsSpan(0, read));
                        string text = Encoding.Latin1.GetString(received.ToArray());
                        int body = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                        if (body < 0)
                        {
                            continue;
                        }

                        string length = text[..body].Split("\r\n").First(h => h.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
                        if (text.Length < body + 4 + int.Parse(length["Content-Length:".Length..], System.Globalization.CultureInfo.InvariantCulture))
                        {
                            continue;
                        }

                        received.Clear();
                        string method = JsonDocument.Parse(text[(body + 4)..]).RootElement.GetProperty("method").GetString()!;
                        Asked.Enqueue(method);
                        string reply;
                        try
                        {
                            reply = "\"result\":" + _answer(method);
                        }
                        catch (BackendError ex)
                        {
                            reply = "\"error\":{\"code\":-1,\"message\":\"" + ex.Message + "\"}";
                        }

                        byte[] json = Encoding.UTF8.GetBytes("{\"id\":\"1\",\"jsonrpc\":\"2.0\"," + reply + "}");
                        await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {json.Length}\r\n\r\n"), _cts.Token);
                        await stream.WriteAsync(json, _cts.Token);
                    }
                }
                catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException or IOException)
                {
                    // the test is over
                }
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            _listener.Stop();
            _rpc?.Dispose();
        }
    }
}
