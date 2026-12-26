using System.Text.Json;
using System.Text.Json.Serialization;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.Engine.Rpc;

/// <summary>Counts what an import of key images found, in XMR.</summary>
public sealed record KeyImageImport(int Count, decimal Unspent, decimal Spent);

/// <summary>Holds a payment a watch-only wallet prepared, as the text of the file to sign and the figures wallet-rpc gave.</summary>
public sealed record UnsignedPayment(string FileText, ulong Amount, ulong Fee);

/// <summary>Describes one output of a payment under review, decoded by the signing wallet.</summary>
/// <param name="IsOwn">Whether the address is one the vault has saved for this wallet. With <paramref name="IsForeignChange"/>
/// it says that the keys are of this wallet, but the account is not saved.</param>
public sealed record ReviewedRecipient(string Address, ulong Amount, bool IsOwn, bool IsForeignChange = false);

/// <summary>Says how a payment under review relates to those already signed in this session.</summary>
public enum RepeatedPayment
{
    None,

    /// <summary>It spends a coin of a payment signed before, so the network takes only one of them.</summary>
    SameCoins,

    /// <summary>It pays the same recipients the same amounts from other coins, so the network can take both.</summary>
    PaysAgain,
}

/// <summary>
/// Holds a payment set as the signing wallet decoded it. Nothing in it was taken from what the other computer says about
/// the payment. <see cref="Refusal"/> is not empty when Xrypt does not sign the set, and says why.
/// </summary>
public sealed class PaymentReview
{
    public required IReadOnlyList<ReviewedRecipient> Recipients { get; init; }
    public required ulong Fee { get; init; }

    /// <summary>Gets the change, which returns to an account the vault has saved. Change to any other address is listed in
    /// <see cref="Recipients"/> instead.</summary>
    public required ulong Change { get; init; }

    /// <summary>Gets the account the change returns to.</summary>
    public uint ChangeAccount { get; init; }

    /// <summary>Gets everything that leaves with this payment: the recipients and the fee.</summary>
    public required ulong Total { get; init; }

    public required ulong UnlockTime { get; init; }
    public required string PaymentId { get; init; }

    /// <summary>Gets how many empty outputs the set has beyond the one Monero adds when there is no change.</summary>
    public required uint ExtraDummyOutputs { get; init; }

    public required RepeatedPayment Repeated { get; init; }
    public required string Refusal { get; init; }

    /// <summary>Gets the decoded set, the one that is signed.</summary>
    internal string UnsignedSet { get; init; } = string.Empty;

    internal IReadOnlyList<ulong> Coins { get; init; } = [];
}

/// <summary>Remembers the payments signed since the unlock, to notice one that is asked for again. Its owner keeps it across a
/// restart of the backend. Nothing of it is stored.</summary>
public sealed class SignedMemory
{
    private readonly List<(string Pays, HashSet<ulong> Coins)> _payments = [];

    internal void Add(string pays, IEnumerable<ulong> coins) => _payments.Add((pays, [.. coins]));

    /// <summary>Compares a payment with those signed before. The network takes both only when they share no coin, so that is
    /// said first, even when the payment also shares a coin with a third one.</summary>
    internal RepeatedPayment Compare(string pays, IReadOnlyList<ulong> coins) =>
        _payments.Any(p => p.Pays == pays && !p.Coins.Overlaps(coins)) ? RepeatedPayment.PaysAgain
        : _payments.Any(p => p.Coins.Overlaps(coins)) ? RepeatedPayment.SameCoins
        : RepeatedPayment.None;
}

/// <summary>Holds a signed payment for the watch-only wallet to broadcast, with what the signing wallet says it pays.</summary>
public sealed class SignedPayment
{
    public required string TxId { get; init; }
    public required string TxKey { get; init; }
    public required ulong Fee { get; init; }
    public required IReadOnlyList<SentDestination> Recipients { get; init; }
    internal string SignedSet { get; init; } = string.Empty;
}

/// <summary>
/// Runs the steps of offline signing on an open wallet: a watch-only wallet with a node exports its coins, takes key
/// images, prepares a payment and broadcasts it once signed; the full wallet on a computer without a connection exports
/// key images, reviews the payment and signs it. Every file is <see cref="OfflineFile"/> text.
/// <para>
/// The signing side assumes that the other computer may be controlled by an attacker who holds the view key. It shows
/// what wallet-rpc decodes from the outputs the set really creates and checks the change address, the sums, the unlock
/// time and the extra data itself. It relies on wallet-rpc for the rest of the set, so it signs only with a release that
/// checks a whole set (<see cref="FirstRpcThatChecksSets"/>).
/// </para>
/// </summary>
public sealed class OfflineSigning
{
    /// <summary>The key image wallet-rpc reports for a coin whose key image is unknown.</summary>
    private static readonly string PlaceholderKeyImage = "01" + new string('0', 62);

    /// <summary>The version of the RPC (1.32) since Monero 0.18.5.3, the first release that checks the inputs, outputs and
    /// change of an unsigned set before it signs (src/wallet/pending_tx_validation.cpp).</summary>
    private const uint FirstRpcThatChecksSets = (1u << 16) | 32;

    private const string ReviewAgain = "and review the payment again.";

    /// <summary>The most outputs the network allows in a transaction (BULLETPROOF_MAX_OUTPUTS).</summary>
    private const int MaxOutputs = 16;

    private readonly MoneroWalletService _wallet;
    private readonly MoneroNetwork _network;
    private readonly Func<uint, uint> _savedAddresses;
    private readonly SignedMemory _signed;

    /// <summary>Gets what this signer goes by (for the checks).</summary>
    internal (Func<uint, uint> SavedAddresses, SignedMemory Memory) GoesByForCheck => (_savedAddresses, _signed);

    /// <param name="savedAddresses">Returns how many addresses of an account the vault has saved, 0 for an account it does not
    /// know (<see cref="WalletCredentials.SavedAddresses"/>). Without it, only the primary address counts. The accounts
    /// wallet-rpc lists are not asked, because a file from the other computer can add to them.</param>
    /// <param name="memory">The payments signed before, when the backend was restarted since.</param>
    public OfflineSigning(MoneroWalletService wallet, MoneroNetwork network, Func<uint, uint>? savedAddresses = null, SignedMemory? memory = null)
    {
        ArgumentNullException.ThrowIfNull(wallet);
        _wallet = wallet;
        _network = network;
        _savedAddresses = savedAddresses ?? (account => account == 0 ? 1u : 0u);
        _signed = memory ?? new SignedMemory();
    }

    /// <summary>Returns the file with every coin this wallet received. Nothing is asked of the node.</summary>
    public async Task<string> ExportOutputsAsync(CancellationToken ct = default)
    {
        string outputs = await ExportedOutputsAsync(ct).ConfigureAwait(false);
        return await WriteAsync(OfflineFileKind.Outputs, new OutputsPayload { Outputs = outputs }, ct).ConfigureAwait(false);
    }

    /// <summary>Loads the coins from a file made by <see cref="ExportOutputsAsync"/> into the signing wallet and returns
    /// how many it now knows.</summary>
    public async Task<int> ImportOutputsAsync(string file, CancellationToken ct = default)
    {
        RequireOffline();
        OutputsPayload payload = await ReadAsync<OutputsPayload>(file, OfflineFileKind.Outputs, ct).ConfigureAwait(false);
        return await LoadOutputsAsync(payload.Outputs, ct).ConfigureAwait(false);
    }

    /// <summary>Returns the file with the key images of every coin loaded before.</summary>
    public async Task<string> ExportKeyImagesAsync(CancellationToken ct = default)
    {
        RequireOffline();
        ExportKeyImagesResult result = await CallAsync(rpc => rpc.ExportKeyImagesAsync(ct),
            "The key images could not be made. Import the outputs file again.").ConfigureAwait(false);
        if (result.Images.Count == 0)
        {
            throw new OfflineSigningException(OfflineProblem.Refused, "There are no coins to make key images for. Import the outputs file first.");
        }

        if (result.Offset != 0 || !result.Images.All(IsKeyImage))
        {
            throw new OfflineSigningException(OfflineProblem.Refused, "The wallet backend returned incomplete key images.");
        }

        return await WriteAsync(OfflineFileKind.KeyImages, new KeyImagesPayload { Images = result.Images }, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Loads key images into the watch-only wallet, which then sees what was spent. Wallet-rpc sends all of them to the
    /// node in one request, so the node could recognize each later spend. As for
    /// <see cref="MoneroWalletService.RescanSpentAsync"/>, it runs only with monerod on this computer under the user's own
    /// account.
    /// </summary>
    public async Task<KeyImageImport> ImportKeyImagesAsync(string file, CancellationToken ct = default)
    {
        KeyImagesPayload payload = await ReadAsync<KeyImagesPayload>(file, OfflineFileKind.KeyImages, ct).ConfigureAwait(false);
        if (payload.Images.Count == 0 || !payload.Images.All(IsKeyImage))
        {
            throw OfflineFile.Damaged();
        }

        if (!_wallet.NodeIsOwnMonerod)
        {
            throw new OfflineSigningException(OfflineProblem.NotAllowedHere,
                "Importing key images sends all of them to the node, so it runs only with monerod on this computer, run by your own account.");
        }

        ImportKeyImagesResult result = await CallAsync(rpc => rpc.ImportKeyImagesAsync(payload.Images, ct),
            "The key images were refused. Wait until the wallet is synced, or export the outputs again and make new key images.").ConfigureAwait(false);
        return new KeyImageImport(payload.Images.Count, MoneroRpcClient.AtomicToXmr(result.Unspent), MoneroRpcClient.AtomicToXmr(result.Spent));
    }

    /// <summary>
    /// Prepares a payment from <paramref name="account"/> for the signing wallet and broadcasts nothing. Wallet-rpc would
    /// build it without key images too, treating every coin as unspent, so this refuses while a coin it could pick has
    /// none. The refresh is paused, so no coin arrives between that check and the choice.
    /// </summary>
    public Task<UnsignedPayment> PrepareAsync(IReadOnlyList<(string address, decimal xmr)> destinations, uint account, uint priority, CancellationToken ct = default) =>
        _wallet.WithRefreshPausedAsync(async () =>
        {
            IncomingTransfersResult unspent = await _wallet.TrustedRpc.GetUnspentOutputsAsync(account, ct).ConfigureAwait(false);
            if (unspent.Transfers.Any(c => c.Unlocked && !c.Frozen && !HasKeyImage(c)))
            {
                throw new OfflineSigningException(OfflineProblem.KeyImagesMissing,
                    "This wallet does not know yet which of its coins are spent. Import key images first, then prepare the payment. " +
                    "The import needs your own monerod on this computer.");
            }

            TransferResult prepared = await _wallet.PrepareUnsignedAsync(destinations, account, priority, ct).ConfigureAwait(false);
            string file = await WriteAsync(OfflineFileKind.UnsignedPayment, new UnsignedPayload
            {
                Outputs = await ExportedOutputsAsync(ct).ConfigureAwait(false),
                Set = prepared.UnsignedTxSet,
            }, ct).ConfigureAwait(false);
            return new UnsignedPayment(file, prepared.Amount, prepared.Fee);
        }, ct);

    /// <summary>Loads the coins that come with a payment and decodes the payment for the user to review. Signs nothing.</summary>
    public async Task<PaymentReview> ReviewAsync(string file, CancellationToken ct = default)
    {
        RequireOffline();
        GetVersionResult backend = await CallAsync(rpc => rpc.CallAsync<GetVersionResult>("get_version", null, ct), "The wallet backend did not name its version.").ConfigureAwait(false);
        if (backend.Version < FirstRpcThatChecksSets)
        {
            throw new OfflineSigningException(OfflineProblem.NotAllowedHere,
                "This monero-wallet-rpc is too old to sign a payment from another computer. Copy release 0.18.5.3 or later to this computer and choose it in Settings, Backend.");
        }

        UnsignedPayload payload = await ReadAsync<UnsignedPayload>(file, OfflineFileKind.UnsignedPayment, ct).ConfigureAwait(false);
        await LoadOutputsAsync(payload.Outputs, ct).ConfigureAwait(false);
        DescribeTransferResult decoded = await CallAsync(rpc => rpc.DescribeTransferAsync(payload.Set, ct),
            "The payment in this file could not be decoded. Prepare it again on the other computer.").ConfigureAwait(false);
        if (decoded.Transactions.Count != 1)
        {
            throw new OfflineSigningException(OfflineProblem.Refused,
                $"This file holds {decoded.Transactions.Count} transactions, and Xrypt puts one in a file. Nothing was signed.");
        }

        TransferDescription tx = decoded.Transactions[0];
        if (tx.Recipients.Count > MaxOutputs)
        {
            throw new OfflineSigningException(OfflineProblem.Refused, "This payment has more recipients than a Monero transaction can have. Nothing was signed.");
        }

        SubaddressIndex? change = tx.ChangeAmount == 0 ? null : await OwnIndexAsync(tx.ChangeAddress, ct).ConfigureAwait(false);
        var recipients = new List<ReviewedRecipient>();
        foreach (TransferDestination to in tx.Recipients)
        {
            SubaddressIndex? at = await OwnIndexAsync(to.Address, ct).ConfigureAwait(false);
            recipients.Add(new ReviewedRecipient(to.Address, to.Amount, IsOwn: at is not null && at.Minor < _savedAddresses(at.Major)));
        }

        return Assess(tx, recipients, change, _savedAddresses, payload.Set, _network, _signed);
    }

    /// <summary>
    /// Turns the decoded transaction into the review and applies the checks that refuse a set. <paramref name="changeAt"/> is
    /// where wallet-rpc finds the change address in this wallet, null when it does not. That alone proves little: coins made
    /// up with the view key add accounts to wallet-rpc at the import, and change sent to account 1,200 would be lost to
    /// anyone who restores the seed. Monero sends change to the main address of the account that pays, so only that address
    /// of an account the vault has saved is accepted.
    /// </summary>
    internal static PaymentReview Assess(TransferDescription tx, List<ReviewedRecipient> recipients, SubaddressIndex? changeAt,
        Func<uint, uint> savedAddresses, string set, MoneroNetwork network, SignedMemory memory)
    {
        string refusal = string.Empty;
        bool changeIsOwn = tx.ChangeAmount == 0 || (changeAt is { Minor: 0 } && savedAddresses(changeAt.Major) > 0);
        if (!changeIsOwn)
        {
            recipients.Insert(0, new ReviewedRecipient(tx.ChangeAddress, tx.ChangeAmount, IsOwn: changeAt is not null, IsForeignChange: true));
            refusal = changeAt is { Minor: 0 }
                ? $"The change of this payment goes to account #{changeAt.Major}, which is not saved in this vault, so Xrypt does not sign it. " +
                  "If you made that account on the other computer, make the same accounts here (Manage wallet, Accounts) " + ReviewAgain
                : "The change of this payment does not return to an account of this wallet, so Xrypt does not sign it.";
        }

        UInt128 paid = 0;
        foreach (ReviewedRecipient to in recipients)
        {
            paid += to.Amount;
        }

        ulong change = changeIsOwn ? tx.ChangeAmount : 0;
        IReadOnlyList<ulong> coins = tx.Sources.Select(s => s.GlobalIndex).ToList();
        uint expectedDummies = tx.ChangeAmount == 0 && recipients.Count == 1 ? 1u : 0u;
        uint extraDummies = tx.DummyOutputs > expectedDummies ? tx.DummyOutputs - expectedDummies : 0;

        // The most serious reason is the one shown.
        if (recipients.Count == 0 || paid + change + tx.Fee != tx.AmountIn || paid + tx.Fee > ulong.MaxValue || tx.Sources.Count == 0)
        {
            refusal = "The amounts in this payment do not add up, so Xrypt does not sign it.";
        }
        else if (refusal.Length > 0)
        {
            // foreign change, set above
        }
        else if (recipients.Any(r => MoneroAddress.ChecksumProblem(r.Address, network) is not null))
        {
            refusal = "An address in this payment is not valid on this network, so Xrypt does not sign it.";
        }
        else if (tx.UnlockTime != 0)
        {
            refusal = "This payment locks the money until later, so Xrypt does not sign it.";
        }
        else if (extraDummies > 0)
        {
            refusal = "This payment has empty outputs that Xrypt did not put there, so Xrypt does not sign it.";
        }
        else if (!HasOnlyKnownExtra(tx.Extra))
        {
            refusal = "This payment carries extra data that would be public on the chain, so Xrypt does not sign it.";
        }

        if (refusal.Length > 0 && !refusal.EndsWith(ReviewAgain, StringComparison.Ordinal))
        {
            refusal += " Prepare the payment again on the other computer. If it is refused again, do not trust that computer.";
        }

        return new PaymentReview
        {
            Recipients = recipients,
            Fee = tx.Fee,
            Change = change,
            ChangeAccount = changeIsOwn && changeAt is not null ? changeAt.Major : 0,
            Total = paid + tx.Fee > ulong.MaxValue ? ulong.MaxValue : (ulong)paid + tx.Fee,
            UnlockTime = tx.UnlockTime,
            PaymentId = tx.PaymentId,
            ExtraDummyOutputs = extraDummies,
            Repeated = memory.Compare(PaysKeyOf(recipients), coins),
            Refusal = refusal,
            UnsignedSet = set,
            Coins = coins,
        };
    }

    private static string PaysKeyOf(IEnumerable<ReviewedRecipient> recipients) =>
        string.Join('|', recipients.Select(r => $"{r.Address} {r.Amount}").Order(StringComparer.Ordinal));

    /// <summary>Signs a reviewed payment and returns the file for the watch-only wallet. The set signed is the one that was
    /// decoded, held in memory since.</summary>
    public async Task<string> SignAsync(PaymentReview review, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(review);
        RequireOffline();
        if (review.Refusal.Length > 0)
        {
            throw new OfflineSigningException(OfflineProblem.Refused, review.Refusal);
        }

        SignTransferResult signed = await CallAsync(rpc => rpc.SignTransferAsync(review.UnsignedSet, ct),
            "The payment could not be signed. Prepare it again on the other computer.").ConfigureAwait(false);
        if (signed.TxHashList.Count != 1 || signed.TxKeyList.Count != 1 || !SentPayment.IsTxId(signed.TxHashList[0])
            || !SentPayment.IsTxKey(signed.TxKeyList[0]) || !IsHex(signed.SignedTxSet))
        {
            throw new OfflineSigningException(OfflineProblem.Refused, "The wallet backend returned an incomplete signed payment.");
        }

        string file = await WriteAsync(OfflineFileKind.SignedPayment, new SignedPayload
        {
            Set = signed.SignedTxSet,
            TxId = signed.TxHashList[0],
            TxKey = signed.TxKeyList[0],
            Fee = review.Fee,
            Recipients = review.Recipients.Select(r => new SentDestination { Address = r.Address, Amount = r.Amount }).ToList(),
        }, ct).ConfigureAwait(false);
        _signed.Add(PaysKeyOf(review.Recipients), review.Coins);
        return file;
    }

    /// <summary>Reads a signed payment for the user to confirm. Broadcasts nothing.</summary>
    public async Task<SignedPayment> ReadSignedAsync(string file, CancellationToken ct = default)
    {
        SignedPayload payload = await ReadAsync<SignedPayload>(file, OfflineFileKind.SignedPayment, ct).ConfigureAwait(false);
        List<SentDestination> to = SentPayment.CleanDestinations(payload.Recipients);
        if (!SentPayment.IsTxId(payload.TxId) || !SentPayment.IsTxKey(payload.TxKey) || !IsHex(payload.Set)
            || to.Count == 0 || to.Count != payload.Recipients.Count || to.Any(d => MoneroAddress.ChecksumProblem(d.Address, _network) is not null)
            || to.Aggregate((UInt128)payload.Fee, (sum, d) => sum + d.Amount) > ulong.MaxValue)
        {
            throw OfflineFile.Damaged();
        }

        return new SignedPayment { TxId = payload.TxId.ToLowerInvariant(), TxKey = payload.TxKey, Fee = payload.Fee, Recipients = to, SignedSet = payload.Set };
    }

    /// <summary>
    /// Broadcasts a signed payment and returns the txid wallet-rpc names. The caller records the payment first, as for any
    /// send. After an unknown outcome the same payment can be broadcast again, because it spends the same coins.
    /// </summary>
    /// <exception cref="OfflineSigningException">With <see cref="OfflineProblem.Damaged"/> nothing was sent. With
    /// <see cref="OfflineProblem.Refused"/> the node did not confirm it, and it may still have arrived.</exception>
    public async Task<string> BroadcastAsync(SignedPayment payment, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(payment);
        SubmitTransferResult result;
        try
        {
            result = await _wallet.WhileOpenAsync(() => _wallet.TrustedRpc.SubmitTransferAsync(payment.SignedSet, ct), ct).ConfigureAwait(false);
        }
        catch (MoneroRpcClient.MoneroRpcException ex) when (ex.Code is BadHex or BadSignedSet)
        {
            throw OfflineFile.Damaged();
        }
        catch (MoneroRpcClient.MoneroRpcException)
        {
            throw new OfflineSigningException(OfflineProblem.Refused, "The node did not confirm the payment.");
        }

        return result.TxHashList is [{ } txId] && SentPayment.IsTxId(txId)
            ? txId.ToLowerInvariant()
            : throw new OfflineSigningException(OfflineProblem.Refused, "The node did not confirm the payment.");
    }

    // wallet_rpc_server_error_codes.h
    private const int BadHex = -26;
    private const int BadSignedSet = -40;

    /// <summary>
    /// Returns where wallet-rpc finds <paramref name="address"/> in this wallet, or null. get_address_index matches the public
    /// spend key alone, so an address with this wallet's spend key and another view key would pass, and money sent there would
    /// not be found again. The address at the index it names is therefore compared in full.
    /// </summary>
    private async Task<SubaddressIndex?> OwnIndexAsync(string address, CancellationToken ct)
    {
        try
        {
            SubaddressIndex at = (await _wallet.TrustedRpc.GetAddressIndexAsync(address, ct).ConfigureAwait(false)).Index;
            GetAddressResult account = await _wallet.TrustedRpc.GetAddressAsync(at.Major, ct).ConfigureAwait(false);
            bool same = at.Minor == 0
                ? account.Address == address
                : account.Addresses.Any(a => a.AddressIndex == at.Minor && a.Address == address);
            return same ? at : null;
        }
        catch (MoneroRpcClient.MoneroRpcException)
        {
            return null; // not an address of this wallet, or of an account it does not have
        }
    }

    /// <summary>
    /// Returns whether a transaction's extra field holds only what Monero's own wallets put there: transaction keys and one
    /// encrypted payment ID, which is shown. Anything else would be published with the payment and could mark it, the
    /// plain payment ID of old wallets included.
    /// </summary>
    internal static bool HasOnlyKnownExtra(string hex)
    {
        byte[] extra;
        try
        {
            extra = Convert.FromHexString(hex);
        }
        catch (FormatException)
        {
            return false;
        }

        int at = 0, nonces = 0;
        while (at < extra.Length)
        {
            switch (extra[at++])
            {
                case 0x01: // transaction public key
                    at += 32;
                    break;
                case 0x04 when at < extra.Length && extra[at] <= 16: // one key per output for subaddresses
                    at += 1 + (extra[at] * 32);
                    break;
                case 0x02 when at + 1 < extra.Length && nonces++ == 0 && (extra[at], extra[at + 1]) is (9, 0x01): // encrypted payment ID
                    at += 1 + extra[at];
                    break;
                default:
                    return false;
            }
        }

        return at == extra.Length;
    }

    private void RequireOffline()
    {
        if (!_wallet.IsOffline)
        {
            throw new OfflineSigningException(OfflineProblem.NotAllowedHere,
                "Signing works only without a connection. Choose No connection in Settings, then lock and unlock.");
        }
    }

    private async Task<string> ExportedOutputsAsync(CancellationToken ct)
    {
        string outputs = (await CallAsync(rpc => rpc.ExportOutputsAsync(ct), "The outputs could not be exported.").ConfigureAwait(false)).Outputs;
        return IsHex(outputs) ? outputs : throw new OfflineSigningException(OfflineProblem.Refused, "The outputs could not be exported.");
    }

    private async Task<int> LoadOutputsAsync(string outputs, CancellationToken ct)
    {
        if (!IsHex(outputs))
        {
            throw OfflineFile.Damaged();
        }

        ImportOutputsResult result = await CallAsync(rpc => rpc.ImportOutputsAsync(outputs, ct),
            "The outputs in this file were refused. Export them again on the other computer.").ConfigureAwait(false);
        return (int)Math.Min(result.Imported, int.MaxValue);
    }

    /// <summary>Runs a call whose error text can quote key images or outputs, and puts <paramref name="refused"/> in its place.</summary>
    private async Task<T> CallAsync<T>(Func<MoneroRpcClient, Task<T>> call, string refused)
    {
        try
        {
            return await call(_wallet.TrustedRpc).ConfigureAwait(false);
        }
        catch (MoneroRpcClient.MoneroRpcException)
        {
            throw new OfflineSigningException(OfflineProblem.Refused, refused);
        }
    }

    private async Task<string> WriteAsync<T>(OfflineFileKind kind, T payload, CancellationToken ct)
    {
        using PinnedSecret viewKey = await ViewKeyAsync(ct).ConfigureAwait(false);
        return OfflineFile.Write(kind, _network, viewKey, JsonSerializer.SerializeToUtf8Bytes(payload));
    }

    private async Task<T> ReadAsync<T>(string file, OfflineFileKind kind, CancellationToken ct)
        where T : class
    {
        using PinnedSecret viewKey = await ViewKeyAsync(ct).ConfigureAwait(false);
        using PinnedSecret payload = OfflineFile.Read(file, kind, _network, viewKey);
        try
        {
            return JsonSerializer.Deserialize<T>(payload.Span, MoneroRpcClient.ResponseJson) ?? throw OfflineFile.Damaged();
        }
        catch (JsonException)
        {
            throw OfflineFile.Damaged();
        }
    }

    private async Task<PinnedSecret> ViewKeyAsync(CancellationToken ct)
    {
        string hex = (await _wallet.TrustedRpc.QueryKeyAsync("view_key", ct).ConfigureAwait(false)).Key;
        var key = new PinnedSecret(32);
        if (hex.Length == 64 && Convert.FromHexString(hex, key.Span, out _, out int written) == System.Buffers.OperationStatus.Done && written == 32)
        {
            return key;
        }

        key.Dispose();
        throw new InvalidOperationException("The wallet backend returned no view key.");
    }

    /// <summary>Returns whether wallet-rpc knows the key image of this coin, so it can tell when the coin is spent.</summary>
    public static bool HasKeyImage(OwnedOutput coin)
    {
        ArgumentNullException.ThrowIfNull(coin);
        return coin.KeyImage.Length == 64 && coin.KeyImage != PlaceholderKeyImage;
    }

    private static bool IsKeyImage(SignedKeyImage? image) => image is { KeyImage.Length: 64, Signature.Length: 128 } && IsHex(image.KeyImage) && IsHex(image.Signature);

    private static bool IsHex(string text) => text.Length > 0 && text.Length % 2 == 0 && text.All(char.IsAsciiHexDigit);

    private sealed class OutputsPayload
    {
        [JsonPropertyName("outputs")] public string Outputs { get; set; } = "";
    }

    private sealed class KeyImagesPayload
    {
        [JsonPropertyName("images")] public List<SignedKeyImage> Images { get; set; } = new();
    }

    private sealed class UnsignedPayload
    {
        [JsonPropertyName("outputs")] public string Outputs { get; set; } = "";
        [JsonPropertyName("set")] public string Set { get; set; } = "";
    }

    private sealed class SignedPayload
    {
        [JsonPropertyName("set")] public string Set { get; set; } = "";
        [JsonPropertyName("txid")] public string TxId { get; set; } = "";
        [JsonPropertyName("tx_key")] public string TxKey { get; set; } = "";
        [JsonPropertyName("fee")] public ulong Fee { get; set; }
        [JsonPropertyName("recipients")] public List<SentDestination> Recipients { get; set; } = new();
    }
}
