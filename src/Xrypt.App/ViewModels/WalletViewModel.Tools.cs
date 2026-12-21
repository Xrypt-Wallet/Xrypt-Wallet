using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>The Tools tab: proofs and signatures that show something about a payment or a wallet
/// without revealing anything that can spend.</summary>
public sealed partial class WalletViewModel
{
    /// <summary>Gets or sets the tool shown: 0 payment proof, 1 messages (sign and check), 2 balance proof, 3
    /// maintenance, 4 offline signing.</summary>
    [ObservableProperty] private int _toolsSection;

    // ------------------------------------------------------------------ payment proof

    [ObservableProperty] private string _verifyTxId = string.Empty;
    [ObservableProperty] private string _verifyTxKey = string.Empty;
    [ObservableProperty] private string _verifyAddress = string.Empty;
    [ObservableProperty] private string _verifyResult = string.Empty;
    [ObservableProperty] private bool _verifyOk;

    /// <summary>Copies the transaction ID and key of the most recent send into the check
    /// panel.</summary>
    [RelayCommand]
    private void PrefillVerifyFromLast()
    {
        VerifyTxId = LastTxId;
        VerifyTxKey = LastTxKey;
        VerifyResult = string.Empty;
    }

    /// <summary>Looks up the transaction key of an earlier outgoing transaction of this wallet, so
    /// older payments can be proven as well (only for transactions this wallet sent). The vault record
    /// of the payment is consulted first, because it survives a lock and the backend copy does
    /// not.</summary>
    [RelayCommand]
    private async Task FetchTxKeyAsync()
    {
        VerifyResult = string.Empty;
        VerifyOk = false;

        if (string.IsNullOrWhiteSpace(VerifyTxId))
        {
            VerifyResult = "Type the transaction ID of a payment sent from this wallet.";
            return;
        }

        if (_secrets.Payments.TryGetValue(VerifyTxId.Trim().ToLowerInvariant(), out SentPayment? kept))
        {
            VerifyTxKey = kept.TxKey;
            return;
        }

        if (!IsReady)
        {
            VerifyResult = "The wallet is not ready yet.";
            return;
        }

        try
        {
            VerifyTxKey = await _wallet.GetTxKeyAsync(VerifyTxId, _cts.Token);
        }
        catch (Exception ex)
        {
            VerifyResult = "No key could be found for that transaction (did this wallet send it?): " + Friendly(ex);
        }
    }

    [RelayCommand]
    private async Task VerifyPaymentAsync()
    {
        VerifyResult = string.Empty;
        VerifyOk = false;

        if (!IsReady)
        {
            VerifyResult = "The wallet is not ready yet.";
            return;
        }

        if (string.IsNullOrWhiteSpace(VerifyTxId) || string.IsNullOrWhiteSpace(VerifyTxKey) || string.IsNullOrWhiteSpace(VerifyAddress))
        {
            VerifyResult = "Type the transaction ID, the transaction key and the destination address.";
            return;
        }

        try
        {
            (ulong received, ulong confirmations, bool inPool) =
                await _wallet.CheckTxKeyAsync(VerifyTxId, VerifyTxKey, VerifyAddress, _cts.Token);
            (VerifyOk, VerifyResult) = DescribeVerifiedPayment(received, confirmations, inPool);
        }
        catch (Exception ex)
        {
            VerifyOk = false;
            VerifyResult = "The payment could not be checked: " + Friendly(ex);
        }
    }

    /// <summary>The confirmations after which a checked payment shows as confirmed, in the success style: the depth at
    /// which Monero lets outputs be spent.</summary>
    internal const ulong VerifiedDepth = 10;

    /// <summary>Words the result of a payment check. Only a mined payment with <see cref="VerifiedDepth"/> confirmations
    /// reads as confirmed; one in the mempool, which can still be dropped, or with fewer confirmations, says so first
    /// and is not shown as a success.</summary>
    internal static (bool Ok, string Text) DescribeVerifiedPayment(ulong received, ulong confirmations, bool inPool)
    {
        if (received == 0)
        {
            return (false, "This transaction pays nothing to that address.");
        }

        string amount = XmrAmount.Format(received);
        if (inPool || confirmations == 0)
        {
            return (false, $"Not confirmed yet: the key matches and the transaction pays {amount} XMR to that address, but it is in the mempool and can still be dropped.");
        }

        string count = confirmations == 1 ? "1 confirmation" : string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{confirmations:N0} confirmations");
        return confirmations < VerifiedDepth
            ? (false, $"Not confirmed enough yet: the key matches and that address received {amount} XMR, {count}. Wait for {VerifiedDepth} confirmations before relying on it.")
            : (true, $"Confirmed: that address received {amount} XMR, {count}.");
    }

    [RelayCommand]
    private void CopyVerifyTxKey() => Copy(VerifyTxKey, "Transaction key");

    // ------------------------------------------------------------------ message signing

    [ObservableProperty] private string _signMessage = string.Empty;
    [ObservableProperty] private string _signature = string.Empty;
    [ObservableProperty] private string _signNotice = string.Empty;

    /// <summary>Signs a message with the main address of this wallet, proving control of
    /// it.</summary>
    [RelayCommand]
    private async Task SignAsync()
    {
        Signature = string.Empty;
        SignNotice = string.Empty;
        if (!IsReady)
        {
            SignNotice = "The wallet is not ready yet.";
            return;
        }

        if (!CanSpend)
        {
            SignNotice = "A watch-only wallet has no spend key, so it cannot sign.";
            return;
        }

        if (string.IsNullOrEmpty(SignMessage))
        {
            SignNotice = "Type the message you want to sign.";
            return;
        }

        try
        {
            Signature = await _wallet.SignMessageAsync(SignMessage, _cts.Token);
            SignNotice = "Signed with your main address. Share the message, the address and this signature together.";
        }
        catch (Exception ex)
        {
            SignNotice = "The message could not be signed: " + Friendly(ex);
        }
    }

    [RelayCommand]
    private void CopySignature() => Copy(Signature, "Signature");

    [RelayCommand]
    private void CopyPrimaryAddress() => Copy(PrimaryAddress, "Address");

    [ObservableProperty] private string _checkMessage = string.Empty;
    [ObservableProperty] private string _checkMessageAddress = string.Empty;
    [ObservableProperty] private string _checkMessageSignature = string.Empty;
    [ObservableProperty] private string _checkMessageResult = string.Empty;
    [ObservableProperty] private bool _checkMessageOk;

    /// <summary>Checks a signed message against the address of its signer.</summary>
    [RelayCommand]
    private async Task CheckMessageAsync()
    {
        CheckMessageResult = string.Empty;
        CheckMessageOk = false;
        if (!IsReady)
        {
            CheckMessageResult = "The wallet is not ready yet.";
            return;
        }

        if (string.IsNullOrWhiteSpace(CheckMessageAddress) || string.IsNullOrWhiteSpace(CheckMessageSignature))
        {
            CheckMessageResult = "Type the message, the address and the signature.";
            return;
        }

        try
        {
            (bool good, string signatureType) = await _wallet.VerifyMessageWithTypeAsync(
                CheckMessage, CheckMessageAddress, CheckMessageSignature, _cts.Token);
            if (!good)
            {
                CheckMessageOk = false;
                CheckMessageResult = "Invalid: the signature does not match this message and address.";
            }
            else if (signatureType == "view")
            {
                CheckMessageOk = false;
                CheckMessageResult = "This is not proof of ownership: it was signed with the view key, which shows only that the signer "
                                     + "can see the payments of this address, not that they can spend from it.";
            }
            else if (signatureType == "spend")
            {
                CheckMessageOk = true;
                CheckMessageResult = "Valid: the spend key of that address signed this message.";
            }
            else
            {
                CheckMessageOk = false;
                CheckMessageResult = "Not verified: Xrypt does not know this kind of signature. Treat it as unverified.";
            }
        }
        catch (Exception ex)
        {
            CheckMessageResult = "The check could not run: " + Friendly(ex);
        }
    }

    // ------------------------------------------------------------------ reserve proof

    [ObservableProperty] private string _reserveAmountText = string.Empty;
    [ObservableProperty] private string _reserveMessage = string.Empty;
    [ObservableProperty] private string _reserveProof = string.Empty;
    [ObservableProperty] private string _reserveNotice = string.Empty;

    /// <summary>Proves that this wallet holds at least an amount (empty means the whole account)
    /// without revealing the history of its addresses. Anyone holding the proof learns the proven
    /// total.</summary>
    [RelayCommand]
    private async Task CreateReserveProofAsync()
    {
        ReserveProof = string.Empty;
        ReserveNotice = string.Empty;
        if (!IsReady)
        {
            ReserveNotice = "The wallet is not ready yet.";
            return;
        }

        if (!CanSpend)
        {
            ReserveNotice = "A watch-only wallet cannot create a reserve proof, because that needs the spend key.";
            return;
        }

        decimal? amount = null;
        if (ReserveAmountText.Trim().Length > 0)
        {
            if (!XmrAmount.TryParse(ReserveAmountText, out decimal a, out string? error) || a <= 0m)
            {
                ReserveNotice = error ?? "Type an amount, or leave it empty to prove the whole account.";
                return;
            }

            amount = a;
        }

        try
        {
            // wallet-rpc excludes frozen coins from a proof, with or without an amount. The coins frozen in the
            // vault are frozen there first, with nothing else querying the wallet in between, as for a payment,
            // because a scan could otherwise find a frozen coin after the freeze and include it in the proof.
            (string? wait, string? proof) = await BuildWithFrozenCoinsAsync(
                () => _wallet.GetReserveProofAsync(amount, AccountIndex, ReserveMessage, _cts.Token), _cts.Token);
            if (wait is not null || proof is null)
            {
                ReserveNotice = wait is not null ? FrozenProofWait : "The proof could not be created.";
                return;
            }

            ReserveProof = proof;
            ReserveNotice = amount is { } x
                ? $"Proves {XmrAmount.Format(x)} XMR or more. Share it along with your main address and the message."
                : "Proves the whole account apart from the coins you froze. Share it along with your main address and the message.";
        }
        catch (Exception ex)
        {
            ReserveNotice = "The proof could not be created: " + Friendly(ex);
        }
    }

    internal const string FrozenProofWait =
        "The wallet scan has not found some of the coins you froze yet, so they cannot be kept out of this proof. " +
        "Wait for the wallet to finish syncing, then try again.";

    [RelayCommand]
    private void CopyReserveProof() => Copy(ReserveProof, "Reserve proof");

    [ObservableProperty] private string _checkReserveAddress = string.Empty;
    [ObservableProperty] private string _checkReserveMessage = string.Empty;
    [ObservableProperty] private string _checkReserveProof = string.Empty;
    [ObservableProperty] private string _checkReserveResult = string.Empty;
    [ObservableProperty] private bool _checkReserveOk;

    [RelayCommand]
    private async Task CheckReserveProofAsync()
    {
        CheckReserveResult = string.Empty;
        CheckReserveOk = false;
        if (!IsReady)
        {
            CheckReserveResult = "The wallet is not ready yet.";
            return;
        }

        if (string.IsNullOrWhiteSpace(CheckReserveAddress) || string.IsNullOrWhiteSpace(CheckReserveProof))
        {
            CheckReserveResult = "Type the address, the message (when there is one) and the proof.";
            return;
        }

        try
        {
            (bool good, decimal total, decimal spent) = await _wallet.CheckReserveProofAsync(CheckReserveAddress, CheckReserveMessage, CheckReserveProof, _cts.Token);
            CheckReserveOk = good && spent == 0m;
            CheckReserveResult = !good
                ? "Invalid: the proof does not match this address and message."
                : spent == 0m
                    ? $"Valid: that wallet holds at least {XmrAmount.Format(total)} XMR, all of it unspent."
                    : $"The proof is valid, but {XmrAmount.Format(spent)} of the {XmrAmount.Format(total)} XMR it covers was spent after it was made.";
        }
        catch (Exception ex)
        {
            CheckReserveResult = "The check could not run: " + Friendly(ex);
        }
    }

    // ------------------------------------------------------------------ maintenance

    [ObservableProperty] private string _rescanNotice = string.Empty;

    /// <summary>Gets whether checking spent outputs again is offered. It hands every key image of
    /// this wallet to the node, which could then recognize each later spend, so it is offered only
    /// with a node on this computer.</summary>
    public bool CanRescanSpent => DaemonAddress.IsLoopback(_secrets.DaemonAddress);

    /// <summary>Asks the node again which outputs are spent, repairing a balance a faulty node got
    /// wrong.</summary>
    [RelayCommand]
    private async Task RescanSpentAsync()
    {
        if (!IsReady || !CanRescanSpent)
        {
            return;
        }

        RescanNotice = "Finding out which outputs are spent…";
        try
        {
            await _wallet.RescanSpentAsync(_cts.Token);
            RescanNotice = "Finished: the node was asked again which outputs are spent.";
            await SoftRefreshAsync();
        }
        catch (OperationCanceledException)
        {
            RescanNotice = string.Empty;
        }
        catch (Exception ex)
        {
            RescanNotice = "The outputs could not be checked again: " + Friendly(ex);
        }
    }
}
