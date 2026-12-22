using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.App.Controls;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;

namespace Xrypt.App.ViewModels;

/// <summary>What pressing the button of the offline signing sheet does.</summary>
public enum OfflineStep
{
    /// <summary>Saves a prepared payment for the signing computer.</summary>
    Save,

    /// <summary>Signs a payment on the signing computer.</summary>
    Sign,

    /// <summary>Broadcasts a signed payment.</summary>
    Broadcast,
}

/// <summary>
/// The review of an offline payment, in each of its three steps. Every figure is fixed when the sheet is made, from what
/// the wallet on this computer built or decoded, so nothing that happens on the screen behind can change what is confirmed.
/// </summary>
public sealed partial class OfflineSheetViewModel : ObservableObject
{
    private readonly ClickHold _hold;

    public OfflineSheetViewModel(OfflineStep step, IReadOnlyList<ConfirmLine> recipients, ulong total, ulong fee)
    {
        Step = step;
        Recipients = recipients;
        TotalText = Xmr(total);
        FeeText = Xmr(fee);
        _hold = new ClickHold(() => OnPropertyChanged(nameof(CanConfirm)));
        _hold.Start();
    }

    internal static string Xmr(ulong atomic) => $"{XmrAmount.Format(MoneroRpcClient.AtomicToXmr(atomic))} XMR";

    public OfflineStep Step { get; }

    public IReadOnlyList<ConfirmLine> Recipients { get; }

    public string RecipientsLabel => Recipients.Count == 1 ? "RECIPIENT" : "RECIPIENTS";

    /// <summary>Gets everything that leaves the wallet, the fee included.</summary>
    public string TotalText { get; }

    public string FeeText { get; }

    /// <summary>Gets the change, which returns to this wallet; empty on a computer that did not decode it.</summary>
    public string ChangeText { get; init; } = string.Empty;

    internal const string ChangeToThisWallet = "Change back to this wallet";

    /// <summary>Gets where the change goes, with the account when it is not the primary one.</summary>
    public string ChangeLabel { get; init; } = ChangeToThisWallet;

    /// <summary>Gets when the payment unlocks, empty for a normal one.</summary>
    public string UnlockText { get; init; } = string.Empty;

    public string PaymentIdText { get; init; } = string.Empty;

    /// <summary>Gets why Xrypt does not sign this payment; empty when it can be signed.</summary>
    public string Refusal { get; init; } = string.Empty;

    /// <summary>Gets what deserves a second look, one per line.</summary>
    public string Warning { get; init; } = string.Empty;

    /// <summary>Gets each recipient that resembles a known address, next to that address.</summary>
    public IReadOnlyList<LookalikeComparison> Lookalikes { get; init; } = [];

    public bool HasWarning => Warning.Length > 0;

    public bool Refused => Refusal.Length > 0;

    public string Heading => Step switch
    {
        OfflineStep.Save => "Payment to sign",
        OfflineStep.Sign when Refused => "Payment not signed",
        OfflineStep.Sign => "You are signing",
        _ => "You are sending",
    };

    public string Summary => Step switch
    {
        OfflineStep.Save => "Built, not signed and not sent",
        OfflineStep.Sign => "Read from the payment itself by this wallet",
        _ => "Signed, not sent yet",
    };

    public string Advice => Step switch
    {
        OfflineStep.Save => "Save the file, take it to the computer that signs, and check the payment again there.",
        OfflineStep.Sign => "Compare each address with the one the recipient gave you, not with the other computer. A signed payment cannot be taken back.",
        _ => "Check each address before sending. Monero payments are irreversible.",
    };

    /// <summary>Gets whether confirming only writes the unsigned payment to a file, which a key press may do.</summary>
    public bool IsSaveStep => Step == OfflineStep.Save;

    public string ConfirmText => Step switch
    {
        OfflineStep.Save => "Save the file…",
        OfflineStep.Sign => "Sign",
        _ => "Send now",
    };

    public string Hint => $"Click {ConfirmText.TrimEnd('…')} to confirm. Esc cancels.";

    public bool AsksPassword => Step == OfflineStep.Sign && !Refused;

    /// <summary>Gets the vault password typed to sign.</summary>
    public SecretText Password { get; } = new();

    /// <summary>Gets or sets why the last press did nothing, such as a wrong password.</summary>
    [ObservableProperty] private string _problem = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanConfirm))]
    private bool _busy;

    public bool CanConfirm => !Refused && !Busy && !_hold.Held;

    /// <summary>Handles the button moving under the pointer: it holds again, as Send now does.</summary>
    internal void ConfirmMoved() => _hold.Start();

    /// <summary>Raised by a press of the button that counts.</summary>
    internal event Func<Task>? Confirmed;

    internal event Action? Closed;

    [RelayCommand]
    private async Task ConfirmAsync()
    {
        if (!CanConfirm || Confirmed is not { } confirmed)
        {
            return;
        }

        Busy = true;
        Problem = string.Empty;
        try
        {
            await confirmed();
        }
        finally
        {
            Busy = false;
        }
    }

    [RelayCommand]
    private void Close()
    {
        if (!Busy)
        {
            Closed?.Invoke();
        }
    }
}
