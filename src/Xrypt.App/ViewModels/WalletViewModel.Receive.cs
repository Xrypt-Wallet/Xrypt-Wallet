using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;

namespace Xrypt.App.ViewModels;

/// <summary>One address of the wallet (the main address or a subaddress) in the Receive list.</summary>
public sealed partial class AddressRow : ObservableObject
{
    public AddressRow(uint account, uint index, string address, string label, bool used)
    {
        Account = account;
        Index = index;
        Address = address;
        _label = label;
        _labelDraft = label;
        _used = used;
    }

    public uint Account { get; }

    public uint Index { get; }

    public string Address { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Title))]
    [NotifyPropertyChangedFor(nameof(ShowQrName))]
    [NotifyPropertyChangedFor(nameof(EditLabelName))]
    private string _label;

    [ObservableProperty] private string _labelDraft;

    /// <summary>Gets whether it has received a payment, so handing it to someone new links them to that
    /// payer.</summary>
    [ObservableProperty] private bool _used;

    [ObservableProperty] private bool _isEditing;

    /// <summary>Gets whether it is the address shown in the QR code.</summary>
    [ObservableProperty] private bool _isShown;

    /// <summary>Gets whether it is the main address. Only the first address of account 0 is; the
    /// first address of another account is a subaddress like the rest (it starts with 8 on mainnet,
    /// not 4).</summary>
    public string Title => Label.Length > 0 ? Label : (Account, Index) switch
    {
        (0, 0) => "Main address",
        (_, 0) => "Account address",
        _ => $"Subaddress #{Index}",
    };

    /// <summary>Names the row buttons after the address, so a screen reader can tell rows apart. A title is
    /// unique within the account; two rows may share a label, so a label is read with its number.</summary>
    public string ShowQrName => Label.Length > 0 ? $"Show the QR code of {Label}, subaddress {Index}" : $"Show the QR code of {Title}";

    public string EditLabelName => Label.Length > 0 ? $"Change the label of {Label}, subaddress {Index}" : $"Change the label of {Title}";

    public string ShortAddress => Address.Length > 24 ? Address[..10] + "…" + Address[^10..] : Address;
}

public sealed partial class WalletViewModel
{
    /// <summary>Gets the main address of the wallet (account 0, index 0).</summary>
    [ObservableProperty] private string _primaryAddress = string.Empty;

    /// <summary>Gets or sets the address shown on the Receive tab and encoded in its QR
    /// code.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ReceiveUri))]
    [NotifyPropertyChangedFor(nameof(ReceiveTitle))]
    private string _receiveAddress = string.Empty;

    partial void OnReceiveAddressChanged(string value)
    {
        foreach (AddressRow row in Addresses)
        {
            row.IsShown = row.Address == value;
        }
    }

    /// <summary>Gets the name of the shown address ("Main address", a label, and so on).</summary>
    public string ReceiveTitle => Addresses.FirstOrDefault(a => a.Address == ReceiveAddress)?.Title ?? "Your address";

    /// <summary>Gets or sets the optional amount of a payment request, encoded in the QR code and
    /// the link.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ReceiveUri))]
    [NotifyPropertyChangedFor(nameof(HasRequest))]
    [NotifyPropertyChangedFor(nameof(RequestContents))]
    private string _requestAmountText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ReceiveUri))]
    [NotifyPropertyChangedFor(nameof(HasRequest))]
    [NotifyPropertyChangedFor(nameof(RequestContents))]
    private string _requestDescription = string.Empty;

    /// <summary>Gets the requested amount as read back ("= 1 XMR", noting when a separator was read as a decimal
    /// point), or why the text is not an amount a request can carry. This is what the QR code and the link will
    /// ask for.</summary>
    [ObservableProperty] private string _requestAmountPreview = string.Empty;

    [ObservableProperty] private bool _requestAmountPreviewIsError;

    partial void OnRequestAmountTextChanged(string value)
    {
        (string preview, bool isError) = PreviewAmount(value);
        if (!isError && preview.Length > 0 && RequestAmount is null)
        {
            // Zero parses, but a request for nothing means a request for any amount, so the link carries
            // no amount.
            (preview, isError) = ("Type an amount such as 0.25 (or leave it empty).", true);
        }

        (RequestAmountPreview, RequestAmountPreviewIsError) = (preview, isError);
    }

    /// <summary>Gets the requested amount, or null for any amount.</summary>
    public decimal? RequestAmount =>
        XmrAmount.TryParse(RequestAmountText, out decimal a, out _) && a > 0m ? a : null;

    public bool HasRequest => RequestAmount is not null || RequestDescription.Trim().Length > 0;

    /// <summary>Gets what the QR code and the link carry besides the address, shown below the
    /// code.</summary>
    public string RequestContents => (RequestAmount is not null, RequestDescription.Trim().Length > 0) switch
    {
        (true, true) => "Carries the amount and description",
        (true, false) => "Carries the amount",
        (false, true) => "Carries the description",
        _ => string.Empty,
    };

    /// <summary>Gets what the Receive QR code encodes: a standard monero: link for the shown
    /// address, with the requested amount and description when set.</summary>
    public string ReceiveUri => string.IsNullOrEmpty(ReceiveAddress)
        ? string.Empty
        : MoneroUri.Build(new MoneroPaymentRequest(ReceiveAddress, RequestAmount, RequestDescription));

    [RelayCommand]
    private void ClearRequest()
    {
        RequestAmountText = string.Empty;
        RequestDescription = string.Empty;
    }

    /// <summary>Gets the feedback of the Receive tab (errors creating subaddresses). It is kept off
    /// the Status line, which the sync tracker overwrites every few seconds.</summary>
    [ObservableProperty] private string _receiveNotice = string.Empty;

    /// <summary>Gets or sets an optional label for the next new subaddress ("Alice", "Shop
    /// sales").</summary>
    [ObservableProperty] private string _newAddressLabel = string.Empty;

    /// <summary>Gets the addresses of the selected account, main address first.</summary>
    public ObservableCollection<AddressRow> Addresses { get; } = new();

    public const int MaxLabelLength = 40;

    private string LabelOf(uint account, uint index) =>
        _secrets.Labels.GetValueOrDefault($"{account}/{index}") ?? string.Empty;

    /// <summary>Brings the address list in line with the wallet: new subaddresses appear, and an
    /// address that received a payment is marked as used.</summary>
    private async Task RefreshAddressesAsync(CancellationToken ct)
    {
        uint account = AccountIndex;
        IReadOnlyList<AddressInfo> addresses = await _wallet.GetAddressesAsync(account, ct);
        if (account != AccountIndex)
        {
            return;
        }

        foreach (AddressInfo a in addresses)
        {
            AddressRow? row = Addresses.FirstOrDefault(r => r.Index == a.AddressIndex);
            if (row is null)
            {
                Addresses.Add(new AddressRow(account, a.AddressIndex, a.Address, LabelOf(account, a.AddressIndex), a.Used)
                {
                    IsShown = a.Address == ReceiveAddress,
                });
            }
            else
            {
                row.Used = a.Used;
            }
        }

        if (ReceiveAddress.Length == 0 && Addresses.Count > 0)
        {
            ReceiveAddress = Addresses[0].Address;
        }

        OnPropertyChanged(nameof(ReceiveTitle));
        _addressesLoaded.Add(account);
    }

    /// <summary>Creates a new subaddress for the next payer, unlinkable to the others but in the same
    /// wallet. The new count is saved in the vault, so numbering continues after a lock and no
    /// subaddress is handed out twice.</summary>
    [RelayCommand]
    private async Task NewAddressAsync()
    {
        if (!IsReady)
        {
            return;
        }

        ReceiveNotice = string.Empty; // cleared first, so a closed notice shows again when the same text returns
        string label = NewAddressLabel.Trim();
        if (label.Length > MaxLabelLength)
        {
            ReceiveNotice = $"Labels are limited to {MaxLabelLength} characters.";
            return;
        }

        try
        {
            ReceiveNotice = string.Empty;
            (string address, string? unsaved) = await CreateSubaddressAsync(label);
            NewAddressLabel = string.Empty;
            AddressCreated(address, unsaved);
        }
        catch (OperationCanceledException)
        {
            // locked in the meantime
        }
        catch (Exception ex)
        {
            // Not the Status line, which the sync tracker overwrites every few seconds; the failure
            // would disappear before the user read it.
            ReceiveNotice = "No new address could be created: " + Friendly(ex);
        }
    }

    /// <summary>Raised when a new subaddress gets its row at the end of the list, often out of view, so the view
    /// scrolls to it.</summary>
    internal event Action<AddressRow>? AddressRevealed;

    /// <summary>Places the new subaddress in the QR code, unless another account was selected while it was made: that
    /// account keeps its own, and the new one is in the list of the account it was made for. When the vault recorded it,
    /// it is announced and its row scrolled into view; otherwise the card at the top reports the problem instead, with
    /// no toast to contradict it and no scroll.</summary>
    internal void AddressCreated(string address, string? unsaved)
    {
        AddressRow? row = Addresses.FirstOrDefault(r => r.Address == address);
        if (row is not null)
        {
            ReceiveAddress = address;
        }

        if (unsaved is not null)
        {
            ReceiveNotice = "The new subaddress is usable, but the vault could not record it, so it may be handed out a second time after you lock: " + unsaved;
        }
        else if (row is not null)
        {
            Toast("A new subaddress is added.");
            AddressRevealed?.Invoke(row);
        }
    }

    /// <summary>Creates a subaddress for the selected account and records it in the vault (count and
    /// label) so it is never handed out twice, then refreshes the list. Also returns why the vault
    /// could not be written, if so; the address works, but may be handed out again after a
    /// lock.</summary>
    private async Task<(string Address, string? Unsaved)> CreateSubaddressAsync(string label)
    {
        uint account = AccountIndex;
        (uint index, string address) = await _wallet.NewSubaddressAsync(account, label, _cts.Token);

        _secrets.SubaddressCounts[account] = Math.Max(_secrets.SubaddressCounts.GetValueOrDefault(account), index + 1);
        if (label.Length > 0)
        {
            _secrets.Labels[$"{account}/{index}"] = label;
        }

        // A failed save keeps the new count in memory on purpose. wallet-rpc already created the
        // subaddress, so lowering the count would let the next unlock hand it out again (and stop
        // watching it). The next successful save records it.
        string? unsaved = await SaveProfileAsync();
        await RefreshAddressesAsync(_cts.Token);
        return (address, unsaved);
    }

    /// <summary>Prefix of the labels of addresses handed to the browser, so such an address cannot
    /// pass for one the user labeled.</summary>
    internal const string BrowserLabelPrefix = "Browser: ";

    /// <summary>Creates a receive address for the Browser link, labeled "Browser" (followed by the typed text or the
    /// site, only when the user enabled site names). It is the New subaddress action of the Receive tab, requested from
    /// the browser, and the shell announces it. Returns null when there is none (the Receive tab explains why). An
    /// address the vault could not record is not handed out, so it can never reach a page and later be handed out
    /// again.</summary>
    internal async Task<string?> CreateAddressForCompanionAsync(string label, string origin, bool saveSiteNames)
    {
        if (!IsReady || IsSecureWallet)
        {
            return null; // a secure wallet gives the browser nothing
        }

        string site = Xrypt.Engine.Browser.BridgeRequestGate.LabelFor(label, origin, saveSiteNames);
        string name = site.Length > 0 ? BrowserLabelPrefix + site : BrowserLabelPrefix.TrimEnd(' ', ':');
        if (name.Length > MaxLabelLength)
        {
            name = name[..MaxLabelLength].TrimEnd();
            if (char.IsHighSurrogate(name[^1]))
            {
                name = name[..^1];
            }
        }

        try
        {
            ReceiveNotice = string.Empty;
            (string address, string? unsaved) = await CreateSubaddressAsync(name);
            if (unsaved is not null)
            {
                ReceiveNotice = "A new address was created for your browser, but the vault could not record it, so it was not shared: " + unsaved;
                return null;
            }

            return address;
        }
        catch (OperationCanceledException)
        {
            return null; // locked in the meantime
        }
        catch (Exception ex)
        {
            ReceiveNotice = "No new address could be created for your browser: " + Friendly(ex);
            return null;
        }
    }

    /// <summary>Shows this address and its QR code.</summary>
    [RelayCommand]
    private void ShowAddress(AddressRow? row)
    {
        if (row is not null)
        {
            ReceiveAddress = row.Address;
        }
    }

    /// <summary>Copies an address from the list, or the shown one when no parameter is
    /// given.</summary>
    [RelayCommand]
    private void CopyAddress(AddressRow? row) => Copy(row?.Address ?? ReceiveAddress, "Address");

    [RelayCommand]
    private void CopyPaymentLink() => Copy(ReceiveUri, "Payment link");

    /// <summary>Gets whether the shown address was just copied, in which case the Copy address icon is briefly a
    /// check mark.</summary>
    [ObservableProperty] private bool _addressCopied;

    /// <summary>How long the check mark replaces the copy icon.</summary>
    internal static readonly TimeSpan AddressCopiedFor = TimeSpan.FromMilliseconds(1200);

    private int _copiedSequence;

    /// <summary>Called by the view after a copy went through (the clipboard accepted it). Only a copy of the shown
    /// address shows the check mark, and only with motion on; with reduced motion the toast is the only
    /// feedback.</summary>
    internal void NoteCopied(string text, string what)
    {
        if (what == "Address" && text == ReceiveAddress && !Motion.Reduced)
        {
            _ = FlashCopiedAsync();
        }
    }

    private async Task FlashCopiedAsync()
    {
        int mine = ++_copiedSequence;
        AddressCopied = true;
        await Task.Delay(AddressCopiedFor);
        if (mine == _copiedSequence)
        {
            AddressCopied = false;
        }
    }

    [RelayCommand]
    private void EditLabel(AddressRow? row)
    {
        if (row is null)
        {
            return;
        }

        foreach (AddressRow other in Addresses)
        {
            other.IsEditing = false;
        }

        row.LabelDraft = row.Label;
        row.IsEditing = true;
    }

    [RelayCommand]
    private async Task SaveLabelAsync(AddressRow? row)
    {
        if (row is null)
        {
            return;
        }

        ReceiveNotice = string.Empty; // cleared first, so a closed notice shows again when the same text returns
        string label = row.LabelDraft.Trim();
        if (label.Length > MaxLabelLength)
        {
            ReceiveNotice = $"Labels are limited to {MaxLabelLength} characters.";
            return;
        }

        string key = $"{row.Account}/{row.Index}";
        string? before = _secrets.Labels.GetValueOrDefault(key);
        if (label.Length == 0)
        {
            _secrets.Labels.Remove(key);
        }
        else
        {
            _secrets.Labels[key] = label;
        }

        if (await SaveProfileAsync() is { } error)
        {
            if (before is null)
            {
                _secrets.Labels.Remove(key);
            }
            else
            {
                _secrets.Labels[key] = before;
            }

            ReceiveNotice = error;
            return;
        }

        row.Label = label;
        row.IsEditing = false;
        ReceiveNotice = string.Empty;
        OnPropertyChanged(nameof(ReceiveTitle));
        RebuildHistoryRows(); // arrival names come from these labels
        UpdateCoinTexts(); // as do those of the coins
    }

    [RelayCommand]
    private void CancelLabel(AddressRow? row)
    {
        if (row is not null)
        {
            row.IsEditing = false;
        }

        ReceiveNotice = string.Empty;
    }
}
