using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>The Contacts tab, which edits the profile address book shared by all its wallets and
/// sealed in the vault.</summary>
public sealed partial class WalletViewModel
{
    [ObservableProperty] private bool _contactEditorOpen;
    [ObservableProperty] private string _contactName = string.Empty;
    [ObservableProperty] private string _contactAddress = string.Empty;
    [ObservableProperty] private string _contactNote = string.Empty;
    [ObservableProperty] private string _contactNotice = string.Empty;
    [ObservableProperty] private string _contactEditorTitle = "New contact";
    private ContactRow? _editingContact;

    [RelayCommand]
    private void NewContact() => StartNewContact(string.Empty);

    private void StartNewContact(string address)
    {
        _editingContact = null;
        ContactEditorTitle = "New contact";
        ContactName = string.Empty;
        ContactAddress = address;
        ContactNote = string.Empty;
        ContactNotice = string.Empty;
        ContactEditorOpen = true;
    }

    [RelayCommand]
    private void EditContact(ContactRow? row)
    {
        if (row is null)
        {
            return;
        }

        _editingContact = row;
        ContactEditorTitle = "Edit contact";
        ContactName = row.Name;
        ContactAddress = row.Address;
        ContactNote = row.Note;
        ContactNotice = string.Empty;
        ContactEditorOpen = true;
    }

    [RelayCommand]
    private void CancelContact()
    {
        ContactEditorOpen = false;
        _editingContact = null;
        ContactNotice = string.Empty;
    }

    [RelayCommand]
    private async Task SaveContactAsync()
    {
        ContactNotice = string.Empty; // cleared first, so a closed notice shows again when the same text returns
        string address = ContactAddress.Trim();

        // Contacts serve every wallet in the profile regardless of network, so an address valid on
        // any network is accepted. Send still checks it against the network of the paying wallet.
        string? problem = MoneroAddress.Problem(address, _secrets.Network);
        if (problem is not null && Enum.GetValues<MoneroNetwork>().Any(n => MoneroAddress.Problem(address, n) is null))
        {
            problem = null;
        }

        if (problem is not null)
        {
            ContactNotice = problem;
            return;
        }

        if (MoneroUri.IsUri(address))
        {
            ContactNotice = "Paste just the address, not a payment link.";
            return;
        }

        if (await _profile.SaveContactAsync(_editingContact, ContactName, address, ContactNote) is { } error)
        {
            ContactNotice = error;
            return;
        }

        Toast(_editingContact is null ? $"{ContactName.Trim()} is now in your contacts." : "The contact is saved.");
        ContactEditorOpen = false;
        _editingContact = null; // each open wallet has redrawn its contact names
    }

    /// <summary>How long the first Delete click stays armed; a second click on the same contact
    /// within this time deletes it.</summary>
    private static readonly TimeSpan ContactDeleteWindow = TimeSpan.FromSeconds(6);

    private string? _contactDeleteArmed;
    private DateTime _contactDeleteArmedAt;

    [RelayCommand]
    private async Task DeleteContactAsync(ContactRow? row)
    {
        if (row is null)
        {
            return;
        }

        // A contact may be the only saved copy of an address and deletion cannot be undone, so the
        // first click asks and a second click on the same contact deletes.
        DateTime now = DateTime.UtcNow;
        if (!string.Equals(_contactDeleteArmed, row.Address, StringComparison.Ordinal) || now - _contactDeleteArmedAt > ContactDeleteWindow)
        {
            _contactDeleteArmed = row.Address;
            _contactDeleteArmedAt = now;
            Toast($"Press Delete again to remove {row.Name} from your contacts.", ok: false);
            return;
        }

        _contactDeleteArmed = null;
        if (await _profile.DeleteContactAsync(row) is { } error)
        {
            Toast(error, ok: false);
            return;
        }

        if (ReferenceEquals(row, _editingContact))
        {
            CancelContact();
        }

        Toast($"{row.Name} is no longer in your contacts."); // each open wallet has redrawn its contact names
    }

    [RelayCommand]
    private void PayContactRow(ContactRow? row)
    {
        if (row is not null)
        {
            PayContact(row);
        }
    }

    [RelayCommand]
    private void CopyContactAddress(ContactRow? row)
    {
        if (row is not null)
        {
            Copy(row.Address, "Address");
        }
    }
}
