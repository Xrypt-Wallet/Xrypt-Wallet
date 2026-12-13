using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Media;

namespace Xrypt.App.Controls;

/// <summary>The "Saved contact" badge shown beside an address that is exactly the address of a contact in the address book,
/// followed by the contact's name. A screen reader reads it as one item, "Saved contact: Alice". The badge is the only place
/// the accent style of a pill is used, and it takes only a name from the address book, never the words of a request.</summary>
public partial class ContactBadge : UserControl
{
    public static readonly StyledProperty<string?> ContactNameProperty =
        AvaloniaProperty.Register<ContactBadge, string?>(nameof(ContactName));

    public ContactBadge()
    {
        InitializeComponent();
        Apply();
    }

    /// <summary>Gets or sets the name of the saved contact.</summary>
    public string? ContactName
    {
        get => GetValue(ContactNameProperty);
        set => SetValue(ContactNameProperty, value);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == ContactNameProperty)
        {
            Apply();
        }
    }

    private void Apply()
    {
        string name = ContactName ?? string.Empty;
        InlineCollection runs = Words.Inlines ??= new InlineCollection();
        runs.Clear();
        runs.Add(new Run("Saved contact") { FontWeight = FontWeight.SemiBold });
        if (name.Length > 0)
        {
            runs.Add(new Run("  " + name));
        }

        // The name a screen reader says is one sentence, whatever the two runs look like.
        AutomationProperties.SetName(Words, name.Length > 0 ? "Saved contact: " + name : "Saved contact");
    }
}
