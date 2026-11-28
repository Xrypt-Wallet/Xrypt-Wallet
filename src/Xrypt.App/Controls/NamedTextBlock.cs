using Avalonia.Automation;
using Avalonia.Automation.Peers;
using Avalonia.Controls;

namespace Xrypt.App.Controls;

/// <summary>A <see cref="TextBlock"/> whose accessible name honors <c>AutomationProperties.Name</c>.
/// The Avalonia TextBlock peer always reports <see cref="TextBlock.Text"/> as the name and ignores
/// AutomationProperties.Name, and Text is null once the content consists of Runs, so content such as
/// the balance (two Runs, whole part bright and fraction dimmed) would be announced as nothing. It is
/// styled exactly like a TextBlock.</summary>
public sealed class NamedTextBlock : TextBlock
{
    protected override Type StyleKeyOverride => typeof(TextBlock);

    protected override AutomationPeer OnCreateAutomationPeer() => new NamedTextBlockPeer(this);

    private sealed class NamedTextBlockPeer(NamedTextBlock owner) : TextBlockAutomationPeer(owner)
    {
        protected override string? GetNameCore()
        {
            string? name = AutomationProperties.GetName(Owner);
            return string.IsNullOrEmpty(name) ? base.GetNameCore() ?? Owner.Inlines?.Text : name;
        }
    }
}
