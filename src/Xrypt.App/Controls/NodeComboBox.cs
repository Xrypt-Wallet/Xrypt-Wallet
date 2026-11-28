using Avalonia;
using Avalonia.Controls;
using Avalonia.Automation;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Templates;
using Avalonia.Layout;
using Avalonia.Input;
using Avalonia.Media;

namespace Xrypt.App.Controls;

/// <summary>The public node selector, a ComboBox whose list also contains <see cref="NodeGroup"/> headings. A
/// heading row is disabled, so it cannot be picked, the arrow keys skip it and a screen reader reads it as a dimmed
/// label; every heading except the first is drawn with a line above it to separate the networks.</summary>
public sealed class NodeComboBox : ComboBox
{
    protected override Type StyleKeyOverride => typeof(ComboBox);

    public NodeComboBox()
    {
        SelectionChanged += KeepOffHeadings;
        ItemTemplate = new FuncDataTemplate<object>((item, _) => item switch
        {
            NodeGroup group => Heading(group),
            RemoteNode node => new TextBlock { Text = node.Display },
            _ => new TextBlock { Text = item?.ToString() },
        });
    }

    private object? _lastNode;

    private void KeepOffHeadings(object? sender, SelectionChangedEventArgs e)
    {
        // Safety net for type-ahead and assistive tools: a heading never keeps the selection.
        if (SelectedItem is NodeGroup)
        {
            SelectedItem = _lastNode;
            return;
        }

        _lastNode = SelectedItem;
    }

    /// <summary>Moves to the next node with the arrows, Home and End on a closed box, skipping the
    /// headings.</summary>
    protected override void OnKeyDown(KeyEventArgs e)
    {
        if (!IsDropDownOpen && e.KeyModifiers == KeyModifiers.None
            && e.Key is Key.Up or Key.Down or Key.Home or Key.End && ItemsSource is System.Collections.IList list)
        {
            int index = SelectedIndex;
            int step = e.Key is Key.Up or Key.End ? -1 : 1;
            int at = e.Key switch { Key.Home => -1, Key.End => list.Count, _ => index };
            for (int i = at + step; i >= 0 && i < list.Count; i += step)
            {
                if (list[i] is RemoteNode)
                {
                    SelectedIndex = i;
                    break;
                }
            }

            e.Handled = true;
            return;
        }

        base.OnKeyDown(e);
    }

    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        // The wheel over a closed box scrolls the page and never changes the node.
    }

    protected override void PrepareContainerForItemOverride(Control container, object? item, int index)
    {
        base.PrepareContainerForItemOverride(container, item, index);
        if (item is NodeGroup group)
        {
            container.IsEnabled = false;
            container.Focusable = false;
            AutomationProperties.SetName(container, group.Title);
        }
        else if (item is RemoteNode node)
        {
            container.IsEnabled = true;
            container.Focusable = true;
            AutomationProperties.SetName(container, node.Display);
        }
    }

    private static Control Heading(NodeGroup group)
    {
        var text = new TextBlock
        {
            Text = group.Title.ToUpperInvariant(),
            FontSize = 11,
            FontWeight = FontWeight.SemiBold,
            LetterSpacing = 0.8,
            Margin = new Thickness(0, group.First ? 0 : 8, 0, 0),
        };
        text.Bind(TextBlock.ForegroundProperty, text.GetResourceObservable("TextSecondary"));

        var stack = new StackPanel { Spacing = 0 };
        if (!group.First)
        {
            var line = new Border { Height = 1, HorizontalAlignment = HorizontalAlignment.Stretch };
            line.Bind(Border.BackgroundProperty, line.GetResourceObservable("BorderStrong"));
            stack.Children.Add(line);
        }

        stack.Children.Add(text);
        return stack;
    }
}
