using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.VisualTree;
using Xrypt.App.Controls;

namespace Xrypt.App;

/// <summary>Adds a close button to a warning or notice. Set <c>app:CloseButtons.Enabled="True"</c> on the
/// callout Border; warnings are advice, so the user decides when they are done reading. The content is placed
/// next to a close button styled like the shell notices. A click hides the callout until its content changes
/// (the bound IsVisible source, such as the selected network or the next payment, or its own text), until its
/// sheet is opened again, or until the screen is rebuilt.</summary>
public static class CloseButtons
{
    public static readonly AttachedProperty<bool> EnabledProperty =
        AvaloniaProperty.RegisterAttached<Border, bool>("Enabled", typeof(CloseButtons));

    private const string WrapperTag = "dismissable";

    static CloseButtons()
    {
        EnabledProperty.Changed.AddClassHandler<Border>((border, e) =>
        {
            border.Loaded -= OnLoaded;
            if (e.GetNewValue<bool>())
            {
                border.Loaded += OnLoaded;
                if (border.IsLoaded)
                {
                    AddCloseButton(border);
                }
            }
        });
    }

    public static bool GetEnabled(Border border) => border.GetValue(EnabledProperty);

    public static void SetEnabled(Border border, bool value) => border.SetValue(EnabledProperty, value);

    /// <summary>Gets the close button that <see cref="AddCloseButton"/> placed on <paramref name="border"/>, or
    /// null.</summary>
    internal static Button? CloseButtonOf(Border border) =>
        border.Child is Grid { Tag: WrapperTag } grid ? grid.Children.OfType<Button>().LastOrDefault() : null;

    private static void OnLoaded(object? sender, RoutedEventArgs e)
    {
        if (sender is Border border)
        {
            AddCloseButton(border);
        }
    }

    private static void AddCloseButton(Border border)
    {
        if (!GetEnabled(border) || border.Child is not { } content || content is Grid { Tag: WrapperTag })
        {
            return;
        }

        var button = new Button
        {
            Margin = new Thickness(10, -4, -6, -4),
            Padding = new Thickness(6),
            VerticalAlignment = VerticalAlignment.Top,
            Content = new Icon
            {
                Data = border.TryFindResource("IconClose", out object? icon) ? icon as Geometry : null,
                Width = 14,
                Height = 14,
            },
        };
        button.Classes.Add("ghost");
        button.Classes.Add("icon");
        ToolTip.SetTip(button, "Close");
        AutomationProperties.SetName(button, "Close this message");
        if (AutomationProperties.GetAutomationId(border) is { Length: > 0 } id)
        {
            AutomationProperties.SetAutomationId(button, id + ".Dismiss");
        }

        // Reads the effective value rather than a local one, so a binding on IsVisible survives and
        // shows the callout again when its source changes.
        button.Click += (_, _) => Dismiss(border);

        border.Child = null;
        var wrapper = new Grid { Tag = WrapperTag, ColumnDefinitions = new ColumnDefinitions("*,Auto") };
        wrapper.Children.Add(content);
        Grid.SetColumn(button, 1);
        wrapper.Children.Add(button);
        border.Child = wrapper;
    }

    // The change each closed callout waits for before it returns.
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<Border, List<IDisposable>> Watching = new();

    /// <summary>Hides the callout until there is something new to say. That happens when its content changes (another
    /// lookalike, another fee) or when an ancestor is hidden and shown again (a sheet reopened for the next payment). A
    /// callout bound to a condition then asks its binding again, and an unbound one simply returns. The callout can be
    /// closed again every time.</summary>
    private static void Dismiss(Border border)
    {
        StopWatching(border);
        var watches = new List<IDisposable>();

        // A callout with a condition is shown again by its own binding when the bound property is raised again. An
        // unconditional callout watches its own text instead. Bound callouts do not watch text, because a countdown
        // changes every second and must stay closed once closed.
        if (Avalonia.Data.BindingOperations.GetBindingExpressionBase(border, Visual.IsVisibleProperty) is null)
        {
            foreach (TextBlock text in border.GetVisualDescendants().OfType<TextBlock>())
            {
                watches.Add(text.GetObservable(TextBlock.TextProperty).Subscribe(new Changes<string?>(() => Reshow(border))));
            }
        }

        var callout = new WeakReference<Border>(border);
        for (Visual? above = border.GetVisualParent(); above is not null; above = above.GetVisualParent())
        {
            watches.Add(WatchAncestor(above, callout));
        }

        watches.Add(border.GetObservable(Visual.IsVisibleProperty).Subscribe(new Changes<bool>(visible =>
        {
            if (visible)
            {
                StopWatching(border); // the binding brings it back, so nothing else is watched
            }
        })));

        Watching.AddOrUpdate(border, watches);
        border.SetCurrentValue(Visual.IsVisibleProperty, false);
    }

    /// <summary>Shows the callout again once <paramref name="above"/> has been hidden and shown. The window and the other
    /// ancestors that outlive a screen hold this watch, so it holds the callout weakly: a screen that is gone is not kept
    /// alive by a callout closed on it, and the watch of a callout that is gone ends at the next change. While the callout
    /// lives, it returns exactly as before.</summary>
    private static IDisposable WatchAncestor(Visual above, WeakReference<Border> callout)
    {
        bool hidden = false;
        IDisposable? watch = null;
        watch = above.GetObservable(Visual.IsVisibleProperty).Subscribe(new Changes<bool>(visible =>
        {
            if (!callout.TryGetTarget(out Border? border))
            {
                watch?.Dispose();
                return;
            }

            if (!visible)
            {
                hidden = true;
            }
            else if (hidden)
            {
                Reshow(border);
            }
        }));
        return watch;
    }

    private static void Reshow(Border border)
    {
        StopWatching(border);
        if (Avalonia.Data.BindingOperations.GetBindingExpressionBase(border, Visual.IsVisibleProperty) is { } binding)
        {
            binding.UpdateTarget(); // visible again only if its binding still says so
        }
        else
        {
            border.SetCurrentValue(Visual.IsVisibleProperty, true);
        }
    }

    private static void StopWatching(Border border)
    {
        if (Watching.TryGetValue(border, out List<IDisposable>? watches))
        {
            Watching.Remove(border);
            foreach (IDisposable watch in watches)
            {
                watch.Dispose();
            }
        }
    }

    /// <summary>Invokes the callback on every change after the initial value.</summary>
    private sealed class Changes<T>(Action<T> onChange) : IObserver<T>
    {
        private bool _started;

        public Changes(Action changed)
            : this(_ => changed())
        {
        }

        public void OnNext(T value)
        {
            if (_started)
            {
                onChange(value);
            }

            _started = true;
        }

        public void OnError(Exception error)
        {
        }

        public void OnCompleted()
        {
        }
    }
}
