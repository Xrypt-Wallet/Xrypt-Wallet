using System.Collections.Specialized;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace Xrypt.App.Controls;

/// <summary>Set <c>c:LongList.Threshold="150"</c> on a list that scrolls by itself (the <c>scrolling</c> class, see
/// App.axaml). Up to that many items it stays a plain list with every row present, so Tab reaches all of them. Beyond
/// that it gets the <c>long</c> class and virtualized rows, so a history or address book of thousands draws only the
/// visible rows. A virtualized list holds only those rows and Tab can reach only existing rows, which is why a short
/// list is not virtualized.</summary>
public static class LongList
{
    public static readonly AttachedProperty<int> ThresholdProperty =
        AvaloniaProperty.RegisterAttached<ItemsControl, ItemsControl, int>("Threshold", defaultValue: int.MaxValue);

    private sealed class Watch(ItemsControl list)
    {
        private INotifyCollectionChanged? _source;

        public void Attach()
        {
            Detach();
            _source = list.ItemsSource as INotifyCollectionChanged;
            if (_source is not null)
            {
                _source.CollectionChanged += OnChanged;
            }

            Update();
        }

        public void Detach()
        {
            if (_source is not null)
            {
                _source.CollectionChanged -= OnChanged;
                _source = null;
            }
        }

        private void OnChanged(object? sender, NotifyCollectionChangedEventArgs e) => Update();

        private bool _checking;

        /// <summary>Makes a list that grows past the threshold long at once (rather than building the later rows one by
        /// one), and reconsiders one that falls back only once the change completes, because a list is rebuilt by
        /// emptying and refilling it and a long one must not turn plain and then long again in between.</summary>
        public void Update()
        {
            bool isLong = list.Classes.Contains("long");
            bool wantLong = list.ItemCount > GetThreshold(list);
            if (wantLong && !isLong)
            {
                list.Classes.Set("long", true);
            }
            else if (!wantLong && isLong && !_checking)
            {
                _checking = true;
                Dispatcher.UIThread.Post(() =>
                {
                    _checking = false;
                    list.Classes.Set("long", list.ItemCount > GetThreshold(list));
                }, DispatcherPriority.Background);
            }
        }
    }

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<ItemsControl, Watch> Watches = new();

    static LongList()
    {
        ThresholdProperty.Changed.AddClassHandler<ItemsControl>((list, _) =>
        {
            Watch watch = Watches.GetValue(list, l => new Watch(l));
            list.AttachedToVisualTree -= OnAttached;
            list.DetachedFromVisualTree -= OnDetached;
            list.PropertyChanged -= OnListChanged;
            list.AttachedToVisualTree += OnAttached;
            list.DetachedFromVisualTree += OnDetached;
            list.PropertyChanged += OnListChanged;
            if (list.IsAttachedToVisualTree())
            {
                watch.Attach();
            }
        });
    }

    public static int GetThreshold(ItemsControl list) => list.GetValue(ThresholdProperty);

    public static void SetThreshold(ItemsControl list, int value) => list.SetValue(ThresholdProperty, value);

    private static void OnAttached(object? sender, Avalonia.VisualTreeAttachmentEventArgs e)
    {
        if (sender is ItemsControl list && Watches.TryGetValue(list, out Watch? watch))
        {
            watch.Attach();
        }
    }

    private static void OnDetached(object? sender, Avalonia.VisualTreeAttachmentEventArgs e)
    {
        if (sender is ItemsControl list && Watches.TryGetValue(list, out Watch? watch))
        {
            watch.Detach();
        }
    }

    /// <summary>Watches the new source of a list that was given another one (the view model
    /// changed).</summary>
    private static void OnListChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == ItemsControl.ItemsSourceProperty && sender is ItemsControl list && list.IsAttachedToVisualTree()
            && Watches.TryGetValue(list, out Watch? watch))
        {
            watch.Attach();
        }
    }
}
