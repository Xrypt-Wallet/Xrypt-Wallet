using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views.Wallet;

public partial class HistoryTab : UserControl
{
    private WalletViewModel? _vm;

    public HistoryTab() => InitializeComponent();

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        Unwatch();
        if (TopLevel.GetTopLevel(this) is not null)
        {
            Watch();
        }

        ShowLayout();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Watch();
        ShowLayout();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        Unwatch();
    }

    private void Watch()
    {
        Unwatch();
        _vm = DataContext as WalletViewModel;
        if (_vm is not null)
        {
            _vm.PropertyChanged += OnViewModelChanged;
        }
    }

    private void Unwatch()
    {
        if (_vm is not null)
        {
            _vm.PropertyChanged -= OnViewModelChanged;
            _vm = null;
        }
    }

    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(WalletViewModel.HistoryDetailed))
        {
            ShowLayout();
        }
    }

    /// <summary>Builds the two-line rows or the detailed ledger (Settings, Appearance), only the one in use.</summary>
    private void ShowLayout()
    {
        string key = (DataContext as WalletViewModel)?.HistoryDetailed == true ? "LedgerRow" : "ConciseRow";
        if (Resources.TryGetValue(key, out object? template) && template is IDataTemplate rows && !ReferenceEquals(HistoryList.ItemTemplate, rows))
        {
            HistoryList.ItemTemplate = rows;
        }
    }

    /// <summary>Opens the details of a row on a click anywhere on it (the chevron button does the
    /// same for the keyboard and screen readers). Clicks on the buttons of the row belong to those
    /// buttons.</summary>
    private void Row_Tapped(object? sender, TappedEventArgs e)
    {
        if (e.Source is Visual source && source.FindAncestorOfType<Button>(includeSelf: true) is not null)
        {
            return;
        }

        if ((sender as Control)?.DataContext is HistoryRow row && DataContext is WalletViewModel vm)
        {
            vm.ToggleRowCommand.Execute(row);
        }
    }
}
