using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Xrypt.App.ViewModels;

/// <summary>What an Export CSV writes: <paramref name="OnlyShown"/> keeps to the rows the filter and the search show,
/// <paramref name="Notes"/> adds the notes column, <paramref name="TransactionIds"/> the transaction ID column. Dates,
/// types, amounts, fees and heights are always written.</summary>
public readonly record struct HistoryCsvOptions(bool OnlyShown, bool Notes, bool TransactionIds)
{
    /// <summary>Everything in the account, with transaction IDs and without notes.</summary>
    public static HistoryCsvOptions Default => new(OnlyShown: false, Notes: false, TransactionIds: true);
}

/// <summary>The small sheet before the save dialog of Export CSV: which rows, which columns, and what the file is. Notes
/// start off, because a note is the user's own words and often says more than a payment does.</summary>
public sealed partial class HistoryExportSheetViewModel : ObservableObject
{
    public HistoryExportSheetViewModel(int allRows, int shownRows)
    {
        AllRowsText = $"Everything in this account ({Count(allRows)})";
        ShownRowsText = $"Only what the filter shows ({Count(shownRows)})";
    }

    private static string Count(int rows) => rows.ToString("N0", CultureInfo.CurrentCulture) + (rows == 1 ? " row" : " rows");

    public string AllRowsText { get; }

    public string ShownRowsText { get; }

    /// <summary>Gets or sets the rows: 0 everything in the account, 1 only what the filter shows.</summary>
    [ObservableProperty] private int _rows;

    /// <summary>Gets or sets whether the notes column is written. Off until chosen.</summary>
    [ObservableProperty] private bool _includeNotes;

    /// <summary>Gets or sets whether the transaction ID column is written.</summary>
    [ObservableProperty] private bool _includeTransactionIds = true;

    /// <summary>Raised when the user chooses Export, with the choices made.</summary>
    public event Action<HistoryCsvOptions>? Confirmed;

    /// <summary>Raised when the sheet is closed without exporting.</summary>
    public event Action? Closed;

    /// <summary>Gets the choices as options.</summary>
    public HistoryCsvOptions Options => new(OnlyShown: Rows == 1, Notes: IncludeNotes, TransactionIds: IncludeTransactionIds);

    [RelayCommand]
    private void Export() => Confirmed?.Invoke(Options);

    [RelayCommand]
    private void Close() => Closed?.Invoke();
}
