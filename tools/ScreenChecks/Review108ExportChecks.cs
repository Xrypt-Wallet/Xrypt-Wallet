using Avalonia.Controls;
using Avalonia.Input;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Files;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks of 1.0.8 (U5): the sheet before Export CSV, and the question about a synced folder for the file.</summary>
internal static partial class Program
{
    private static void CheckReview108Export(string outDir) => CheckHistoryExportSheet(outDir);

    /// <summary>Counts the data rows of a CSV text.</summary>
    private static int CsvRows(string csv) => csv.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length - 1;

    /// <summary>The sheet before Export CSV: drawn in every theme, notes off and IDs on by default, each choice changes the
    /// file as said (rows, the two columns), formula escaping is kept, Esc and the close button export nothing, and the
    /// question about a synced folder has the lighter text and no encrypted button.</summary>
    private static void CheckHistoryExportSheet(string outDir)
    {
        var failed = new List<string>();
        string formula = "=HYPERLINK(\"http://example.invalid\")";
        try
        {
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                string suffix = SuffixOf(theme);
                WalletProfile profile = SampleProfile();
                profile.Wallets[0].TxNotes[SampleTxId(5)] = formula;
                profile.Wallets[0].TxNotes[SampleTxId(1)] = "-2+3";
                WalletViewModel vm = Fill(ProfileViewModel.ForPreview(profile).Start());
                Window window = ShowWallet(vm);
                try
                {
                    var asked = new List<HistoryCsvOptions>();
                    vm.ExportHistoryRequested += asked.Add;
                    vm.GoToTab(2);
                    Settle();
                    vm.ExportHistoryCommand.Execute(null);
                    Settle();
                    HistoryExportSheetViewModel? sheet = vm.ExportSheet;
                    bool shown = sheet is not null && Visible(window, "HistoryExport.Sheet");
                    bool defaults = sheet is { Rows: 0, IncludeNotes: false, IncludeTransactionIds: true } && sheet.Options == HistoryCsvOptions.Default;
                    bool plainSaid = TextOf(window, "HistoryExport.Plain") == "The file is plain text. Anyone who gets it sees this payment history.";
                    string focused = IdOf(TopLevel.GetTopLevel(window)?.FocusManager?.GetFocusedElement());
                    if (!shown || !defaults || !plainSaid || focused != "HistoryExport.Rows.All")
                    {
                        failed.Add($"{theme}: sheet shown={shown}, defaults (notes off, IDs on, all rows)={defaults}, the plain-text sentence={plainSaid}, focus on '{focused}'");
                        continue;
                    }

                    MeasureText(window, theme, "plain-text sentence", "HistoryExport.Plain", failed);
                    SaveFrame(window, outDir, "history-export-sheet" + suffix);
                    CheckAccessibleNames("history-export-sheet" + suffix, window);

                    if (theme == AppTheme.Dark)
                    {
                        // Esc and the close button export nothing.
                        Press(window, PhysicalKey.Escape);
                        Pump(300);
                        bool escaped = vm.ExportSheet is null && asked.Count == 0 && !Visible(window, "HistoryExport.Sheet");
                        vm.ExportHistoryCommand.Execute(null);
                        Settle();
                        Click(window, "HistoryExport.Close");
                        Pump(300);
                        bool closed = vm.ExportSheet is null && asked.Count == 0;
                        if (!escaped || !closed)
                        {
                            failed.Add($"Esc closes without exporting={escaped}, the close button={closed}");
                        }

                        // The default export: everything, IDs, no notes.
                        vm.ExportHistoryCommand.Execute(null);
                        Settle();
                        Click(window, "HistoryExport.Export");
                        Pump(200);
                        string everything = vm.BuildHistoryCsv(asked.Count == 1 ? asked[0] : null);
                        string[] lines = everything.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r')).ToArray();
                        bool header = lines[0] == "date,type,amount_xmr,fee_xmr,height,txid";
                        bool noNotes = !everything.Contains("Rent, March", StringComparison.Ordinal) && !everything.Contains("HYPERLINK", StringComparison.Ordinal)
                                       && lines.Skip(1).All(l => l.Split(',').Length == 6);
                        bool allRows = lines.Length - 1 == vm.History.Count && lines.Skip(1).Any(l => l.Contains(SampleTxId(2), StringComparison.Ordinal));
                        if (asked.Count != 1 || asked[0] != HistoryCsvOptions.Default || !header || !noNotes || !allRows)
                        {
                            failed.Add($"default export: asked {asked.Count}x, header ok={header}, no notes={noNotes}, every row={allRows}, header '{lines[0]}'");
                        }

                        // Notes on: the column, the quoting, and the formula escaping kept.
                        string withNotes = vm.BuildHistoryCsv(new HistoryCsvOptions(OnlyShown: false, Notes: true, TransactionIds: true));
                        bool column = withNotes.StartsWith("date,type,amount_xmr,fee_xmr,height,txid,note", StringComparison.Ordinal);
                        bool quoted = withNotes.Contains("\"Rent, March\"", StringComparison.Ordinal);
                        bool escapedFormula = withNotes.Contains("\"'=HYPERLINK(\"\"http://example.invalid\"\")\"", StringComparison.Ordinal)
                                              && withNotes.Contains(",'-2+3", StringComparison.Ordinal) && !withNotes.Contains(",=HYPERLINK", StringComparison.Ordinal);
                        if (!column || !quoted || !escapedFormula)
                        {
                            failed.Add($"notes on: column={column}, a comma quoted={quoted}, formula escaped={escapedFormula}");
                        }

                        // IDs off: no column and no ID anywhere. Both off: five columns only.
                        string noIds = vm.BuildHistoryCsv(new HistoryCsvOptions(false, Notes: true, TransactionIds: false));
                        string neither = vm.BuildHistoryCsv(new HistoryCsvOptions(false, Notes: false, TransactionIds: false));
                        bool idsGone = noIds.StartsWith("date,type,amount_xmr,fee_xmr,height,note", StringComparison.Ordinal) && !noIds.Contains(SampleTxId(2), StringComparison.Ordinal)
                                       && neither.Split('\n')[0].TrimEnd('\r') == "date,type,amount_xmr,fee_xmr,height";
                        if (!idsGone || neither.Contains(SampleTxId(2), StringComparison.Ordinal) || neither.Contains("Rent", StringComparison.Ordinal))
                        {
                            failed.Add($"IDs off: column and IDs gone={idsGone}");
                        }

                        // Only what the filter shows.
                        vm.HistoryFilter = 1; // incoming
                        Settle();
                        string shownOnly = vm.BuildHistoryCsv(new HistoryCsvOptions(OnlyShown: true, Notes: false, TransactionIds: true));
                        string wholeAccount = vm.BuildHistoryCsv(new HistoryCsvOptions(OnlyShown: false, Notes: false, TransactionIds: true));
                        bool filtered = vm.History.Count > 0 && CsvRows(shownOnly) == vm.History.Count && CsvRows(wholeAccount) > vm.History.Count
                                        && vm.History.All(r => shownOnly.Contains(r.TxId, StringComparison.Ordinal));
                        vm.ExportHistoryCommand.Execute(null);
                        Settle();
                        bool counts = vm.ExportSheet is { } s && s.AllRowsText.StartsWith("Everything in this account (", StringComparison.Ordinal)
                                      && s.ShownRowsText.Contains($"({vm.History.Count} row", StringComparison.Ordinal);
                        if (!filtered || !counts)
                        {
                            failed.Add($"only what the filter shows: file has the shown rows only={filtered} ({CsvRows(shownOnly)} of {vm.History.Count}, whole {CsvRows(wholeAccount)}), the sheet counts them={counts}");
                        }

                        Press(window, PhysicalKey.Escape);
                        Pump(200);
                        vm.HistoryFilter = 0;
                    }

                    // The question about a synced folder for the file: lighter text, no encrypted button. In the real flow the
                    // export sheet has closed by then (confirming it closes it), so it is closed here too.
                    if (vm.ExportSheet is not null)
                    {
                        Press(window, PhysicalKey.Escape);
                        Pump(300);
                    }

                    Task<SyncChoice> question = vm.HistorySync.AskAsync(new SyncedFolder("Dropbox", "/home/kim/Dropbox"), isSeedBackup: false);
                    Settle();
                    string said = TextOf(window, "Sync.Text");
                    bool lighter = said.Contains("kept in sync by Dropbox", StringComparison.Ordinal) && said.Contains("lists your payments", StringComparison.Ordinal)
                                   && !said.Contains("seed", StringComparison.Ordinal) && !said.Contains('\u2014') && Visible(window, "Sync.SaveHere") && !Visible(window, "Sync.SaveEncrypted");
                    if (!lighter)
                    {
                        failed.Add($"{theme}: the history question: '{said}', encrypted button shown={Visible(window, "Sync.SaveEncrypted")}");
                    }

                    MeasureText(window, theme, "history question", "Sync.Text", failed);
                    SaveFrame(window, outDir, "history-sync-question" + suffix);
                    Press(window, PhysicalKey.Escape);
                    Pump(300);
                    if (!question.IsCompleted || question.Result != SyncChoice.ChooseAnother || Visible(window, "Sync.Question"))
                    {
                        failed.Add($"{theme}: Esc on the history question: answered={question.IsCompleted}");
                    }

                    // The wallet leaving the screen while the question is open answers it as Choose another folder.
                    if (theme == AppTheme.Dark)
                    {
                        Task<SyncChoice> open = vm.HistorySync.AskAsync(new SyncedFolder("Dropbox", "/home/kim/Dropbox"), isSeedBackup: false);
                        Settle();
                        window.Close();
                        Settle();
                        if (!open.IsCompleted || open.Result != SyncChoice.ChooseAnother)
                        {
                            failed.Add("the wallet left the screen with the history question open: it stayed unanswered");
                        }
                    }
                }
                finally
                {
                    window.Close();
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0,
            "Export CSV sheet ok: notes off and IDs on by default, each choice changes the file as said, formula escaping kept, Esc and close export nothing, the synced question is lighter, every theme.",
            "Export CSV sheet: " + string.Join("; ", failed));
    }
}
