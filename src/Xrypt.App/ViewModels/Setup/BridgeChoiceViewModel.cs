using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Tor;

namespace Xrypt.App.ViewModels;

/// <summary>One entry of the bridge choice. A built-in type the installed Tor cannot serve is listed but
/// disabled.</summary>
public sealed partial class BridgeChoice(string label) : ObservableObject
{
    public string Label { get; } = label;

    [ObservableProperty] private bool _available = true;
}

/// <summary>
/// The bridges of the built-in Tor, for a network that blocks Tor: none, the obfs4, Snowflake or meek bridges built into
/// the installed Tor, or lines the user pastes. The same panel serves Settings (Network &amp; privacy) and the first-run
/// Tor setup. <see cref="ApplyCommand"/> checks the choice, saves it to settings.json on its own and restarts Tor with it;
/// Save changes in Settings takes a choice left in the panel along. Nothing is saved when the check fails, and nothing falls
/// back to Tor without bridges.
/// </summary>
public sealed partial class BridgeChoiceViewModel : ViewModelBase
{
    internal const string ReviewFirst = "Review and save Settings first.";

    internal const string ChooseFirst =
        "Xrypt could not read which bridges you use, if any. Pick them, or Not used, and press the button. Tor waits until then.";

    /// <summary>The first run shows Download &amp; install only while Tor is not installed, so it names where the button
    /// is for an install made before the transports.</summary>
    internal const string NoTransportsFirstRun =
        "This install of Tor has no bridge transports. Add them in Settings, Network & privacy, with Download & install.";

    /// <param name="idPrefix">"Settings" or "FirstRun", the start of the automation ids of the panel.</param>
    /// <param name="inspect">Whether to look at the installed Tor now; false where the panel cannot be shown (a first run
    /// on a computer with a vault), which then reads nothing.</param>
    public BridgeChoiceViewModel(string idPrefix, bool inspect = true)
    {
        IdPrefix = idPrefix;
        AppSettings s = AppServices.Instance.Settings;
        _modeIndex = Math.Max(0, IndexOf(s.TorBridgeMode));
        _pastedText = string.Join('\n', s.TorBridges);
        Choices = [new("Not used"), new("obfs4 (built in)"), new("Snowflake (built in)"), new("meek (built in)"), new("Bridges I paste")];
        if (inspect)
        {
            Refresh();
        }
    }

    public string IdPrefix { get; }

    public string ModeId => IdPrefix + ".Bridges.Mode";

    public string InfoId => IdPrefix + ".Bridges.Info";

    public string LinesId => IdPrefix + ".Bridges.Lines";

    public string ApplyId => IdPrefix + ".Bridges.Apply";

    public string ResultId => IdPrefix + ".Bridges.Result";

    public string SlowId => IdPrefix + ".Bridges.Slow";

    public TorController Tor => AppServices.Instance.Tor;

    /// <summary>Gets the five choices, in the order of <see cref="TorBridgeConfig.Modes"/>.</summary>
    public IReadOnlyList<BridgeChoice> Choices { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Pasting))]
    [NotifyPropertyChangedFor(nameof(ApplyText))]
    private int _modeIndex;

    /// <summary>Gets or sets the text of the paste box.</summary>
    [ObservableProperty] private string _pastedText;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasResult))]
    private string _result = string.Empty;

    [ObservableProperty] private bool _resultOk;

    /// <summary>Gets whether the saved choice uses bridges, so choosing Not used offers to stop.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ApplyText))]
    private bool _bridgesOn;

    /// <summary>Gets whether Tor waits for this choice (<see cref="AppSettings.BridgesUnknown"/>), so the button names Not
    /// used in words.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ApplyText))]
    private bool _choicePending;

    /// <summary>Gets whether the settings wait for review, during which nothing here is saved.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ApplyCommand))]
    private bool _needsReview;

    public bool Pasting => ModeIndex == TorBridgeConfig.Modes.Count - 1;

    public bool HasResult => Result.Length > 0;

    public string ApplyText => ModeIndex != 0 ? "Use these bridges"
        : BridgesOn ? "Stop using bridges"
        : ChoicePending ? "Use no bridges"
        : "Use these bridges";

    private bool CanApply => !NeedsReview;

    /// <summary>Raised when the choice on screen, or the saved one, changes.</summary>
    internal event Action? Changed;

    partial void OnModeIndexChanged(int value)
    {
        if (value < 0)
        {
            ModeIndex = 0; // a list that was rebuilt clears the selection
            return;
        }

        Changed?.Invoke();
    }

    partial void OnPastedTextChanged(string value) => Changed?.Invoke();

    private string Mode => TorBridgeConfig.Modes[Math.Clamp(ModeIndex, 0, TorBridgeConfig.Modes.Count - 1)];

    /// <summary>Gets whether the panel holds a choice that is not the saved one. Pasted text counts only while pasted bridges
    /// are chosen.</summary>
    internal bool Differs
    {
        get
        {
            AppSettings s = AppServices.Instance.Settings;
            return Mode != s.TorBridgeMode
                   || (Pasting && !(TorBridgeLines.Parse(PastedText) is { Ok: true } typed && typed.Lines.Select(l => l.Line).SequenceEqual(s.TorBridges, StringComparer.Ordinal)));
        }
    }

    /// <summary>Returns whether Tor may not be started now, because the panel holds a choice that Tor would not use, and says
    /// so on the result line. While the saved choice is unknown Tor does not start anyway, and says why.</summary>
    internal bool HoldsTor()
    {
        if (!Differs || AppServices.Instance.Settings.BridgesUnknown)
        {
            return false;
        }

        ResultOk = false;
        Result = string.Empty; // a message the user closed returns
        Result = $"The bridge choice on this screen is not in use yet, so Tor was not started. Press {ApplyText}{(IdPrefix == "Settings" ? " or Save changes" : string.Empty)} first.";
        return true;
    }

    /// <summary>A choice that passed the check. <paramref name="Typed"/> is the text of the box it was read from.</summary>
    internal sealed record CheckedChoice(string Mode, List<string> Lines, int? Count, string Typed);

    /// <summary>Checks the choice on screen for <paramref name="binary"/>, the tor that is to run it. Returns null, with the
    /// reason on the result line, when it cannot be used. Without a tor (empty) only pasted lines are checked, and the start
    /// of the one installed later refuses what that one cannot serve.</summary>
    internal CheckedChoice? Check(string binary)
    {
        ResultOk = false;
        Result = string.Empty; // a message the user closed returns when the same text is shown again
        string mode = Mode;
        List<string> pasted = AppServices.Instance.Settings.TorBridges;
        if (mode == TorBridgeConfig.Custom)
        {
            TorBridgeLinesResult parsed = TorBridgeLines.Parse(PastedText);
            if (!parsed.Ok)
            {
                Result = string.Join('\n', parsed.Errors);
                return null;
            }

            pasted = parsed.Lines.Select(l => l.Line).ToList();
        }

        try
        {
            int? count = binary.Length == 0 ? null : TorBridgeConfig.Resolve(mode, pasted, binary)?.Bridges.Count;
            return new CheckedChoice(mode, pasted, count, PastedText);
        }
        catch (InvalidOperationException ex)
        {
            Result = ex.Message;
            return null;
        }
    }

    /// <summary>Puts a checked choice into <paramref name="s"/>, which the caller saves. The user has chosen, none
    /// included.</summary>
    internal static void Put(CheckedChoice choice, AppSettings s) => (s.TorBridgeMode, s.TorBridges, s.BridgesUnknown) = (choice.Mode, choice.Lines, false);

    /// <summary>Shows a choice that was saved, normalized, unless other text was typed since.</summary>
    internal void ShowSaved(CheckedChoice choice)
    {
        BridgesOn = choice.Mode.Length > 0;
        ChoicePending = false;
        if (choice.Mode == TorBridgeConfig.Custom && PastedText == choice.Typed)
        {
            PastedText = string.Join('\n', choice.Lines);
        }

        Changed?.Invoke();
    }

    /// <summary>Looks at the installed Tor again (after an install, or a save of Settings): which built-in types it
    /// serves, and what the result line says before anything is applied.</summary>
    internal void Refresh()
    {
        AppSettings s = AppServices.Instance.Settings;
        NeedsReview = s.NeedsReview;
        BridgesOn = s.TorBridgeMode.Length > 0;
        ChoicePending = s.BridgesUnknown;

        string binary = Tor.ResolveBinary();
        bool installed = binary.Length > 0 && TorInstaller.IsInstallerManaged(binary);
        // Not the full check, which hashes tor and lyrebird (tens of megabytes) on this thread each time Settings opens;
        // Tor's start runs it before it uses them.
        TorTransportSet? set = installed ? TorInstaller.TransportsShownFor(binary) : null;
        for (int i = 1; i <= 3; i++)
        {
            string mode = TorBridgeConfig.Modes[i];
            Choices[i].Available = binary.Length == 0 // the Tor to be installed brings them
                                   || (set is not null && set.Available.Contains(TorTransports.TransportOf(mode))
                                       && set.BuiltIn.TryGetValue(mode, out IReadOnlyList<string>? lines)
                                       && lines.Any(l => TorBridgeLines.ParseLine(l, out _) is { } b && b.Transport == TorTransports.TransportOf(mode)));
        }

        bool builtInChosen = s.TorBridgeMode is TorBridgeConfig.Obfs4 or TorBridgeConfig.Snowflake or TorBridgeConfig.Meek;
        bool pastedTransports = s.TorBridgeMode == TorBridgeConfig.Custom
                                && s.TorBridges.Exists(l => TorBridgeLines.ParseLine(l, out _) is { Transport.Length: > 0 });
        ResultOk = false;
        Result = NeedsReview ? ReviewFirst
            : installed && set is null && !TorInstaller.RecordsTransports(binary) ? (IdPrefix == "FirstRun" ? NoTransportsFirstRun : TorBridgeConfig.NoTransports)
            : binary.Length > 0 && !installed && (builtInChosen || pastedTransports) ? TorBridgeConfig.OwnTorRefused
            : ChoicePending ? ChooseFirst
            : string.Empty;
    }

    /// <summary>Checks the choice against the installed Tor, saves it to settings.json and restarts Tor with it when Tor is
    /// the saved route. A choice that fails the check, or a save that fails, changes nothing.</summary>
    [RelayCommand(CanExecute = nameof(CanApply))]
    private void Apply()
    {
        AppSettings s = AppServices.Instance.Settings;
        ResultOk = false;
        Result = string.Empty; // a message the user closed returns when the same text is shown again
        if (s.NeedsReview)
        {
            NeedsReview = true;
            Result = ReviewFirst;
            return;
        }

        string binary = Tor.ResolveBinary();
        if (Check(binary) is not { } choice)
        {
            return;
        }

        (string modeBefore, List<string> linesBefore, bool unknownBefore) = (s.TorBridgeMode, s.TorBridges, s.BridgesUnknown);
        Put(choice, s);
        try
        {
            AppServices.Instance.SaveSettings();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            (s.TorBridgeMode, s.TorBridges, s.BridgesUnknown) = (modeBefore, linesBefore, unknownBefore);
            Log.Warn("Saving settings failed: " + ex.GetType().Name);
            Result = "settings.json could not be saved, so nothing changed: " + ex.Message;
            return;
        }

        Log.Info("Tor bridges were changed in the bridge panel.");
        ShowSaved(choice);
        ResultOk = true;
        if (binary.Length == 0)
        {
            Result = choice.Mode.Length == 0 ? "Saved. Tor starts without bridges."
                : s.StayOffline ? "Saved. Tor starts through these bridges once it is installed and Built-in Tor is saved."
                : "Saved. Tor starts through these bridges once it is installed.";
            return;
        }

        bool restart = s.UseBuiltInTor && !s.StayOffline; // No connection keeps Tor off, whatever was saved under it
        string count = choice.Count is not { } bridges ? string.Empty
            : bridges.ToString(CultureInfo.InvariantCulture) + (bridges == 1 ? " bridge" : " bridges");
        Result = (choice.Count is null, restart) switch
        {
            (false, true) => $"Saved. Tor restarts through {count}.",
            (false, false) => $"Saved. Tor starts through {count} once Built-in Tor is saved.",
            (true, true) => "Saved. Tor restarts without bridges.",
            (true, false) => "Saved. Tor starts without bridges.",
        };

        if (restart)
        {
            _ = RestartTorAsync();
        }
    }

    private async Task RestartTorAsync()
    {
        try
        {
            await Tor.RestartAsync();
        }
        catch (TorNotReadyException)
        {
            // the status line says why
        }
    }

    private static int IndexOf(string mode)
    {
        for (int i = 0; i < TorBridgeConfig.Modes.Count; i++)
        {
            if (TorBridgeConfig.Modes[i] == mode)
            {
                return i;
            }
        }

        return 0;
    }
}
