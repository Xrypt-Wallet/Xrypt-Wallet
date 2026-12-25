using System.Security.Cryptography;
using Avalonia;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Files;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Tor;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the bridges of the built-in Tor: the settings that keep them, the bridge panel of Settings and of the
/// first-run Tor setup in each of its states and in every theme, Use these bridges saving and restarting Tor on its own,
/// and the status, the slow hint and the timeout of a start through bridges.</summary>
internal static partial class Program
{
    // Sample bridges, in the form Tor Project gives them, on documentation addresses only.
    private const string SampleBridgeFp = "0123456789ABCDEF0123456789ABCDEF01234567";
    private const string SampleBridgeCert = "c2FtcGxlIGNlcnQgZm9yIHRoZSBYcnlwdCBzY3JlZW4gY2hlY2tzLCBub3QgYSBicmlkZ2U";

    private static string SampleObfs4(int n) => $"obfs4 192.0.2.{n}:443 {SampleBridgeFp} cert={SampleBridgeCert} iat-mode=0";

    /// <summary>A pt_config.json in the layout of the Tor Expert Bundle's, with seven obfs4, two Snowflake and one meek
    /// bridge on documentation addresses.</summary>
    private static string SamplePtConfig(string lyrebird) =>
        "{\n  \"recommendedDefault\" : \"obfs4\",\n  \"pluggableTransports\" : {\n" +
        $"    \"lyrebird\" : \"ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel exec ${{pt_path}}{lyrebird}\",\n" +
        $"    \"snowflake\": \"ClientTransportPlugin snowflake exec ${{pt_path}}{lyrebird}\"\n  }},\n  \"bridges\" : {{\n" +
        "    \"meek\" : [\"meek_lite 192.0.2.20:80 url=https://cdn.example.org front=www.example.com utls=HelloRandomizedALPN\"],\n" +
        "    \"obfs4\" : [" + string.Join(", ", Enumerable.Range(11, 7).Select(n => "\"" + SampleObfs4(n) + "\"")) + "],\n" +
        $"    \"snowflake\" : [\"snowflake 192.0.2.3:80 {SampleBridgeFp} url=https://cdn.example.org/ fronts=www.example.com\", " +
        $"\"snowflake 192.0.2.4:80 {SampleBridgeFp} url=https://cdn.example.org/ fronts=www.example.com\"]\n  }}\n}}\n";

    private static string SampleTorDir => Path.Combine(AppServices.Instance.TorInstallRoot, "v16.0.4");

    /// <summary>Lays out an install of Tor in the throwaway profile as the installer leaves it, with or without the bridge
    /// transports, so the panel finds the install's own bridges. Nothing here runs it.</summary>
    private static string PlaceSampleTor(bool transports)
    {
        RemoveSampleTor();
        string dir = RestrictedFiles.EnsureDirectory(SampleTorDir);
        string tor = Path.Combine(dir, TorInstaller.TorFileName);
        File.WriteAllText(tor, "a stand-in for tor; the checks never run it\n");
        string Hash(string file) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file))).ToLowerInvariant();
        string manifest = "{\"torSha256\":\"" + Hash(tor) + "\"";
        if (transports)
        {
            string folder = RestrictedFiles.EnsureDirectory(Path.Combine(dir, TorTransports.FolderName));
            string lyrebird = Path.Combine(folder, TorTransports.LyrebirdFileName);
            string config = Path.Combine(folder, TorTransports.ConfigName);
            File.WriteAllText(lyrebird, "a stand-in for lyrebird\n");
            File.WriteAllText(config, SamplePtConfig(TorTransports.LyrebirdFileName));
            manifest += ",\"transports\":{\"" + TorTransports.LyrebirdFileName + "\":\"" + Hash(lyrebird) + "\",\"" + TorTransports.ConfigName + "\":\"" + Hash(config) + "\"}";
        }

        File.WriteAllText(Path.Combine(dir, "install.json"), manifest + "}");
        return tor;
    }

    private static void RemoveSampleTor()
    {
        try
        {
            if (Directory.Exists(SampleTorDir))
            {
                Directory.Delete(SampleTorDir, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Failures.Add("the sample Tor install could not be removed: " + ex.Message);
        }
    }

    /// <summary>Builds Settings on the Tor panel with the bridges of a built-in type in use, Tor connected through them
    /// (shot settings-tor-bridges).</summary>
    private static ViewModelBase SettingsTorBridges()
    {
        AppSettings app = AppServices.Instance.Settings;
        (string mode, List<string> lines) = (app.TorBridgeMode, app.TorBridges);
        PlaceSampleTor(transports: true);
        try
        {
            (app.TorBridgeMode, app.TorBridges) = (TorBridgeConfig.Obfs4, []);
            AppServices.Instance.Tor.ShowForPreview(TorState.Ready, 100, "", "127.0.0.1:61442", bridges: true);
            var vm = new SettingsViewModel { NetworkMode = 1, Section = SettingsSection.Network };
            vm.TorBinaryHint = @"Detected Tor path: C:\ProgramData\Xrypt\tor\v16.0.4\tor.exe";
            vm.Bridges.ResultOk = true;
            vm.Bridges.Result = "Saved. Tor restarts through 7 bridges.";
            return vm;
        }
        finally
        {
            (app.TorBridgeMode, app.TorBridges) = (mode, lines);
            RemoveSampleTor();
        }
    }

    /// <summary>Builds Settings with pasted lines that fail the check, and the messages (shot
    /// settings-tor-bridges-error).</summary>
    private static ViewModelBase SettingsTorBridgesError()
    {
        PlaceSampleTor(transports: true);
        try
        {
            AppServices.Instance.Tor.ShowForPreview(TorState.Failed, 0, TorController.BridgeTimeout, bridges: true);
            var vm = new SettingsViewModel { NetworkMode = 1, Section = SettingsSection.Network };
            vm.TorBinaryHint = @"Detected Tor path: C:\ProgramData\Xrypt\tor\v16.0.4\tor.exe";
            vm.Bridges.ModeIndex = 4;
            vm.Bridges.PastedText = SampleObfs4(21) + "\nobfs4 192.0.2.22:443 " + SampleBridgeFp + "\nbridge.example.org:443\nobfs3 192.0.2.23:443";
            vm.Bridges.Result = string.Join('\n', TorBridgeLines.Parse(vm.Bridges.PastedText).Errors);
            return vm;
        }
        finally
        {
            RemoveSampleTor();
        }
    }

    /// <summary>Builds the setup card of a first run whose Tor did not connect through the bridges chosen (shot
    /// startup-bridges).</summary>
    private static ViewModelBase StartupBridges()
    {
        AppSettings app = AppServices.Instance.Settings;
        (string mode, List<string> lines) = (app.TorBridgeMode, app.TorBridges);
        PlaceSampleTor(transports: true);
        try
        {
            (app.TorBridgeMode, app.TorBridges) = (TorBridgeConfig.Snowflake, []);
            AppServices.Instance.Tor.ShowForPreview(TorState.Failed, 0, TorController.BridgeTimeout, bridges: true);
            var vm = new StartupViewModel(preview: true)
            {
                Status = "monero-wallet-rpc is required.",
                Checking = false,
                CanContinue = true,
                NeedsBackend = true,
            };
            vm.Route.TorInstalled = true;
            return vm;
        }
        finally
        {
            (app.TorBridgeMode, app.TorBridges) = (mode, lines);
            RemoveSampleTor();
        }
    }

    private static void CheckTorBridges(string outDir)
    {
        var failed = new List<string>();
        AppSettings app = AppServices.Instance.Settings;
        TorController tor = AppServices.Instance.Tor;
        Func<string, string, int, int[], TorProcess> newProcess = tor.NewProcess;
        (bool torWas, string proxyWas, string pathWas, string modeWas, List<string> linesWas) =
            (app.UseBuiltInTor, app.ProxyAddress, app.TorBinaryPath, app.TorBridgeMode, app.TorBridges);
        string settingsPath = AppServices.Instance.SettingsPath;
        string? fileWas = File.Exists(settingsPath) ? File.ReadAllText(settingsPath) : null;
        try
        {
            CheckBridgeSettingsFile(failed);
            CheckBridgePanels(outDir, failed);
            CheckBridgeApply(failed);
            CheckBridgeStatus(failed);
        }
        finally
        {
            tor.NewProcess = newProcess;
            tor.ShowForPreview(TorState.Off);
            (app.UseBuiltInTor, app.ProxyAddress, app.TorBinaryPath, app.TorBridgeMode, app.TorBridges) = (torWas, proxyWas, pathWas, modeWas, linesWas);
            app.ConfirmReview();
            AppSettings.Load(Path.Combine(Path.GetTempPath(), "xrt-no-such-settings-" + Guid.NewGuid().ToString("N") + ".json"));
            RemoveSampleTor();
            if (fileWas is null)
            {
                File.Delete(settingsPath);
            }
            else
            {
                File.WriteAllText(settingsPath, fileWas);
            }

            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0,
            "Tor bridges ok: settings.json keeps the bridges normalized and holds Tor back on a bad line; the panel in Settings and in the first run shows each state readably and inside its card in every theme; Use these bridges checks, saves and restarts Tor on its own and leaves Save changes alone; a start through bridges says so, warns after a minute and times out with the bridge text.",
            "Tor bridges: " + string.Join("; ", failed.Distinct().Take(30)));
    }

    /// <summary>Checks what settings.json keeps: the bridges round trip normalized, a value of the wrong type loses only
    /// itself, and a pasted line that fails the check, or a choice Xrypt does not know, is dropped and holds Tor back until
    /// Settings are reviewed and saved, while a save meanwhile leaves the file's bridges as they were.</summary>
    private static void CheckBridgeSettingsFile(List<string> failed)
    {
        string dir = Directory.CreateTempSubdirectory("xrtbridges_").FullName;
        string path = Path.Combine(dir, "settings.json");
        const string Route = "\"UseBuiltInTor\": true, \"ProxyAddress\": \"\"";
        AppSettings Read(string json)
        {
            File.WriteAllText(path, "{ " + Route + ", " + json + " }");
            File.Delete(path + ".bad");
            return AppSettings.Load(path);
        }

        try
        {
            var saved = new AppSettings { UseBuiltInTor = true, TorBridgeMode = TorBridgeConfig.Custom, TorBridges = ["192.0.2.30:9001", SampleObfs4(41)] };
            saved.Save(path);
            AppSettings back = AppSettings.Load(path);
            if (back.TorBridgeMode != TorBridgeConfig.Custom || !back.TorBridges.SequenceEqual(["192.0.2.30:9001", SampleObfs4(41)]) || back.NeedsReview || back.BridgesUnknown)
            {
                failed.Add($"round trip: mode '{back.TorBridgeMode}', {back.TorBridges.Count} lines, review={back.NeedsReview}");
            }

            back = Read("\"TorBridgeMode\": \"custom\", \"TorBridges\": [\"Bridge   192.0.2.30:9001\"]");
            if (!back.TorBridges.SequenceEqual(["192.0.2.30:9001"]) || back.NeedsReview)
            {
                failed.Add($"a hand-spaced line: [{string.Join("|", back.TorBridges)}], review={back.NeedsReview}");
            }

            back = Read("\"TorBridgeMode\": 5, \"TorBridges\": [\"192.0.2.30:9001\"], \"AutoLockMinutes\": 15");
            if (back.TorBridgeMode != "" || back.TorBridges.Count != 1 || back.AutoLockMinutes != 15 || !back.NeedsReview || !back.BridgesUnknown
                || !AppSettings.RecoveredDescription.Contains(nameof(AppSettings.TorBridgeMode), StringComparison.Ordinal))
            {
                failed.Add($"a mode of the wrong type: mode '{back.TorBridgeMode}', lines {back.TorBridges.Count}, review={back.NeedsReview}, unknown={back.BridgesUnknown}");
            }

            const string Bad = "\"TorBridgeMode\": \"custom\", \"TorBridges\": [\"192.0.2.30:9001\", \"obfs4 192.0.2.10:443\", \"192.0.2.31:9001\\nUseBridges 0\"]";
            back = Read(Bad);
            if (!back.TorBridges.SequenceEqual(["192.0.2.30:9001"]) || !back.NeedsReview || !back.BridgesUnknown || !File.Exists(path + ".bad"))
            {
                failed.Add($"a bad line: kept [{string.Join("|", back.TorBridges)}], review={back.NeedsReview}, unknown={back.BridgesUnknown}, copy kept={File.Exists(path + ".bad")}");
            }

            back.Save(path); // held for review: the bridges stay as the file has them
            if (!File.ReadAllText(path).Contains("obfs4 192.0.2.10:443", StringComparison.Ordinal))
            {
                failed.Add("a save during the review rewrote the bridges");
            }

            // While the bridges are unknown, Tor is not started at all: without them it would reach the network directly.
            var held = new TorController(() => dir, () => dir, () => path, () => true,
                () => new TorBridgeChoice(back.TorBridgeMode, back.TorBridges, back.NeedsReview && back.BridgesUnknown))
            {
                NewProcess = (_, _, _, _) => throw new InvalidOperationException("started"),
            };
            Task<string> start = held.EnsureStartedAsync();
            bool refused = Finished(start, 10) && start.IsFaulted && held.State == TorState.Failed && held.Detail == TorController.BridgesUnknownText;
            if (!refused)
            {
                failed.Add($"bridges unknown: Tor {held.State}, '{held.Detail}'");
            }

            back = Read("\"TorBridgeMode\": \"obfs5\"");
            if (back.TorBridgeMode != "" || !back.NeedsReview || !back.BridgesUnknown)
            {
                failed.Add($"an unknown choice: mode '{back.TorBridgeMode}', review={back.NeedsReview}");
            }

            back = Read("\"TorBridges\": [" + string.Join(", ", Enumerable.Range(1, 11).Select(n => $"\"192.0.2.{n}:443\"")) + "]");
            if (back.TorBridges.Count != 10 || !back.NeedsReview)
            {
                failed.Add($"eleven lines: kept {back.TorBridges.Count}, review={back.NeedsReview}");
            }

            back = Read("\"AutoLockMinutes\": 15"); // a file from before bridges
            if (back.TorBridgeMode != "" || back.TorBridges.Count != 0 || back.NeedsReview || back.BridgesUnknown)
            {
                failed.Add($"a file without bridges: mode '{back.TorBridgeMode}', review={back.NeedsReview}");
            }
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
            AppSettings.Load(Path.Combine(dir, "gone.json")); // the notice of a damaged file belongs to the checks above only
        }
    }

    /// <summary>One state of the bridge panel in Settings: what it is called, how to get there, and what it shows.</summary>
    private sealed record BridgeState(string Name, Action Arrange, Action<SettingsViewModel>? After, string Result, bool Paste, bool Slow, bool Apply,
        string? Status = null, bool AllThemes = false);

    /// <summary>Renders the panel of Settings in every state (dark and light, and every theme for the paste box, the result
    /// line and the slow hint) and the panel of the first run, and checks that it is shown, says what the state says, is
    /// readable, and stays inside its card.</summary>
    private static void CheckBridgePanels(string outDir, List<string> failed)
    {
        AppSettings app = AppServices.Instance.Settings;
        TorController tor = AppServices.Instance.Tor;
        string own = Path.Combine(Path.GetTempPath(), "xrt-own-tor-" + Guid.NewGuid().ToString("N"), TorInstaller.TorFileName);
        string errors = string.Join('\n', TorBridgeLines.Parse("obfs4 192.0.2.22:443\nobfs3 192.0.2.23:443").Errors);
        BridgeState[] states =
        [
            new("not-used", () => PlaceSampleTor(true), null, "", false, false, true),
            new("built-in", () => { PlaceSampleTor(true); app.TorBridgeMode = TorBridgeConfig.Obfs4; tor.ShowForPreview(TorState.Starting, 45, "Loading relay descriptors", bridges: true); },
                null, "", false, false, true, "Tor is connecting… 45% · Loading relay descriptors"),
            new("pasting", () => PlaceSampleTor(true), vm => vm.Bridges.ModeIndex = 4, "", true, false, true, AllThemes: true),
            new("pasted", () => { PlaceSampleTor(true); app.TorBridgeMode = TorBridgeConfig.Custom; app.TorBridges = ["192.0.2.30:9001", SampleObfs4(31)]; },
                vm => { vm.Bridges.ResultOk = true; vm.Bridges.Result = "Saved. Tor restarts through 2 bridges."; }, "Saved. Tor restarts through 2 bridges.", true, false, true, AllThemes: true),
            new("pasted-error", () => PlaceSampleTor(true), vm => { vm.Bridges.ModeIndex = 4; vm.Bridges.PastedText = "obfs4 192.0.2.22:443\nobfs3 192.0.2.23:443"; vm.Bridges.Result = errors; },
                errors, true, false, true, AllThemes: true),
            new("no-transports", () => { PlaceSampleTor(false); app.TorBridgeMode = TorBridgeConfig.Obfs4; }, null, TorBridgeConfig.NoTransports, false, false, true),
            new("own-tor", () =>
            {
                RemoveSampleTor();
                Directory.CreateDirectory(Path.GetDirectoryName(own)!);
                File.WriteAllText(own, "own");
                app.TorBinaryPath = own;
                app.TorBridgeMode = TorBridgeConfig.Meek;
            }, null, TorBridgeConfig.OwnTorRefused, false, false, true),
            new("review", () => { PlaceSampleTor(true); app.RequireReview("A check made these up."); }, null, BridgeChoiceViewModel.ReviewFirst, false, false, false),
            new("unknown", () => { PlaceSampleTor(true); app.BridgesUnknown = true; }, null, BridgeChoiceViewModel.ChooseFirst, false, false, true, AllThemes: true),
            new("connecting", () => { PlaceSampleTor(true); app.TorBridgeMode = TorBridgeConfig.Snowflake; tor.ShowForPreview(TorState.Starting, 10, "Connecting to pluggable transport", bridges: true, bridgesSlow: true); },
                null, "", false, true, true, "Tor is connecting… 10% · Connecting to pluggable transport", AllThemes: true),
            new("connected", () => { PlaceSampleTor(true); app.TorBridgeMode = TorBridgeConfig.Obfs4; tor.ShowForPreview(TorState.Ready, 100, "", "127.0.0.1:61442", bridges: true); },
                null, "", false, false, true, "Tor connected through bridges · SOCKS 127.0.0.1:61442"),
            new("timeout", () => { PlaceSampleTor(true); app.TorBridgeMode = TorBridgeConfig.Meek; tor.ShowForPreview(TorState.Failed, 0, TorController.BridgeTimeout, bridges: true); },
                null, "", false, false, true, TorController.BridgeTimeout),
        ];

        app.UseBuiltInTor = true; // the route the panel belongs to, so Settings has nothing unsaved
        try
        {
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                foreach (BridgeState state in states.Where(s => s.AllThemes || theme is AppTheme.Dark or AppTheme.Light))
                {
                    string where = $"{state.Name} ({theme})";
                    (string modeWas, List<string> linesWas, string pathWas) = (app.TorBridgeMode, app.TorBridges, app.TorBinaryPath);
                    tor.ShowForPreview(TorState.Off);
                    state.Arrange();
                    var vm = new SettingsViewModel { NetworkMode = 1, Section = SettingsSection.Network };
                    state.After?.Invoke(vm);
                    Window window = ShowSettings(vm);
                    try
                    {
                        ScrollToNamed(window, "Settings.Bridges.Mode", above: 200);
                        Settle();
                        BridgePanelSays(window, "Settings", state, where, failed);
                        if (state.Status is { } status && FindIn<TextBlock>(window, "Settings.TorStatus")?.Text != status)
                        {
                            failed.Add($"{where}: the status line says '{FindIn<TextBlock>(window, "Settings.TorStatus")?.Text}'");
                        }

                        bool builtIns = vm.Bridges.Choices.Skip(1).Take(3).All(c => c.Available);
                        if (builtIns != (state.Name is not ("no-transports" or "own-tor")))
                        {
                            failed.Add($"{where}: the built-in types are offered={builtIns}");
                        }

                        if (theme is AppTheme.Dark or AppTheme.Light)
                        {
                            SaveFrame(window, outDir, "bridges-" + state.Name + SuffixOf(theme));
                            CheckAccessibleNames("bridges-" + state.Name + SuffixOf(theme), window);
                        }
                    }
                    finally
                    {
                        window.Close();
                        (app.TorBridgeMode, app.TorBridges, app.TorBinaryPath) = (modeWas, linesWas, pathWas);
                        app.ConfirmReview();
                        app.BridgesUnknown = false;
                        AppSettings.Load(Path.Combine(Path.GetTempPath(), "xrt-no-such-settings-" + Guid.NewGuid().ToString("N") + ".json"));
                        RemoveSampleTor();
                    }
                }

                CheckFirstRunBridgePanel(outDir, theme, failed);
            }
        }
        finally
        {
            AppSettings.Load(Path.Combine(Path.GetTempPath(), "xrt-no-such-settings-" + Guid.NewGuid().ToString("N") + ".json"));
            AppTheme.Apply(AppTheme.Dark);
            try { Directory.Delete(Path.GetDirectoryName(own)!, recursive: true); } catch (DirectoryNotFoundException) { }
        }
    }

    /// <summary>Checks one bridge panel on screen: the choice and its note, the paste box only for pasted bridges, the
    /// result line, the slow hint and Use these bridges as the state says, readable (4.5:1) and inside the card around
    /// it.</summary>
    private static void BridgePanelSays(Window window, string prefix, BridgeState state, string where, List<string> failed)
    {
        ComboBox? mode = FindIn<ComboBox>(window, prefix + ".Bridges.Mode");
        BridgePanel? panel = mode?.FindAncestorOfType<BridgePanel>();
        if (mode is null || panel is null || !mode.IsEffectivelyVisible)
        {
            failed.Add($"{where}: the bridge panel is not shown");
            return;
        }

        TextBox? lines = FindIn<TextBox>(window, prefix + ".Bridges.Lines");
        TextBlock? result = FindIn<TextBlock>(window, prefix + ".Bridges.Result");
        TextBlock? slow = FindIn<TextBlock>(window, prefix + ".Bridges.Slow");
        Button? apply = FindIn<Button>(window, prefix + ".Bridges.Apply");
        HelpNote? note = panel.GetVisualDescendants().OfType<HelpNote>().FirstOrDefault();
        string resultSays = result is { IsEffectivelyVisible: true } ? result.Text ?? string.Empty : string.Empty;
        if ((lines?.IsEffectivelyVisible ?? false) != state.Paste || resultSays != state.Result || (slow?.IsEffectivelyVisible ?? false) != state.Slow
            || (apply?.IsEffectivelyEnabled ?? false) != state.Apply || note is null
            || Avalonia.Automation.AutomationProperties.GetAutomationId(note.InfoButton) != prefix + ".Bridges.Info")
        {
            failed.Add($"{where}: paste box shown={lines?.IsEffectivelyVisible}, result '{resultSays}', slow hint={slow?.IsEffectivelyVisible}, " +
                       $"apply enabled={apply?.IsEffectivelyEnabled}, note {(note is null ? "missing" : Avalonia.Automation.AutomationProperties.GetAutomationId(note.InfoButton))}");
        }

        void Readable(string what, TextBlock? text)
        {
            if (text is not { IsEffectivelyVisible: true } || text.Bounds.Width <= 0)
            {
                return;
            }

            (double p5, _) = MeasuredContrast(window, text);
            if (p5 < 4.5)
            {
                failed.Add($"{where}: {what} {p5:0.00}:1, needs 4.5:1");
            }
        }

        Readable("eyebrow", panel.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.Text == "BRIDGES"));
        Readable("result line", result);
        Readable("slow hint", slow);
        Readable("note", note?.GetVisualChildren().OfType<TextBlock>().FirstOrDefault());
        Readable("choice", mode.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => !string.IsNullOrEmpty(t.Text)));
        if (lines is { IsEffectivelyVisible: true } && string.IsNullOrEmpty(lines.Text))
        {
            Readable("paste box hint", lines.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.Name == "PART_Placeholder"));
        }

        // Everything stays inside the card that holds the panel, and no text runs past its own box.
        Border card = panel.GetVisualAncestors().OfType<Border>().First(b => b.Classes.Contains("inset"));
        Rect cardAt = BoxIn(card, window);
        double limit = cardAt.Right - card.Padding.Right + 0.5;
        foreach (Control part in new Control?[] { mode, lines, apply, note?.InfoButton }.OfType<Control>().Where(c => c.IsEffectivelyVisible))
        {
            if (BoxIn(part, window).Right > limit)
            {
                failed.Add($"{where}: {part.GetType().Name} reaches {BoxIn(part, window).Right:0}, the card ends at {limit:0}");
            }
        }

        foreach (TextBlock text in panel.GetVisualDescendants().OfType<TextBlock>()
                     .Where(t => t.IsEffectivelyVisible && t.Bounds.Width > 0 && !string.IsNullOrEmpty(t.Text) && !t.GetVisualAncestors().Any(a => a is TextBox or ComboBox)))
        {
            Rect at = BoxIn(text, window);
            double drawn = text.TextLayout.TextLines.Select(l => l.Start + l.Width).DefaultIfEmpty(0).Max();
            if (at.Right > limit || at.X + drawn > at.Right + 0.5)
            {
                failed.Add($"{where}: \"{text.Text![..Math.Min(30, text.Text!.Length)]}\" reaches {Math.Max(at.Right, at.X + drawn):0}, the card ends at {limit:0}");
            }
        }
    }

    /// <summary>Checks the panel on the setup card of a first run: shown while the chosen Tor is installed and not
    /// connected, with the FirstRun ids, and gone once Tor is connected.</summary>
    private static void CheckFirstRunBridgePanel(string outDir, string theme, List<string> failed)
    {
        AppSettings app = AppServices.Instance.Settings;
        TorController tor = AppServices.Instance.Tor;
        string vault = AppServices.Instance.VaultPath;
        string aside = vault + ".before-bridge-check";
        bool hadVault = File.Exists(vault);
        (bool torWas, string proxyWas, string modeWas) = (app.UseBuiltInTor, app.ProxyAddress, app.TorBridgeMode);
        try
        {
            if (hadVault)
            {
                File.Move(vault, aside, overwrite: true); // a first run has no vault
            }

            (app.UseBuiltInTor, app.ProxyAddress, app.TorBridgeMode) = (true, string.Empty, TorBridgeConfig.Obfs4);
            PlaceSampleTor(true);
            tor.ShowForPreview(TorState.Failed, 0, TorController.BridgeTimeout, bridges: true);
            StartupViewModel startup = StartupNeedsBackend();
            startup.Route.TorInstalled = true;
            var window = new MainWindow { DataContext = new MainWindowViewModel(startup), Width = 1080, Height = 760 };
            window.Show();
            Settle();
            try
            {
                ScrollToNamed(window, "FirstRun.Bridges", above: 200);
                Settle();
                BridgePanelSays(window, "FirstRun", new BridgeState("first run", () => { }, null, "", false, false, true), "first run (" + theme + ")", failed);
                if (FindIn<ComboBox>(window, "Settings.Bridges.Mode") is not null)
                {
                    failed.Add("first run: the panel carries the ids of Settings");
                }

                if (theme is AppTheme.Dark or AppTheme.Light)
                {
                    SaveFrame(window, outDir, "bridges-first-run" + SuffixOf(theme));
                    CheckAccessibleNames("bridges-first-run" + SuffixOf(theme), window);
                }

                tor.ShowForPreview(TorState.Ready, 100, "", "127.0.0.1:61442", bridges: true);
                Settle();
                if (OnScreen(window, "FirstRun.Bridges") || FindIn<TextBlock>(window, "FirstRun.TorStatusText")?.Text != "Tor connected through bridges · SOCKS 127.0.0.1:61442")
                {
                    failed.Add($"first run ({theme}): once connected, the panel shown={OnScreen(window, "FirstRun.Bridges")}, status '{FindIn<TextBlock>(window, "FirstRun.TorStatusText")?.Text}'");
                }
            }
            finally
            {
                window.Close();
            }
        }
        finally
        {
            (app.UseBuiltInTor, app.ProxyAddress, app.TorBridgeMode) = (torWas, proxyWas, modeWas);
            tor.ShowForPreview(TorState.Off);
            RemoveSampleTor();
            if (hadVault)
            {
                File.Move(aside, vault, overwrite: true);
            }
        }
    }

    /// <summary>Checks Use these bridges in Settings and in the first run: lines that fail save and start nothing; good
    /// ones are saved normalized and Tor restarts through them (a stand-in takes the place of tor); a built-in type and Not
    /// used do the same; Save changes stays flat and a later save keeps the choice; a failed save changes nothing; held
    /// settings and a tor of the user's own are refused with their messages.</summary>
    private static void CheckBridgeApply(List<string> failed)
    {
        AppSettings app = AppServices.Instance.Settings;
        TorController tor = AppServices.Instance.Tor;
        string path = AppServices.Instance.SettingsPath;
        var starts = new List<bool>(); // whether each start went through bridges
        tor.NewProcess = (_, _, _, _) =>
        {
            starts.Add(tor.ThroughBridges);
            throw new IOException("no tor in the checks");
        };
        (app.UseBuiltInTor, app.ProxyAddress, app.TorBridgeMode, app.TorBridges) = (true, string.Empty, TorBridgeConfig.None, []);
        AppServices.Instance.SaveSettings();
        PlaceSampleTor(true);
        var vm = new SettingsViewModel { NetworkMode = 1, Section = SettingsSection.Network };
        Window window = ShowSettings(vm);
        string tmp = path + ".tmp";
        try
        {
            BridgeChoiceViewModel b = vm.Bridges;
            ScrollToNamed(window, "Settings.Bridges.Mode", above: 200);
            Settle();
            void Apply(int expectedStarts)
            {
                Settle(); // the button is where the panel's last change put it
                ClickAt(window, Find<Button>(window, "Settings.Bridges.Apply"));
                Finished(Task.Run(async () =>
                {
                    for (int i = 0; i < 200 && (starts.Count < expectedStarts || tor.IsStarting); i++)
                    {
                        await Task.Delay(20);
                    }
                }), 10);
                Settle();
            }

            string Saved() => File.Exists(path) ? File.ReadAllText(path) : string.Empty;

            b.ModeIndex = 4;
            Settle();
            b.PastedText = "obfs4 192.0.2.10:443\n192.0.2.30:9001";
            Apply(0);
            if (b.Result != "Line 1: obfs4 needs cert=... as Tor Project gives it." || b.ResultOk || app.TorBridgeMode != "" || starts.Count != 0
                || Saved().Contains("\"custom\"", StringComparison.Ordinal))
            {
                failed.Add($"apply, bad lines: '{b.Result}', mode '{app.TorBridgeMode}', starts {starts.Count}");
            }

            b.PastedText = "Bridge  192.0.2.30:9001\r\n# mine\r\n" + SampleObfs4(40).Replace(" cert", "   cert", StringComparison.Ordinal) + "\r\n";
            Apply(1);
            if (b.Result != "Saved. Tor restarts through 2 bridges." || !b.ResultOk || app.TorBridgeMode != TorBridgeConfig.Custom
                || !app.TorBridges.SequenceEqual(["192.0.2.30:9001", SampleObfs4(40)]) || !Saved().Contains(SampleObfs4(40), StringComparison.Ordinal)
                || b.PastedText != "192.0.2.30:9001\n" + SampleObfs4(40) || !starts.SequenceEqual([true]))
            {
                failed.Add($"apply, pasted: '{b.Result}', mode '{app.TorBridgeMode}', lines [{string.Join("|", app.TorBridges)}], starts [{string.Join(",", starts)}]");
            }

            if (vm.IsDirty || vm.CanSave)
            {
                failed.Add($"apply left Settings dirty={vm.IsDirty}, can save={vm.CanSave}");
            }

            b.ModeIndex = 1;
            Apply(2);
            if (b.Result != "Saved. Tor restarts through 7 bridges." || app.TorBridgeMode != TorBridgeConfig.Obfs4 || app.TorBridges.Count != 2 || starts.Count != 2)
            {
                failed.Add($"apply, obfs4 built in: '{b.Result}', mode '{app.TorBridgeMode}', lines kept {app.TorBridges.Count}, starts {starts.Count}");
            }

            b.ModeIndex = 0;
            Settle();
            string stopText = Find<Button>(window, "Settings.Bridges.Apply").Content as string ?? string.Empty;
            Apply(3);
            if (stopText != "Stop using bridges" || b.Result != "Saved. Tor restarts without bridges." || app.TorBridgeMode != "" || app.TorBridges.Count != 2
                || starts.Count != 3 || starts[^1] || b.ApplyText != "Use these bridges")
            {
                failed.Add($"apply, not used: button '{stopText}', '{b.Result}', mode '{app.TorBridgeMode}', starts [{string.Join(",", starts)}]");
            }

            // A save of Settings afterwards keeps the bridges the panel saved.
            b.ModeIndex = 3;
            Apply(4);
            vm.AutoRefreshSeconds += 5;
            Run(vm.SaveCommand.ExecuteAsync(null));
            if (app.TorBridgeMode != TorBridgeConfig.Meek || !Saved().Contains("\"TorBridgeMode\": \"meek\"", StringComparison.Ordinal))
            {
                failed.Add($"a Settings save after apply: mode '{app.TorBridgeMode}'");
            }

            vm.AutoRefreshSeconds -= 5;
            Run(vm.SaveCommand.ExecuteAsync(null));
            Pump(500); // the restarts those saves asked for

            // A save that fails changes nothing and starts nothing.
            Directory.CreateDirectory(tmp);
            int before = starts.Count;
            b.ModeIndex = 2;
            Apply(before);
            if (!b.Result.StartsWith("settings.json could not be saved, so nothing changed", StringComparison.Ordinal) || b.ResultOk
                || app.TorBridgeMode != TorBridgeConfig.Meek || starts.Count != before)
            {
                failed.Add($"apply, save failed: '{b.Result}', mode '{app.TorBridgeMode}', starts {starts.Count - before}");
            }

            Directory.Delete(tmp);

            // A tor of the user's own: a transport is refused at once, and nothing is saved.
            string own = Path.Combine(Path.GetDirectoryName(path)!, "own-tor-check");
            File.WriteAllText(own, "own");
            app.TorBinaryPath = own;
            b.Refresh();
            b.ModeIndex = 4;
            b.PastedText = SampleObfs4(42);
            Apply(starts.Count);
            app.TorBinaryPath = string.Empty;
            File.Delete(own);
            if (b.Result != TorBridgeConfig.OwnTorRefused || app.TorBridgeMode != TorBridgeConfig.Meek)
            {
                failed.Add($"apply, own tor: '{b.Result}', mode '{app.TorBridgeMode}'");
            }

            // Held settings: Use these bridges is disabled and says why.
            app.RequireReview("A check made these up.");
            b.Refresh();
            Settle();
            if (b.ApplyCommand.CanExecute(null) || Find<Button>(window, "Settings.Bridges.Apply").IsEffectivelyEnabled || b.Result != BridgeChoiceViewModel.ReviewFirst)
            {
                failed.Add($"apply under review: can apply={b.ApplyCommand.CanExecute(null)}, '{b.Result}'");
            }

            app.ConfirmReview();
        }
        finally
        {
            window.Close();
            if (Directory.Exists(tmp))
            {
                Directory.Delete(tmp);
            }
        }

        // The first run applies the same way, from its own panel.
        PlaceSampleTor(true);
        StartupViewModel startup = StartupNeedsBackend();
        startup.Route.TorInstalled = true;
        int first = starts.Count;
        startup.Route.Bridges.ModeIndex = 4;
        startup.Route.Bridges.PastedText = "192.0.2.50:9001";
        startup.Route.Bridges.ApplyCommand.Execute(null);
        Finished(Task.Run(async () =>
        {
            for (int i = 0; i < 200 && starts.Count == first; i++)
            {
                await Task.Delay(20);
            }
        }), 10);
        Settle();
        if (startup.Route.Bridges.Result != "Saved. Tor restarts through 1 bridge." || !app.TorBridges.SequenceEqual(["192.0.2.50:9001"]) || starts.Count != first + 1)
        {
            failed.Add($"first run apply: '{startup.Route.Bridges.Result}', lines [{string.Join("|", app.TorBridges)}], starts {starts.Count - first}");
        }

        RemoveSampleTor();
    }

    /// <summary>Checks the status of a start through bridges: connected says so, connecting reads as before, and a tor
    /// that stays under 15% raises the slow hint and then ends with the bridge timeout text (a stand-in tor, with the
    /// allowances shortened).</summary>
    private static void CheckBridgeStatus(List<string> failed)
    {
        TorController tor = AppServices.Instance.Tor;
        tor.ShowForPreview(TorState.Ready, 100, "", "127.0.0.1:61442", bridges: true);
        string through = tor.StatusText;
        tor.ShowForPreview(TorState.Ready, 100, "", "127.0.0.1:61442");
        string plain = tor.StatusText;
        tor.ShowForPreview(TorState.Starting, 45, "Loading relay descriptors", bridges: true, bridgesSlow: true);
        string connecting = tor.StatusText;
        tor.State = TorState.Failed; // any change of state clears the slow hint
        bool slowCleared = !tor.BridgesSlow;
        if (through != "Tor connected through bridges · SOCKS 127.0.0.1:61442" || plain != "Tor connected · SOCKS 127.0.0.1:61442"
            || connecting != "Tor is connecting… 45% · Loading relay descriptors" || !slowCleared)
        {
            failed.Add($"status: '{through}', '{plain}', '{connecting}', slow hint cleared={slowCleared}");
        }

        if (OperatingSystem.IsWindows())
        {
            return; // the stand-in is a shell script
        }

        string dir = Directory.CreateTempSubdirectory("xrt-bridge-timeout-").FullName;
        string script = Path.Combine(dir, "tor");
        File.WriteAllText(script, "#!/bin/sh\necho 'Nov 18 20:00:00.000 [notice] Bootstrapped 5% (conn): Connecting to a relay'\nexec sleep 30\n");
        File.SetUnixFileMode(script, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        AppSettings app = AppServices.Instance.Settings;
        AppServices.Instance.PinProgram(script);
        var slow = new TorController(() => dir, () => Path.Combine(dir, "data"), () => script, () => true,
            () => new TorBridgeChoice(TorBridgeConfig.Custom, ["192.0.2.30:9001"], false))
        {
            BridgeAllowance = TimeSpan.FromSeconds(4),
            SlowBridgesAfter = TimeSpan.FromSeconds(1.5),
        };
        try
        {
            Task<string> start = slow.EnsureStartedAsync();
            var waited = System.Diagnostics.Stopwatch.StartNew();
            bool flagged = false;
            while (!start.IsCompleted && waited.Elapsed < TimeSpan.FromSeconds(15))
            {
                Pump(50);
                flagged |= slow.BridgesSlow && slow.IsStarting && slow.Percent == 5;
            }

            bool timedOut = start.IsFaulted && slow.State == TorState.Failed && slow.Detail == TorController.BridgeTimeout && !slow.BridgesSlow;
            if (!flagged || !timedOut)
            {
                failed.Add($"a start through bridges that stays at 5%: slow hint={flagged}, then {slow.State} '{slow.Detail}'");
            }
        }
        finally
        {
            Run(slow.StopAsync());
            lock (app.PinGate)
            {
                app.PinnedPrograms.Remove(script);
            }

            Directory.Delete(dir, recursive: true);
        }
    }
}
