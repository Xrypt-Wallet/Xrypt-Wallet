using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Tor;

namespace Xrypt.ScreenChecks;

/// <summary>What Settings, the notice and the built-in Tor do after settings.json was lost or damaged.</summary>
internal static partial class Program
{
    private static void CheckLostSettings()
    {
        CheckTorWaitsForABridgeChoice();
        CheckNoticeNamesACopyOnlyWhenThereIsOne();
    }

    /// <summary>Tor never starts without bridges after settings.json was lost, by Start Tor, Test or the Save that ends the
    /// review, before and after that Save and over restarts, until the bridge panel is used. A stand-in takes the place of
    /// tor and records each start.</summary>
    private static void CheckTorWaitsForABridgeChoice()
    {
        const string Remote = "http://node.example:18089";
        var failed = new List<string>();
        AppSettings app = AppServices.Instance.Settings;
        TorController tor = AppServices.Instance.Tor;
        Func<string, string, int, int[], TorProcess> newProcess = tor.NewProcess;
        var starts = new List<bool>(); // whether each start went through bridges
        tor.NewProcess = (_, _, _, _) =>
        {
            starts.Add(tor.ThroughBridges);
            throw new IOException("no tor in the checks");
        };
        string path = AppServices.Instance.SettingsPath;
        string? fileWas = File.Exists(path) ? File.ReadAllText(path) : null;
        var before = (app.StayOffline, app.UseBuiltInTor, app.ProxyAddress, app.TorBinaryPath, app.TorBridgeMode, app.TorBridges, app.DefaultDaemonAddress);

        // The running program keeps one settings object, so a start is played by loading the file into it.
        void StartAgain()
        {
            AppSettings read = AppSettings.LoadForStart(path, vaultExists: true);
            app.ConfirmReview();
            (app.StayOffline, app.UseBuiltInTor, app.ProxyAddress, app.TorBridgeMode, app.TorBridges) =
                (read.StayOffline, read.UseBuiltInTor, read.ProxyAddress, read.TorBridgeMode, read.TorBridges);
            if (read.NeedsReview)
            {
                app.RequireReview(AppSettings.RecoveredDescription);
            }

            (app.RouteUnknown, app.BridgesUnknown) = (read.RouteUnknown, read.BridgesUnknown);
            tor.ShowForPreview(TorState.Off);
        }

        void Wait()
        {
            Pump(300);
            Finished(Task.Run(async () =>
            {
                for (int i = 0; i < 200 && tor.IsStarting; i++)
                {
                    await Task.Delay(20);
                }
            }), 10);
            Settle();
        }

        void Held(string when, SettingsViewModel vm)
        {
            Run(vm.RestartTorCommand.ExecuteAsync(null));
            Wait();
            string status = tor.StatusText;
            Run(vm.TestDaemonCommand.ExecuteAsync(null));
            Wait();
            if (starts.Count != 0 || status != TorController.BridgesUnknownText || vm.DaemonTestOk || vm.DaemonTestResult != TorController.BridgesUnknownText)
            {
                failed.Add($"{when}: starts [{string.Join(",", starts)}], Tor says '{status}', Test says '{vm.DaemonTestResult}'");
                starts.Clear();
            }
        }

        try
        {
            PlaceSampleTor(true);
            (app.TorBinaryPath, app.DefaultDaemonAddress) = (string.Empty, Remote);
            foreach (string lost in new[] { "missing", "damaged" })
            {
                foreach (bool bridges in new[] { false, true })
                {
                    string name = $"{lost}, {(bridges ? "bridges" : "no bridges")} chosen";
                    starts.Clear();
                    File.Delete(path);
                    if (lost == "damaged")
                    {
                        File.WriteAllText(path, "{ \"UseBuiltInTor\": true, \"TorBridgeMode\": \"custom\", \"TorBridges\": [\"" + SampleObfs4(41) + "\"");
                    }

                    for (int start = 1; start <= 3; start++)
                    {
                        StartAgain();
                        Held($"{name}, start {start}", new SettingsViewModel());
                        app.WindowWidth = 900 + start; // the window closes and its size is saved
                        AppServices.Instance.SaveSettings();
                    }

                    StartAgain();
                    var vm = new SettingsViewModel();
                    Run(vm.SaveCommand.ExecuteAsync(null));
                    Wait();
                    if (app.NeedsReview || !app.UseBuiltInTor || vm.SavedMessageOk || !vm.SavedMessage.Contains("choose your bridges", StringComparison.Ordinal)
                        || !vm.Bridges.ApplyCommand.CanExecute(null) || vm.Bridges.Result != BridgeChoiceViewModel.ChooseFirst || vm.Bridges.ApplyText != "Use no bridges")
                    {
                        failed.Add($"{name}, saved: review={app.NeedsReview}, '{vm.SavedMessage}', panel '{vm.Bridges.Result}', button '{vm.Bridges.ApplyText}'");
                    }

                    Held(name + ", saved", vm);
                    for (int start = 1; start <= 2; start++)
                    {
                        StartAgain();
                        if (app.NeedsReview)
                        {
                            failed.Add($"{name}: the review came back after it was saved");
                        }

                        vm = new SettingsViewModel();
                        Held($"{name}, start {start} after the review", vm);
                        app.WindowWidth = 910 + start;
                        AppServices.Instance.SaveSettings();
                    }

                    Run(vm.SaveCommand.ExecuteAsync(null)); // the header says Tor waits, on the screen where the choice is made
                    Wait();
                    if (!vm.SavedMessage.Contains("Tor waits", StringComparison.Ordinal))
                    {
                        failed.Add($"{name}, saved again: the header says '{vm.SavedMessage}'");
                    }

                    vm.Bridges.ModeIndex = bridges ? 4 : 0;
                    vm.Bridges.PastedText = bridges ? "192.0.2.30:9001" : string.Empty;
                    Directory.CreateDirectory(path + ".tmp"); // no file can take this place, so the choice cannot be saved
                    vm.Bridges.ApplyCommand.Execute(null);
                    Directory.Delete(path + ".tmp");
                    Held(name + ", choice not saved", vm);
                    vm.Bridges.ApplyCommand.Execute(null);
                    Wait();
                    bool chosen = !app.BridgesUnknown && starts.SequenceEqual([bridges]);
                    if (vm.SavedMessage.Contains("Tor waits", StringComparison.Ordinal))
                    {
                        failed.Add($"{name}, chosen: the header still says '{vm.SavedMessage}'");
                    }

                    StartAgain();
                    if (!chosen || app.BridgesUnknown || app.NeedsReview || File.ReadAllText(path).Contains(nameof(AppSettings.BridgesUnknown), StringComparison.Ordinal))
                    {
                        failed.Add($"{name}: '{vm.Bridges.Result}', starts [{string.Join(",", starts)}], unknown after a restart={app.BridgesUnknown}");
                    }
                }
            }
        }
        finally
        {
            tor.NewProcess = newProcess;
            tor.ShowForPreview(TorState.Off);
            app.ConfirmReview();
            app.BridgesUnknown = false;
            (app.StayOffline, app.UseBuiltInTor, app.ProxyAddress, app.TorBinaryPath, app.TorBridgeMode, app.TorBridges, app.DefaultDaemonAddress) = before;
            RemoveSampleTor();
            File.Delete(path + ".bad");
            File.Delete(path);
            if (fileWas is not null)
            {
                File.WriteAllText(path, fileWas);
            }

            AppSettings.Load(path + ".none"); // clears the notice the cases left
        }

        Expect(failed.Count == 0,
            "Lost bridges ok: Tor does not start by Start Tor, Test or Save, over any restart, until bridges or none are chosen.",
            "Lost bridges: " + string.Join("; ", failed.Take(20)));
    }

    /// <summary>The notice at start and the line in Settings name settings.json.bad when the file was damaged, and not when it
    /// was missing or held open by another program.</summary>
    private static void CheckNoticeNamesACopyOnlyWhenThereIsOne()
    {
        var failed = new List<string>();
        string dir = Directory.CreateTempSubdirectory("xrt-lost-").FullName;
        string path = Path.Combine(dir, "settings.json");
        try
        {
            void Says(string what, bool named)
            {
                AppSettings.LoadForStart(path, vaultExists: true);
                var shell = new MainWindowViewModel(new StartupViewModel(preview: true));
                shell.SettingsWereDamaged();
                string settings = new SettingsViewModel().SavedMessage;
                bool copy = File.Exists(path + ".bad");
                if (copy != named || shell.Notice.Contains("settings.json.bad", StringComparison.Ordinal) != named || settings.Contains("settings.json.bad", StringComparison.Ordinal) != named
                    || shell.Notice.Contains("damaged file is kept", StringComparison.Ordinal) || settings.Contains("damaged file is kept", StringComparison.Ordinal))
                {
                    failed.Add($"{what}: copy={copy}, notice '{shell.Notice}', Settings '{settings}'");
                }
            }

            Says("missing", named: false);
            File.WriteAllText(path, "{ \"UseBuiltInTor\": true, \"ProxyAddress\": \"\" }");
            using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                Says("held open", named: false);
            }

            File.WriteAllText(path, "{ \"UseBuiltInTor\": tr");
            Says("damaged", named: true);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
            AppSettings.Load(path); // clears the notice the cases left
        }

        Expect(failed.Count == 0, "Lost settings notice ok: it names settings.json.bad only when that copy was made.",
            "Lost settings notice: " + string.Join("; ", failed));
    }
}
