using System.Text.Json.Nodes;
using Xrypt.App.Browser;
using Xrypt.App.ViewModels;
using Xrypt.App;
using Xrypt.Engine.Browser;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the integrity check of the browser link and its connections to browsers.</summary>
internal static partial class Program
{
    private static void CheckBrowserLinkAndIntegrity()
    {
        CheckIntegrityCheckNeverCallsAChangedManifestACopy();
        CheckAnAddressAllowanceIsForTheBrowserThatAsked();
        CheckDisconnectingABrowserEndsItsQuestions();
        CheckRequestLimitsAreCountedForEachCaller();
        CheckUnconfirmedLinkHandlerIsNotWatched();
    }

    /// <summary>Checks the monero: link handler when it reads back as another program's after registering (here the list of
    /// the desktop itself, read first and set again in that moment). The setting is not left on, so the integrity check does not
    /// warn at every start that links no longer open with this Xrypt.</summary>
    private static void CheckUnconfirmedLinkHandlerIsNotWatched()
    {
        if (AppServices.ExecutablePath is not { } exe || !MoneroLinkRegistration.IsSupported)
        {
            Console.WriteLine("Link read-back: skipped, since there is no executable to point at or no link handler on this system.");
            return;
        }

        AppServices app = AppServices.Instance;
        bool watchedBefore = app.Settings.OpensMoneroLinks;
        string desktopList = Path.Combine(app.BrowserPaths.ConfigHome, "xryptcheck-mimeapps.list");
        try
        {
            SettingsViewModel.AfterLinksRegisteredForTesting = () =>
            {
                if (OperatingSystem.IsWindows())
                {
                    app.UserRegistry!.SetValue(@"Software\Classes\monero\shell\open\command", string.Empty, @"""C:\Other\wallet.exe"" ""%1""");
                }
                else
                {
                    Directory.CreateDirectory(app.BrowserPaths.ConfigHome);
                    File.WriteAllText(desktopList, "[Default Applications]" + Environment.NewLine + "x-scheme-handler/monero=feather.desktop;" + Environment.NewLine);
                }
            };
            var vm = new SettingsViewModel { Section = SettingsSection.Companion };
            vm.RegisterLinksCommand.Execute(null);
            bool notWatched = !app.Settings.OpensMoneroLinks;
            bool said = !vm.CompanionOk && vm.CompanionResult.Contains("reading it again", StringComparison.Ordinal);
            bool shown = vm.LinksElsewhere && !vm.LinksRegistered;
            Expect(notWatched && said && shown,
                "Link read-back ok: a handler that reads back as another program's is not left on in the settings, and Settings says so.",
                $"Link read-back: not watched={notWatched}, said={said} ('{vm.CompanionResult}'), shown elsewhere={shown}");
        }
        finally
        {
            SettingsViewModel.AfterLinksRegisteredForTesting = null;
            try
            {
                File.Delete(desktopList);
            }
            catch (IOException)
            {
            }

            MoneroLinkRegistration.Unregister(exe, app.BrowserPaths, app.UserRegistry);
            if (OperatingSystem.IsWindows())
            {
                app.UserRegistry!.DeleteTree(@"Software\Classes\monero");
            }

            app.Settings.OpensMoneroLinks = watchedBefore;
        }
    }

    /// <summary>Checks that Share address allows only the browser that asked, named in the question. Firefox asking for the
    /// same site is not served by what was allowed for Chrome, and the question then names Firefox.</summary>
    private static void CheckAnAddressAllowanceIsForTheBrowserThatAsked()
    {
        var shell = new MainWindowViewModel(new UnlockViewModel());
        var profile = ProfileViewModel.ForPreview(SampleProfile());
        shell.AttachProfile(profile);
        profile.Active!.IsReady = true;

        CompanionAddress Ask(CompanionCaller via)
        {
            Task<CompanionAddress> t = shell.AddressForCompanionAsync(via, string.Empty, "https://shop.example");
            Run(t);
            return t.Result;
        }

        bool IsBusy(CompanionAddress a) => a.Error?.Code == CompanionErrors.Busy;

        bool chromeAsked = IsBusy(Ask(CompanionCaller.Chrome)) && shell.ReceiveAskNote.StartsWith("Chrome requests", StringComparison.Ordinal)
                           && shell.ReceiveAskNote.Contains("again in Chrome within", StringComparison.Ordinal);
        Thread.Sleep(WalletViewModel.ConfirmHoldTime + TimeSpan.FromMilliseconds(300));
        shell.AllowReceiveRequestCommand.Execute(null);
        bool allowedNamesChrome = shell.Notice.Contains("again in Chrome on shop.example", StringComparison.Ordinal);
        bool firefoxAsksAnew = IsBusy(Ask(CompanionCaller.Firefox)) && shell.ReceiveAskNote.StartsWith("Firefox requests", StringComparison.Ordinal);
        CompanionAddress served = Ask(CompanionCaller.Chrome);
        bool chromeServed = !IsBusy(served);
        bool givenNamesChrome = served.Address is null || shell.Notice.StartsWith("New address shared with Chrome for shop.example", StringComparison.Ordinal);
        Expect(chromeAsked && allowedNamesChrome && firefoxAsksAnew && chromeServed && givenNamesChrome,
            "Allowance per browser ok: the question and the Allowed and given notices name the browser, and an allowance for Chrome does not serve Firefox.",
            $"Allowance per browser: Chrome asked={chromeAsked}, Allowed names Chrome={allowedNamesChrome}, Firefox asks anew={firefoxAsksAnew}, Chrome served={chromeServed}, "
            + $"given names Chrome={givenNamesChrome} (address {(served.Address is null ? "none" : "given")}; '{shell.Notice}'; '{shell.ReceiveAskNote}')");
    }

    /// <summary>Checks that disconnecting a browser in Settings ends its pairing question and its address question on screen
    /// while the questions of another browser stay, and that Allow on a question for a disconnected browser records nothing.</summary>
    private static void CheckDisconnectingABrowserEndsItsQuestions()
    {
        AppSettings settings = AppServices.Instance.Settings;
        List<string> connectedBefore = [.. settings.ConnectedBrowsers], allowedBefore = [.. settings.AllowedExtensions], refusedBefore = [.. settings.RefusedExtensions];
        string chromeKey = CompanionAccess.PairingKey(CompanionCaller.Chrome)!;
        try
        {
            var shell = new MainWindowViewModel(new UnlockViewModel());
            var profile = ProfileViewModel.ForPreview(SampleProfile());
            shell.AttachProfile(profile);
            profile.Active!.IsReady = true;
            settings.ConnectedBrowsers.Clear();
            settings.ConnectedBrowsers.AddRange(["chrome", "firefox"]);

            shell.AskToPair(CompanionCaller.Chrome);
            Run(shell.AddressForCompanionAsync(CompanionCaller.Chrome, string.Empty, "https://shop.example"));
            bool asking = shell.HasPairAsk && shell.HasReceiveAsk;
            bool inSettings = true, ended = true;
            if (AppServices.ExecutablePath is not null) // Settings connects a real executable alone, not a run under dotnet
            {
                shell.OpenSettingsCommand.Execute(null);
                inSettings = shell.Current is SettingsViewModel;
                (shell.Current as SettingsViewModel)?.DisconnectBrowserCommand.Execute("chrome");
                ended = !shell.HasPairAsk && !shell.HasReceiveAsk;
            }
            else
            {
                Console.WriteLine("Disconnect: the Settings part was skipped, since there is no executable to point at.");
            }

            // The question from Firefox stays when Chrome goes.
            var other = new MainWindowViewModel(new UnlockViewModel());
            other.AttachProfile(ProfileViewModel.ForPreview(SampleProfile()));
            settings.ConnectedBrowsers.Clear();
            settings.ConnectedBrowsers.AddRange(["chrome", "firefox"]);
            other.AskToPair(CompanionCaller.Firefox);
            other.EndBrowserAsks(CompanionCaller.Chrome);
            bool othersStay = other.HasPairAsk;

            // For a question left by a browser disconnected some other way, Allow records nothing.
            var stale = new MainWindowViewModel(new UnlockViewModel());
            stale.AttachProfile(ProfileViewModel.ForPreview(SampleProfile()));
            stale.AskToPair(CompanionCaller.Chrome);
            settings.ConnectedBrowsers.Remove("chrome");
            settings.AllowedExtensions.Remove(chromeKey);
            Thread.Sleep(WalletViewModel.ConfirmHoldTime + TimeSpan.FromMilliseconds(300));
            stale.AllowExtensionCommand.Execute(null);
            bool nothingAllowed = !settings.AllowedExtensions.Contains(chromeKey) && !stale.HasPairAsk;

            Expect(asking && inSettings && ended && othersStay && nothingAllowed,
                "Disconnect ok: disconnecting a browser ends its questions on screen, those of another browser stay, and Allow for a browser that is gone records nothing.",
                $"Disconnect: asking={asking}, in Settings={inSettings}, ended={ended}, others stay={othersStay}, nothing allowed={nothingAllowed}");
        }
        finally
        {
            settings.ConnectedBrowsers.Clear();
            settings.ConnectedBrowsers.AddRange(connectedBefore);
            settings.AllowedExtensions.Clear();
            settings.AllowedExtensions.AddRange(allowedBefore);
            settings.RefusedExtensions.Clear();
            settings.RefusedExtensions.AddRange(refusedBefore);
        }
    }

    /// <summary>Checks that the limits of the browser link are counted per caller. A browser that used up its status requests
    /// leaves the other untouched, and links (which anything on the computer can send) leave the browsers untouched.</summary>
    private static void CheckRequestLimitsAreCountedForEachCaller()
    {
        AppSettings settings = AppServices.Instance.Settings;
        List<string> connectedBefore = [.. settings.ConnectedBrowsers], allowedBefore = [.. settings.AllowedExtensions];
        try
        {
            settings.ConnectedBrowsers.Clear();
            settings.ConnectedBrowsers.AddRange(["chrome", "firefox"]);
            settings.AllowedExtensions.AddRange([CompanionAccess.PairingKey(CompanionCaller.Chrome)!, CompanionAccess.PairingKey(CompanionCaller.Firefox)!]);
            var handler = new CompanionHandler(new MainWindowViewModel(new UnlockViewModel()), () => { });
            string Status(CompanionCaller via, int i) => Ask(handler, new CompanionRequest("s" + i, CompanionRequestType.Status, via));
            List<string> chrome = Enumerable.Range(0, 61).Select(i => Status(CompanionCaller.Chrome, i)).ToList();
            bool chromeLimited = chrome.Take(60).All(r => r.Contains("\"ok\":true", StringComparison.Ordinal)) && chrome[60].Contains("too-many", StringComparison.Ordinal);
            bool firefoxAnswered = Status(CompanionCaller.Firefox, 99).Contains("\"ok\":true", StringComparison.Ordinal);

            var limit = new CallerRateLimit(6, TimeSpan.FromMinutes(1));
            bool linksUsedUp = Enumerable.Range(0, 6).All(_ => limit.TryTake(CompanionCaller.Link, 0)) && !limit.TryTake(CompanionCaller.Link, 0);
            bool browserLeft = limit.TryTake(CompanionCaller.Chrome, 0) && limit.TryTake(CompanionCaller.Link, 60_000);
            Expect(chromeLimited && firefoxAnswered && linksUsedUp && browserLeft,
                "Limits per caller ok: the status limit of Chrome leaves Firefox answered, and used-up links leave the payment requests of a browser.",
                $"Limits per caller: Chrome limited={chromeLimited} ('{chrome[60]}'), Firefox answered={firefoxAnswered}, links used up={linksUsedUp}, browser left={browserLeft}");
        }
        finally
        {
            settings.ConnectedBrowsers.Clear();
            settings.ConnectedBrowsers.AddRange(connectedBefore);
            settings.AllowedExtensions.Clear();
            settings.AllowedExtensions.AddRange(allowedBefore);
        }
    }

    /// <summary>Checks that a manifest changed around the path of this app (another extension let in) reads as changed, and
    /// never as another byte-identical copy of Xrypt; the same holds around the path of another copy. The own-file rule
    /// warns about an unreadable file only when the file of this app could be read at start.</summary>
    private static void CheckIntegrityCheckNeverCallsAChangedManifestACopy()
    {
        var failed = new List<string>();
        AppServices app = AppServices.Instance;
        string folder = Path.Combine(Path.GetTempPath(), "xrt-integrity-" + Guid.NewGuid().ToString("N"));
        string exe = Path.Combine(folder, "Xrypt");
        string copy = Path.Combine(folder, "copy", "Xrypt");
        Directory.CreateDirectory(Path.GetDirectoryName(copy)!);
        File.WriteAllText(exe, "check");
        File.WriteAllText(copy, "check");
        try
        {
            string noTarget = MainWindowViewModel.Changed("Chrome", new RegistrationCheck(RegistrationState.Elsewhere), FingerprintMatch.Same);
            string altered = MainWindowViewModel.Changed("Chrome", new RegistrationCheck(RegistrationState.Elsewhere, copy, Altered: true), FingerprintMatch.Same);
            string plainCopy = MainWindowViewModel.Changed("Chrome", new RegistrationCheck(RegistrationState.Elsewhere, copy), FingerprintMatch.Same);
            if (!noTarget.Contains("does not point to Xrypt anymore", StringComparison.Ordinal) || noTarget.Contains("byte for byte", StringComparison.Ordinal))
            {
                failed.Add("no program named: " + noTarget);
            }

            if (altered.Contains("byte for byte", StringComparison.Ordinal) || !altered.Contains("was changed", StringComparison.Ordinal)
                || !altered.Contains("pose as Xrypt", StringComparison.Ordinal))
            {
                failed.Add("changed around a copy: " + altered);
            }

            if (!plainCopy.Contains("byte for byte", StringComparison.Ordinal))
            {
                failed.Add("an unchanged manifest leading to an identical copy: " + plainCopy);
            }

            // Changed around the path of this app, it still leads here, and the words say so and what restores it.
            string alteredHere = MainWindowViewModel.Changed("Chrome", new RegistrationCheck(RegistrationState.Elsewhere, Target: null, Altered: true), FingerprintMatch.Same);
            if (!alteredHere.Contains("still points to this Xrypt", StringComparison.Ordinal) || alteredHere.Contains("does not point to Xrypt", StringComparison.Ordinal)
                || !alteredHere.Contains("Connect Chrome again in Settings", StringComparison.Ordinal))
            {
                failed.Add("changed around this app's own path: " + alteredHere);
            }

            if (MainWindowViewModel.OwnFileChanged(ownKnown: false, FingerprintMatch.Unknown) || !MainWindowViewModel.OwnFileChanged(ownKnown: true, FingerprintMatch.Unknown)
                || !MainWindowViewModel.OwnFileChanged(ownKnown: false, FingerprintMatch.Different) || MainWindowViewModel.OwnFileChanged(ownKnown: true, FingerprintMatch.Same))
            {
                failed.Add("the own-file rule");
            }

            // Settings agree: a Firefox manifest for this exe with another extension let in names no program.
            BrowserRegistration.Register(CompanionBrowser.Firefox, exe, app.BrowserPaths, app.UserRegistry);
            string manifest = OperatingSystem.IsWindows()
                ? app.UserRegistry!.GetValue(BrowserRegistration.RegistryKey(CompanionBrowser.Firefox), string.Empty)!
                : BrowserRegistration.ManifestPath(CompanionBrowser.Firefox, app.BrowserPaths)!;
            var json = (JsonObject)JsonNode.Parse(File.ReadAllText(manifest))!;
            json["allowed_extensions"]!.AsArray().Add(JsonValue.Create("other@example.org"));
            File.WriteAllText(manifest, json.ToJsonString());
            var row = SettingsViewModel.DescribeBrowser(CompanionBrowser.Firefox, "integrity-check", exe);
            if (row.state != "A different program" || !row.elsewhere || row.detail.Contains(exe, StringComparison.Ordinal)
                || !row.detail.StartsWith("Changed by something other than Xrypt: it still points here", StringComparison.Ordinal))
            {
                failed.Add($"Settings, a manifest changed around this app's path: {row}");
            }
        }
        finally
        {
            BrowserRegistration.Unregister(CompanionBrowser.Firefox, app.BrowserPaths, app.UserRegistry);
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch (IOException)
            {
            }
        }

        Expect(failed.Count == 0,
            "Integrity check words ok: a manifest changed around the path of this app or of a copy is never called a harmless copy, and Settings say it was changed.",
            "Integrity check words: " + string.Join("; ", failed));
    }
}
