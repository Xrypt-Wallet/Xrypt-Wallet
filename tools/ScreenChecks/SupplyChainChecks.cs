using Xrypt.App;
using Xrypt.Engine.Provisioning;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the supply chain and settings. An unreadable settings file closes the network instead of opening it,
/// and a program the user chose is pinned.</summary>
internal static partial class Program
{
    private static void CheckSupplyChainAndSettings()
    {
        CheckSettingsReadFailsClosed();
        CheckSavesWhileSettingsAreUnderReview();
        CheckTestChecksTheLocationFirst();
        CheckChosenProgramIsPinned();
        CheckAManifestOutsideTheInstallFoldersVouchesForNothing();
        CheckSystemDllsComeFromSystem32();
        CheckBackendErrorsAreShownAsPlainShortText();
        CheckNodeTestTakesTheWalletsRoute();
    }

    /// <summary>Checks the node Test in Settings for what is on screen and unsaved. With "my own SOCKS proxy" chosen and none
    /// typed, nothing is sent to a remote node, and a node on this computer is reached directly instead of through the typed
    /// proxy, as the wallet itself reaches it.</summary>
    private static void CheckNodeTestTakesTheWalletsRoute()
    {
        var remote = new Xrypt.App.ViewModels.SettingsViewModel
        {
            NetworkMode = 2,
            ProxyAddress = string.Empty,
            DefaultDaemonAddress = "http://node.invalid:18081",
        };
        Run(remote.TestDaemonCommand.ExecuteAsync(null));
        bool refused = !remote.DaemonTestOk && remote.DaemonTestResult.Contains("IP address:port", StringComparison.Ordinal); // S1-04 wording

        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        using var stop = new CancellationTokenSource();
        Task serve = Task.Run(async () =>
        {
            const string Answer = "{\"height\":4242,\"status\":\"OK\"}";
            byte[] response = System.Text.Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {Answer.Length}\r\nConnection: close\r\n\r\n{Answer}");
            while (!stop.IsCancellationRequested)
            {
                using System.Net.Sockets.TcpClient client = await listener.AcceptTcpClientAsync(stop.Token);
                System.Net.Sockets.NetworkStream stream = client.GetStream();
                var reader = new StreamReader(stream, System.Text.Encoding.ASCII);
                while (!string.IsNullOrEmpty(await reader.ReadLineAsync(stop.Token)))
                {
                    // The request line and headers.
                }

                await stream.WriteAsync(response, stop.Token);
            }
        });

        string result;
        bool direct;
        try
        {
            var local = new Xrypt.App.ViewModels.SettingsViewModel
            {
                NetworkMode = 2,
                ProxyAddress = "127.0.0.1:1", // nothing listens there, so a test sent through it fails
                DefaultDaemonAddress = $"http://127.0.0.1:{((System.Net.IPEndPoint)listener.LocalEndpoint).Port}",
            };
            Run(local.TestDaemonCommand.ExecuteAsync(null));
            result = local.DaemonTestResult;
            direct = local.DaemonTestOk && result.Contains("4242", StringComparison.Ordinal);
        }
        finally
        {
            stop.Cancel();
            listener.Stop();
            try
            {
                serve.Wait(TimeSpan.FromSeconds(5));
            }
            catch (AggregateException)
            {
                // Stopped.
            }
        }

        Expect(refused && direct,
            "Node Test ok: it takes the route of the wallet, sends nothing with your own proxy chosen and none typed, and reaches a node on this computer directly.",
            $"Node test route: refused without a proxy={refused} ('{remote.DaemonTestResult}'), local node direct={direct} ('{result}')");
    }

    /// <summary>Checks that an install.json is honored only under the folders the installers write to. Beside a program the
    /// user brought it is a file anyone able to write that folder could have made, so the pin and the location check still
    /// apply.</summary>
    private static void CheckAManifestOutsideTheInstallFoldersVouchesForNothing()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the folder rules come from Windows access lists there, and the unit tests cover the rule
        }

        AppServices app = AppServices.Instance;
        string dir = Directory.CreateTempSubdirectory("xrtplant_").FullName;
        string bin = Path.Combine(dir, "monero-wallet-rpc");
        string installedDir = Path.Combine(app.WalletRpcInstallRoot, "check-not-a-version");
        bool rootWasThere = Directory.Exists(app.WalletRpcInstallRoot);
        try
        {
            File.WriteAllText(bin, "#!/bin/sh\necho Monero\n");
            bool pinned = app.PinProgram(bin);

            // The program is swapped, and a manifest matching the new one is put beside it.
            File.WriteAllText(bin, "#!/bin/sh\necho swapped\n");
            File.WriteAllText(Path.Combine(dir, "install.json"), $"{{\"binarySha256\":\"{ReleaseVerifier.Sha256Hex(bin)}\"}}");
            bool notManaged = !WalletRpcInstaller.IsInstallerManaged(bin);
            bool swapRefused = Throws(() => WalletRpcInstaller.EnsureMatchesManifest(bin));

            File.SetUnixFileMode(dir, (UnixFileMode)0b111_111_111);
            string? problem = app.ChoiceProblem(bin, "This monero-wallet-rpc");
            bool openFolderRefused = problem is not null && problem.Contains("is not usable from there", StringComparison.Ordinal);
            File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            // Under the folder of the installer itself the manifest still decides, and no pin is asked for.
            Directory.CreateDirectory(installedDir);
            string installed = Path.Combine(installedDir, "monero-wallet-rpc");
            File.WriteAllText(installed, "#!/bin/sh\necho Monero\n");
            File.WriteAllText(Path.Combine(installedDir, "install.json"), $"{{\"binarySha256\":\"{ReleaseVerifier.Sha256Hex(installed)}\"}}");
            bool installedRuns = WalletRpcInstaller.IsInstallerManaged(installed) && !Throws(() => WalletRpcInstaller.EnsureMatchesManifest(installed));
            File.WriteAllText(installed, "#!/bin/sh\necho tampered\n");
            bool installedTamperRefused = Throws(() => WalletRpcInstaller.EnsureMatchesManifest(installed));

            Expect(pinned && notManaged && swapRefused && openFolderRefused && installedRuns && installedTamperRefused,
                "Install manifest ok: an install.json beside a program the user brought vouches for nothing, and the pin and the location check still apply.",
                $"Planted manifest: pinned={pinned}, not managed={notManaged}, swap refused={swapRefused}, open folder refused={openFolderRefused} ('{problem}'), " +
                $"installed runs={installedRuns}, installed tamper refused={installedTamperRefused}");
        }
        finally
        {
            app.Settings.PinnedPrograms.Remove(bin);
            Directory.Delete(dir, recursive: true);
            if (Directory.Exists(installedDir))
            {
                Directory.Delete(installedDir, recursive: true);
            }

            if (!rootWasThere && Directory.Exists(app.WalletRpcInstallRoot))
            {
                Directory.Delete(app.WalletRpcInstallRoot); // the next screens expect nothing installed and no folder
            }
        }
    }

    private static void CheckBackendErrorsAreShownAsPlainShortText()
    {
        System.Reflection.MethodInfo friendly = typeof(Xrypt.App.ViewModels.WalletViewModel)
            .GetMethod("FriendlyRpc", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        string lure = "relay_tx: reason: \u202Eyour wallet is blocked\r\npay 5 XMR to unlock " + new string('x', 600);
        var error = new Xrypt.Engine.Rpc.MoneroRpcClient.MoneroRpcException(-4, lure, null);
        string shown = (string)friendly.Invoke(null, new object[] { error })!;
        bool bidi = shown.Contains('\u202E');
        bool newline = shown.Contains('\n') || shown.Contains('\r');
        Expect(!bidi && !newline && shown.Length <= 210 && shown.Contains("blocked", StringComparison.Ordinal),
            "Backend errors ok: an error carrying text from a node is shown as one short plain line.",
            $"Backend error text: {shown.Length} chars, bidi={bidi}, newline={newline}");
    }

    private static void CheckSystemDllsComeFromSystem32()
    {
        var attribute = (System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute?)Attribute.GetCustomAttribute(
            typeof(AppServices).Assembly, typeof(System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute));
        Expect(attribute?.Paths == System.Runtime.InteropServices.DllImportSearchPath.System32,
            "System DLLs ok: the system DLL imports of the app (wtsapi32, user32 and others) are looked up in the system folder alone.",
            $"DLL search path: attribute={(attribute is null ? "none" : attribute.Paths.ToString())}");
    }

    private static void CheckSettingsReadFailsClosed()
    {
        string dir = Directory.CreateTempSubdirectory("xrtsettings_").FullName;
        try
        {
            string path = Path.Combine(dir, "settings.json");

            // A missing file gives the defaults with nothing to review, as on a first run.
            AppSettings missing = AppSettings.Load(path);
            bool missingOk = !missing.NeedsReview && !AppSettings.RecoveredFromCorruptFile;

            // A literal null and a file that is not JSON count as damaged; the network closes, the file is kept and nothing overwrites it.
            bool nullClosed = DamagedStaysClosed(path, "null");
            bool junkClosed = DamagedStaysClosed(path, "{ \"UseBuiltInTor\": true,, }");

            // One value of the wrong kind loses that value alone, and Tor stays chosen.
            File.WriteAllText(path, "{ \"UseBuiltInTor\": true, \"ProxyAddress\": \"127.0.0.1:9050\", \"EnhancedSecurity\": \"false\" }");
            AppSettings partial = AppSettings.Load(path);
            bool partialOk = partial.UseBuiltInTor && partial.ProxyAddress == "127.0.0.1:9050" && !partial.EnhancedSecurity
                             && partial.NeedsReview && AppSettings.RecoveredDescription.Contains("EnhancedSecurity", StringComparison.Ordinal)
                             && File.Exists(path + ".bad");

            // A good file is read as usual and written through.
            File.WriteAllText(path, "{ \"UseBuiltInTor\": true, \"AutoLockMinutes\": 30 }");
            AppSettings good = AppSettings.Load(path);
            bool goodOk = good.UseBuiltInTor && good.AutoLockMinutes == 30 && !good.NeedsReview && !AppSettings.RecoveredFromCorruptFile;

            // Reviewing and saving the settings makes them the user's, so they are written and the network opens.
            partial.ConfirmReview();
            partial.Save(path);
            bool confirmWrites = !partial.NeedsReview && File.ReadAllText(path).Contains("\"UseBuiltInTor\": true", StringComparison.Ordinal);

            // The gate of the app itself routes nothing to a node while the settings need a review.
            AppSettings app = AppServices.Instance.Settings;
            bool gateOk;
            app.RequireReview("test");
            try
            {
                bool remoteRefused = Refused(AppServices.Instance.GetNetworkProxyAsync("http://node.example:18081"));
                bool downloadsRefused = Refused(AppServices.Instance.GetNetworkProxyAsync(null));
                bool localOk = !Refused(AppServices.Instance.GetNetworkProxyAsync("http://127.0.0.1:18081"));
                gateOk = remoteRefused && downloadsRefused && localOk;
            }
            finally
            {
                app.ConfirmReview();
            }

            Expect(missingOk && nullClosed && junkClosed && partialOk && goodOk && confirmWrites && gateOk,
                "Settings read ok: it fails closed, so null or junk (copied to *.bad) shuts the network until Settings is saved, and one bad value loses itself alone.",
                $"Settings read: missing ok={missingOk}, null closed={nullClosed}, junk closed={junkClosed}, partial ok={partialOk}, good ok={goodOk}, confirm writes={confirmWrites}, app gate={gateOk}");
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private static bool DamagedStaysClosed(string path, string content)
    {
        File.WriteAllText(path, content);
        AppSettings loaded = AppSettings.Load(path);
        loaded.UseBuiltInTor = true;
        loaded.Save(path); // the *.bad copy of a damaged file is the record, and what routes traffic is never written meanwhile
        AppSettings again = AppSettings.Load(path);
        return loaded.NeedsReview && AppSettings.RecoveredFromCorruptFile && File.ReadAllText(path + ".bad") == content
               && again.NeedsReview && !again.UseBuiltInTor;
    }

    private static void CheckSavesWhileSettingsAreUnderReview()
    {
        string dir = Directory.CreateTempSubdirectory("xrtreview_").FullName;
        try
        {
            string path = Path.Combine(dir, "settings.json");

            // With one value of the wrong kind, Tor and the proxy stay as the file has them and the rest is the user's to save.
            File.WriteAllText(path, "{ \"UseBuiltInTor\": true, \"ProxyAddress\": \"127.0.0.1:9050\", \"EnhancedSecurity\": \"true\", \"Theme\": \"Light\" }");
            AppSettings s = AppSettings.Load(path);
            s.EnhancedSecurity = false; // the way back is Xrypt.exe --no-enhanced-security
            s.EnhancedSecurityConfirmed = false;
            s.WindowWidth = 900;
            s.HideBalances = true;
            s.ConnectedBrowsers.Add("chrome");
            s.UseBuiltInTor = false; // a route, so it is not written while unreviewed
            s.ProxyAddress = "10.0.0.1:1080";
            bool heldBack = !s.Save(path);
            AppSettings next = AppSettings.Load(path); // the next start
            bool kept = !next.EnhancedSecurity && next.WindowWidth == 900 && next.HideBalances && next.ConnectedBrowsers.Contains("chrome");
            bool routesKept = next.UseBuiltInTor && next.ProxyAddress == "127.0.0.1:9050" && File.ReadAllText(path).Contains("\"Light\"", StringComparison.Ordinal);
            bool stillClosed = next.NeedsReview && AppSettings.RecoveredFromCorruptFile;

            // Reviewed and saved, the file is written whole and the gate is gone from it.
            next.ConfirmReview();
            bool fullSave = next.Save(path);
            string text = File.ReadAllText(path);
            AppSettings opened = AppSettings.Load(path);
            bool released = fullSave && !opened.NeedsReview && !text.Contains("ReviewPending", StringComparison.Ordinal) && opened.UseBuiltInTor;

            // With settings.json missing beside a vault, the escape hatch is written and the next start is still closed.
            string missing = Path.Combine(dir, "missing.json");
            var fresh = new AppSettings();
            fresh.RequireReview("settings.json is missing.");
            fresh.EnhancedSecurity = false;
            fresh.WindowMaximized = true;
            bool missingHeld = !fresh.Save(missing);
            AppSettings afterMissing = AppSettings.Load(missing);
            bool missingOk = missingHeld && File.Exists(missing) && afterMissing.NeedsReview && afterMissing.WindowMaximized;

            // A file that cannot be read right now may still be good, so nothing overwrites it.
            string locked = Path.Combine(dir, "locked.json");
            const string Original = "{ \"UseBuiltInTor\": true }";
            File.WriteAllText(locked, Original);
            bool unreadableOk;
            using (new FileStream(locked, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                AppSettings blind = AppSettings.Load(locked);
                blind.WindowWidth = 640;
                bool refused = !blind.Save(locked);
                unreadableOk = blind.NeedsReview && refused;
            }

            unreadableOk = unreadableOk && File.ReadAllText(locked) == Original;

            Expect(heldBack && kept && routesKept && stillClosed && released && missingOk && unreadableOk,
                "Review save ok: while settings wait for a review, a save keeps the way back from Enhanced Security, the browsers and the window, but never the routes or programs, and the next start stays closed.",
                $"Saves under review: held back={heldBack}, kept={kept}, routes kept={routesKept}, still closed={stillClosed}, released={released}, missing file={missingOk}, unreadable untouched={unreadableOk}");
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private static void CheckTestChecksTheLocationFirst()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the folder rules come from Windows access lists there
        }

        string root = Directory.CreateTempSubdirectory("xrttest_").FullName;
        try
        {
            (bool ranOpen, string openResult) = RunSettingsTest(root, "open", (UnixFileMode)0b111_111_111, rpc: true);
            (bool ranPrivate, _) = RunSettingsTest(root, "private", UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, rpc: true);
            (bool torOpen, string torOpenResult) = RunSettingsTest(root, "torOpen", (UnixFileMode)0b111_111_111, rpc: false);
            Expect(!ranOpen && openResult.Contains("is not usable from there", StringComparison.Ordinal) && ranPrivate
                   && !torOpen && torOpenResult.Contains("is not usable from there", StringComparison.Ordinal),
                "Settings Test ok: a program just typed is checked for where it sits before it runs, as Save does.",
                $"Test order: open folder ran={ranOpen} ('{openResult}'), private folder ran={ranPrivate}, tor in open folder ran={torOpen} ('{torOpenResult}')");
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>Types into Settings a script that leaves a marker when it runs, presses Test, and returns whether it ran.</summary>
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static (bool Ran, string Result) RunSettingsTest(string root, string name, UnixFileMode folderMode, bool rpc)
    {
        string dir = Directory.CreateDirectory(Path.Combine(root, name)).FullName;
        string marker = Path.Combine(root, name + ".ran");
        string bin = Path.Combine(dir, rpc ? "monero-wallet-rpc" : "tor");
        File.WriteAllText(bin, $"#!/bin/sh\ntouch '{marker}'\necho 'Monero \"Fluorine Fermi\" (v0.18.4.0-release)'\n");
        File.SetUnixFileMode(bin, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        File.SetUnixFileMode(dir, folderMode);
        var vm = new Xrypt.App.ViewModels.SettingsViewModel();
        if (rpc)
        {
            vm.WalletRpcBinaryPath = bin;
            Run(vm.TestBinaryCommand.ExecuteAsync(null));
            return (File.Exists(marker), vm.BinaryTestResult);
        }

        vm.TorBinaryPath = bin;
        Run(vm.TestTorCommand.ExecuteAsync(null));
        return (File.Exists(marker), vm.TorTestResult);
    }

    private static bool Refused(Task<string?> task)
    {
        try
        {
            task.GetAwaiter().GetResult();
            return false;
        }
        catch (TorNotReadyException)
        {
            return true;
        }
    }

    private static void CheckChosenProgramIsPinned()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the folder rules come from Windows access lists there, and the pure part of the unit tests covers them
        }

        AppServices app = AppServices.Instance;
        string dir = Directory.CreateTempSubdirectory("xrtpin_").FullName;
        string bin = Path.Combine(dir, "monero-wallet-rpc");
        try
        {
            File.WriteAllText(bin, "#!/bin/sh\necho Monero\n");

            // Not chosen, it is refused; chosen, it runs; swapped afterward, it is refused.
            bool unchosenRefused = Throws(() => ReleaseVerifier.EnsureTrusted(bin, "monero-wallet-rpc"));
            bool pinned = app.PinProgram(bin);
            bool chosenRuns = !Throws(() => ReleaseVerifier.EnsureTrusted(bin, "monero-wallet-rpc"));
            File.WriteAllText(bin, "#!/bin/sh\necho swapped\n");
            bool swapRefused = Throws(() => ReleaseVerifier.EnsureTrusted(bin, "monero-wallet-rpc")) && app.PinDiffers(bin);

            // A copy in a folder others can write is refused as a choice, with the reason.
            File.SetUnixFileMode(dir, (UnixFileMode)0b111_111_111);
            string? problem = app.ChoiceProblem(bin, "This monero-wallet-rpc");
            bool openFolderRefused = problem is not null && problem.Contains("is not usable from there", StringComparison.Ordinal);
            File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            bool safeFolderAccepted = app.ChoiceProblem(bin, "This monero-wallet-rpc") is null;

            Expect(unchosenRefused && pinned && chosenRuns && swapRefused && openFolderRefused && safeFolderAccepted,
                "Chosen program ok: it runs only with the hash it was chosen with, and only from a folder others cannot write.",
                $"Pinned program: unchosen refused={unchosenRefused}, pinned={pinned}, chosen runs={chosenRuns}, swap refused={swapRefused}, " +
                $"open folder refused={openFolderRefused} ('{problem}'), safe folder accepted={safeFolderAccepted}");
        }
        finally
        {
            app.Settings.PinnedPrograms.Remove(bin);
            Directory.Delete(dir, recursive: true);
        }
    }

    private static bool Throws(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }
}
