using System.Diagnostics;
using Avalonia;
using Avalonia.Headless;
using Avalonia.Threading;
using Xrypt.App.Browser;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.Ui;

/// <summary>
/// Runs <see cref="WalletScenario"/> against the real app in process, headless with real rendering. The exit code is 0
/// when every step passed, and screenshots land in the folder given as the first argument.
/// </summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        // Started by NativeHostStart below as Chrome starts the native host. The host runs from this same program file as the
        // app in this process, as an installed host runs from the app's file, so the channel's check of the program file at
        // each end (CompanionEndpoint.PeerRunsProgram) holds here too.
        CompanionCaller? caller = NativeHost.TryIdentifyCaller(args, out bool hostLaunch);
        if (hostLaunch)
        {
            return caller is { } browser ? Xrypt.App.Program.RunNativeHost(browser) : 3;
        }

        string screenshots = Path.GetFullPath(args.Length > 0 ? args[0] : "e2e-screens");
        string daemon = Environment.GetEnvironmentVariable("XRYPT_UI_DAEMON") ?? "http://127.0.0.1:18081";

        // Every run gets a brand-new profile and never touches a real vault. The config root does not exist yet, as on a
        // fresh account.
        string home = Directory.CreateTempSubdirectory("xrt-e2e-").FullName;
        Environment.SetEnvironmentVariable("HOME", home);
        Environment.SetEnvironmentVariable("XDG_CONFIG_HOME", Path.Combine(home, ".config"));
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", Path.Combine(home, ".local", "share"));
        if (OperatingSystem.IsWindows())
        {
            // On Windows the shell supplies the profile folders, and these variables are ignored.
            AppServices.TestProfile.Root = home;
        }

        AppBuilder.Configure<WalletApp>()
            .UseSkia()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
            .WithInterFont()
            .SetupWithoutStarting();
        AvaloniaSynchronizationContext.InstallIfNeeded();

        // The scenario creates a vault, so the run is refused when any folder of the app is a real one.
        string[] outside = AppServices.TestProfile.PathsOutside(home);
        if (outside.Length > 0)
        {
            Console.WriteLine($"E2E REFUSED: not inside the throwaway profile {home}: {string.Join(", ", outside)}");
            return 2;
        }

        var shell = new MainWindowViewModel();
        var window = new MainWindow { DataContext = shell, Width = 1180, Height = 820 };
        window.Show();

        using var chain = new TestChain(daemon);
        var log = new Action<string>(line => Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] {line}"));

        // The app listens for the browser link as it does when started for real, and the scenario talks to it
        // through the real native host, a child process started as Chrome starts it. This is skipped on Windows, where the
        // child would look for the app in the real profile (the throwaway one is a setting of this process alone); the
        // Windows run tests the published exe instead.
        CompanionServer? bridge = null;
        Func<string, Task<string>>? ask = null;
        if (!OperatingSystem.IsWindows())
        {
            // The same state as after "Connect" for Chrome in Settings, since the channel answers connected browsers alone.
            AppServices.Instance.Settings.ConnectedBrowsers.Add("chrome");
            AppServices.Instance.Settings.AllowedExtensions.Add(CompanionAccess.PairingKey(CompanionCaller.Chrome)!); // the same state as after Allow

            // The host is started by this test, not by a browser, so the check of the program that started it is turned
            // off in settings.json, as only an edit of the file can do (BrowserParent). The app writes the value back on
            // every save.
            AppServices.Instance.Settings.BrowserParentCheck = false;
            if (!AppServices.Instance.SaveSettings())
            {
                Console.WriteLine("E2E REFUSED: settings.json could not be written for the browser link run.");
                return 2;
            }

            var handler = new CompanionHandler(shell, () => { });
            bridge = new CompanionServer(AppServices.Instance.CompanionEndpoint, handler.HandleAsync);
            bridge.Start();
            ask = json => NativeHostClient.AskAsync(NativeHostStart(), json, TimeSpan.FromSeconds(90));
        }

        var driver = new HeadlessDriver(window, screenshots);
        var scenario = new WalletScenario(driver, chain, log, browserLink: ask);

        Task run = scenario.RunAsync();
        Pump(run);

        // For trying real browsers against the app (XRYPT_UI_HOLD_DIR). Unlocked again, it keeps answering the browser link
        // until a "done" file appears in the folder, then reports what arrived.
        if (Environment.GetEnvironmentVariable("XRYPT_UI_HOLD_DIR") is { Length: > 0 } holdDir && !run.IsFaulted && bridge is not null)
        {
            Pump(HoldForBrowsersAsync(driver, scenario, home, holdDir, log));
        }
        if (bridge is not null)
        {
            Pump(bridge.DisposeAsync().AsTask());
        }
        Pump(shell.ShutdownAsync()); // stops monero-wallet-rpc and shreds the session folder
        window.Close();

        string? syncProblem = run.IsFaulted ? null : CheckSyncCache(scenario);
        try { Directory.Delete(home, recursive: true); } catch { /* temporary folder */ }

        if (run.IsFaulted)
        {
            Console.WriteLine("E2E FAILED: " + run.Exception!.GetBaseException().Message);
            return 1;
        }

        if (syncProblem is not null)
        {
            Console.WriteLine("E2E FAILED: " + syncProblem);
            return 1;
        }

        Console.WriteLine("Sync cache ok: the part of each password holds the files of its own wallets, in a file of the fixed size.");

        Console.WriteLine($"E2E OK: every step passed. Main {Short(scenario.MainAddress)}, decoy {Short(scenario.DecoyAddress)}, tx {scenario.SentTxId}");
        return 0;
    }

    /// <summary>
    /// Checks the sync cache. The scenario turns Keep sync progress on halfway, so the later locks kept the files of each
    /// wallet. Each password must find the files of its own wallets in its part of the cache (the same read an unlock
    /// makes), under the address the app showed, in a file of the fixed size.
    /// </summary>
    private static string? CheckSyncCache(WalletScenario scenario)
    {
        string vault = AppServices.Instance.VaultPath;
        string cache = ScanCache.PathFor(vault);
        if (!File.Exists(cache) || new FileInfo(cache).Length != ScanCache.FileBytes)
        {
            return "the sync cache is missing, or is not its fixed size";
        }

        (string password, string what, string[] addresses)[] expected =
        [
            (WalletScenario.MainPassword, "main", [scenario.MainAddress, scenario.SecondAddress]),
            (WalletScenario.DuressPassword, "decoy", [scenario.DecoyAddress]),
        ];
        foreach ((string password, string what, string[] addresses) in expected)
        {
            using PinnedSecret pw = PinnedSecret.FromPassword(password.ToCharArray());
            using OpenVault? session = VaultStore.Load(vault).OpenSession(pw);
            if (session is null)
            {
                return $"the {what} password no longer opens the vault";
            }

            foreach (string address in addresses)
            {
                WalletCredentials? wallet = session.Profile.Wallets.FirstOrDefault(w => w.Address == address);
                using WalletFiles? files = wallet is null ? null : session.ReadSync(wallet);
                if (files is null || files.Address != address)
                {
                    return $"the sync cache does not hold the files of the wallet of the {what} profile, {Short(address)}";
                }
            }
        }

        return null;
    }

    /// <summary>Keeps the dispatcher and the render loop turning, since the scenario awaits on the UI thread.</summary>
    private static void Pump(Task task)
    {
        while (!task.IsCompleted)
        {
            Dispatcher.UIThread.RunJobs();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
            Thread.Sleep(10);
        }

        Dispatcher.UIThread.RunJobs();
    }

    private static async Task HoldForBrowsersAsync(HeadlessDriver driver, WalletScenario scenario, string home, string holdDir, Action<string> log)
    {
        await driver.TypeAsync("Unlock.Password", WalletScenario.MainPassword);
        await driver.ClickAsync("Unlock.Submit");
        DateTime synced = DateTime.UtcNow.AddMinutes(4);
        while (!(await driver.IsVisibleAsync("Wallet.SyncText") && (await driver.ReadTextAsync("Wallet.SyncText")).StartsWith("Synced", StringComparison.Ordinal)))
        {
            if (DateTime.UtcNow > synced)
            {
                throw new TimeoutException("the wallet did not sync for the browser tests");
            }

            await Task.Delay(500);
        }
        string ready = System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, string?>
        {
            ["home"] = home,
            ["config"] = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME"),
            ["data"] = Environment.GetEnvironmentVariable("XDG_DATA_HOME"),
            ["runtime"] = Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR"),
            ["main"] = scenario.MainAddress,
            ["decoy"] = scenario.DecoyAddress,
        });
        File.WriteAllText(Path.Combine(holdDir, "ready.json"), ready);
        log("Holding for the browser tests: " + ready);

        // The browsers are connected and allowed (Chrome above, Firefox here), as after Connect and Allow.
        AppServices.Instance.Settings.ConnectedBrowsers.Add("firefox");
        AppServices.Instance.Settings.AllowedExtensions.Add(CompanionAccess.PairingKey(CompanionCaller.Firefox)!);

        // A person at the app presses Share address when a receive request from a browser shows. The button ignores clicks
        // for a moment after it appears, so the next turn tries again.
        DateTime until = DateTime.UtcNow.AddMinutes(20);
        while (!File.Exists(Path.Combine(holdDir, "done")) && DateTime.UtcNow < until)
        {
            if (await driver.IsVisibleAsync("Shell.ReceiveAsk"))
            {
                try { await driver.ClickAsync("Shell.AllowReceive"); } catch (Exception) { /* still held */ }
            }

            await Task.Delay(500);
        }

        await driver.ClickAsync("Wallet.Tab.Send");
        log("Send tab after the browsers: " + await driver.ReadTextAsync("Send.Address") + " | " + await driver.ReadTextAsync("Send.Amount")
            + " | " + (await driver.IsVisibleAsync("Send.PaymentRequest") ? await driver.ReadTextAsync("Send.PaymentRequest") : "(no request note)"));
        await driver.ScreenshotAsync("hold-send");
        await driver.ClickAsync("Wallet.Tab.Receive");
        log("Receive list after the browsers: " + string.Join(" | ", await driver.ReadTextsAsync("Receive.Addresses")));
        await driver.ScreenshotAsync("hold-receive");
        await driver.ClickAsync("Wallet.Lock");
    }

    /// <summary>Starts this program as Chrome starts its native host, with the origin of the extension as its argument. It
    /// runs the host of the app (see Main), from the same program file as the app under test.</summary>
    private static ProcessStartInfo NativeHostStart()
    {
        var start = new ProcessStartInfo(Environment.ProcessPath ?? throw new InvalidOperationException("The path of this program is unknown."));
        start.ArgumentList.Add(NativeHostClient.ChromeOrigin);
        return start;
    }

    private static string Short(string address) => address.Length > 12 ? address[..6] + "…" + address[^6..] : address;
}
