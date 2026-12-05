using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.VisualTree;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks of the logic fixes of the AntiGravity review for 1.0.4: the lock-time clipboard clear, the save dialogs
/// that outlive their screen, the backup check words at a lock, and the proxy read from settings.json.</summary>
internal static partial class Program
{
    private static void CheckReview104Logic()
    {
        CheckAddWalletForgetsTheCheckWordsAtLock();
        CheckLockClearsTheClipboardWithoutTheWalletView();
        CheckBackupDialogOpenAcrossLeaveWritesNothing();
        CheckAddBackupDialogOpenAcrossLockWritesNothing();
        CheckHistoryExportNeedsTheWalletOnScreen();
        CheckStoredProxyIsCheckedAtLoad();
    }

    /// <summary>A8: the three words typed into the backup check of Add wallet go with the seed at a lock, as on the create
    /// screen.</summary>
    private static void CheckAddWalletForgetsTheCheckWordsAtLock()
    {
        AddWalletViewModel add = AddWalletNew();
        add.ShowGeneratedForCheck(SampleSeed, 1_580_123);
        add.OpenVerifyCommand.Execute(null);
        add.VerifyInput1 = "sober";
        add.VerifyInput2 = "tawny";
        add.VerifyInput3 = "pebbles";
        add.VerifyMessage = "At least one word is wrong. Look at your written backup.";

        add.ScrubForLock();

        bool forgotten = add.VerifyInput1.Length == 0 && add.VerifyInput2.Length == 0 && add.VerifyInput3.Length == 0
                         && add.VerifyMessage.Length == 0 && !add.ShowVerifyOverlay && !add.SeedGenerated;
        Expect(forgotten,
            "Add wallet check words ok: the words typed into the backup check are cleared with the seed at a lock.",
            $"Add wallet check words: left after the lock '{add.VerifyInput1}', '{add.VerifyInput2}', '{add.VerifyInput3}', message '{add.VerifyMessage}', overlay={add.ShowVerifyOverlay}");
    }

    /// <summary>A3: a lock clears an address the program copied, also when no wallet screen is showing to clear it as it
    /// leaves (Settings, Add wallet or a browser copy), and forgets it once the clipboard no longer holds it.</summary>
    private static void CheckLockClearsTheClipboardWithoutTheWalletView()
    {
        var window = new Window { Width = 200, Height = 120 };
        window.Show();
        string address = SampleAddress('4', 79);
        bool placed = false, forgotten = false;
        string? left = "not read";
        try
        {
            if (window.Clipboard is { } clipboard)
            {
                Run(GuardedClipboard.SetAsync(clipboard, address));
                placed = GuardedClipboard.Remembers(address);

                var shell = new MainWindowViewModel(new UnlockViewModel()); // no window, so no wallet screen
                var profile = ProfileViewModel.ForPreview(SampleProfile());
                shell.AttachProfile(profile);
                Run(profile.LockAsync());
                forgotten = PumpUntil(() => !GuardedClipboard.RemembersAny, 5);

                Task<string?> read = clipboard.TryGetTextAsync();
                Run(read);
                left = read.Result;
            }
        }
        finally
        {
            window.Close();
        }

        Expect(placed && forgotten && left != address,
            "Lock clipboard ok: a lock clears an address the program copied when no wallet screen is showing, and forgets it.",
            $"Lock clipboard: copied and remembered={placed}, forgotten after the lock={forgotten}, still on the clipboard={left == address}");
    }

    /// <summary>A6: a seed backup whose save dialog stays open while the create screen is left (Settings, a lock, sleep)
    /// gets no words when the dialog returns, and nothing counts as saved; without a departure the words are written.</summary>
    private static void CheckBackupDialogOpenAcrossLeaveWritesNothing()
    {
        var left = new CreateWalletViewModel { RealMnemonic = CreateWords, RealSeedGenerated = true };
        string? real = "not asked";
        left.SaveBackupHandler = (contents, _) =>
        {
            left.Leave(); // the screen goes while the dialog is open
            real = contents();
            return Task.FromResult(true);
        };
        Run(left.DownloadRealBackupCommand.ExecuteAsync(null));
        bool realNothing = real is null && !left.RealBackedUp && left.BackupNotice.Length == 0 && left.Error.Length == 0;

        var decoy = new CreateWalletViewModel { DuressMnemonic = CreateWords, DuressSeedGenerated = true };
        string? duress = "not asked";
        decoy.SaveBackupHandler = (contents, _) =>
        {
            decoy.Leave();
            duress = contents();
            return Task.FromResult(true);
        };
        Run(decoy.DownloadDuressBackupCommand.ExecuteAsync(null));
        bool duressNothing = duress is null && decoy.Error.Length == 0;

        var stays = new CreateWalletViewModel { RealMnemonic = CreateWords, RealSeedGenerated = true };
        string? written = null;
        stays.SaveBackupHandler = (contents, _) =>
        {
            written = contents();
            return Task.FromResult(written is not null);
        };
        Run(stays.DownloadRealBackupCommand.ExecuteAsync(null));
        bool keptWorks = written is not null && written.Contains(CreateWords, StringComparison.Ordinal) && stays.RealBackedUp;

        Expect(realNothing && duressNothing && keptWorks,
            "Backup dialog across a departure ok: a dialog that outlives the create screen gets no words and nothing counts as saved; otherwise the words are written.",
            $"Backup dialog across a departure: real backup wrote nothing={realNothing} (saved={left.RealBackedUp}, error='{left.Error}'), decoy wrote nothing={duressNothing}, normal save works={keptWorks}");
    }

    /// <summary>A6: the same on Add wallet, where a lock scrubs the screen while the save dialog is open.</summary>
    private static void CheckAddBackupDialogOpenAcrossLockWritesNothing()
    {
        AddWalletViewModel add = AddWalletNew();
        add.ShowGeneratedForCheck(SampleSeed, 1_580_123);
        string? got = "not asked";
        add.SaveBackupHandler = (contents, _) =>
        {
            add.ScrubForLock(); // the vault locks while the dialog is open
            got = contents();
            return Task.FromResult(true);
        };
        Run(add.SaveBackupCommand.ExecuteAsync(null));

        bool nothing = got is null && !add.SeedBackedUp && add.BackupNotice.Length == 0 && add.Error.Length == 0;
        Expect(nothing,
            "Add wallet backup dialog across a lock ok: the dialog gets no words and nothing counts as saved.",
            $"Add wallet backup dialog across a lock: words handed over={got is not null}, saved={add.SeedBackedUp}, error='{add.Error}'");
    }

    /// <summary>A6: the history export writes only while the wallet view still shows the wallet it was asked for; a lock
    /// or another screen detaches the view, and a dialog that outlived that writes nothing.</summary>
    private static void CheckHistoryExportNeedsTheWalletOnScreen()
    {
        WalletViewModel vm = Wallet();
        WalletViewModel other = WalletViewModel.ForPreview(new WalletCredentials { Name = "Other" });
        Window window = ShowWallet(vm);
        WalletView? view = window.GetVisualDescendants().OfType<WalletView>().FirstOrDefault();
        bool shown = view is not null && view.ShowsWallet(vm) && !view.ShowsWallet(other);
        window.Close();
        Settle();
        bool gone = view is not null && !view.ShowsWallet(vm);

        Expect(shown && gone,
            "History export ok: it writes only while the wallet it was asked for is on screen.",
            $"History export: view found={view is not null}, writes while shown={shown}, refuses once the view left={gone}");
    }

    /// <summary>C2 and C3: a proxy in settings.json that is not an IP address and port (a hand edit, or a host name from
    /// an older version) keeps the network closed until Settings are saved, as a damaged file does, and is shown as
    /// written; a valid proxy, or none, loads as before.</summary>
    private static void CheckStoredProxyIsCheckedAtLoad()
    {
        var failed = new List<string>();
        string dir = Directory.CreateTempSubdirectory("xrtproxy_").FullName;
        try
        {
            string path = Path.Combine(dir, "settings.json");
            foreach (string bad in new[] { "--trusted-daemon", "127.0.0.1:9050@evil.example:1080", "localhost:9050", "[::1%1]:9050" })
            {
                File.WriteAllText(path, "{ \"UseBuiltInTor\": false, \"ProxyAddress\": \"" + bad + "\", \"AutoLockMinutes\": 15 }");
                AppSettings loaded = AppSettings.LoadForStart(path, vaultExists: true);
                if (!loaded.NeedsReview || loaded.ProxyAddress != bad || loaded.AutoLockMinutes != 15 || !File.Exists(path + ".bad")
                    || !AppSettings.RecoveredDescription.Contains("SOCKS proxy", StringComparison.Ordinal))
                {
                    failed.Add($"'{bad}': review={loaded.NeedsReview}, kept as written={loaded.ProxyAddress == bad}, .bad kept={File.Exists(path + ".bad")}, said='{AppSettings.RecoveredDescription}'");
                }

                File.Delete(path + ".bad");
            }

            // With the built-in Tor the proxy is never used, so a stale one that is not valid does not stop the start.
            File.WriteAllText(path, "{ \"UseBuiltInTor\": true, \"ProxyAddress\": \"localhost:9050\", \"AutoLockMinutes\": 15 }");
            AppSettings withTor = AppSettings.LoadForStart(path, vaultExists: true);
            if (withTor.NeedsReview || File.Exists(path + ".bad"))
            {
                failed.Add($"built-in Tor with an unused proxy: review={withTor.NeedsReview}, .bad written={File.Exists(path + ".bad")}");
            }

            foreach (string good in new[] { "127.0.0.1:9050", "[::1]:9050", string.Empty })
            {
                File.WriteAllText(path, "{ \"UseBuiltInTor\": false, \"ProxyAddress\": \"" + good + "\", \"AutoLockMinutes\": 15 }");
                AppSettings loaded = AppSettings.LoadForStart(path, vaultExists: true);
                if (loaded.NeedsReview || File.Exists(path + ".bad") || loaded.ProxyAddress != good)
                {
                    failed.Add($"'{good}': review={loaded.NeedsReview}, .bad written={File.Exists(path + ".bad")}");
                }
            }
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }

        Expect(failed.Count == 0,
            "Stored proxy ok: a proxy in settings.json that is not an IP address and port keeps the network closed until Settings are saved; a valid one loads as before.",
            "Stored proxy: " + string.Join("; ", failed));
    }
}
