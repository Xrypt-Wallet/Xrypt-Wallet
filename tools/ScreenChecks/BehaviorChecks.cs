using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>
/// Checks behavior that a screenshot cannot show. Each runs through the real views, so bindings and input
/// routing are part of what is checked.
/// </summary>
internal static partial class Program
{
    private static Window ShowWallet(WalletViewModel vm)
    {
        var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 1080, Height = 760 };
        window.Show();
        Settle();
        return window;
    }

    private static T Find<T>(Window window, string automationId) where T : Control =>
        window.GetVisualDescendants().OfType<T>()
            .First(c => Avalonia.Automation.AutomationProperties.GetAutomationId(c) == automationId);

    private static void Press(TopLevel top, PhysicalKey key)
    {
        top.KeyPressQwerty(key, RawInputModifiers.None);
        top.KeyReleaseQwerty(key, RawInputModifiers.None);
        Settle();
    }

    /// <summary>Waits for <paramref name="task"/> while running the work of the UI thread, which its continuations
    /// need; blocking on the task here would deadlock.</summary>
    private static void Run(Task task, int seconds = 30)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (!task.IsCompleted && sw.Elapsed < TimeSpan.FromSeconds(seconds))
        {
            Dispatcher.UIThread.RunJobs();
            Thread.Sleep(5);
        }

        if (!task.IsCompleted)
        {
            throw new TimeoutException($"Not finished after {seconds} s.");
        }

        task.GetAwaiter().GetResult();
    }

    /// <summary>Waits like <see cref="Run"/>, and returns whether <paramref name="task"/> finished in time instead of
    /// throwing.</summary>
    private static bool Finished(Task task, int seconds)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (!task.IsCompleted && sw.Elapsed < TimeSpan.FromSeconds(seconds))
        {
            Dispatcher.UIThread.RunJobs();
            Thread.Sleep(5);
        }

        return task.IsCompleted;
    }

    private static void Expect(bool ok, string passed, string failed)
    {
        if (ok)
        {
            Console.WriteLine(passed);
        }
        else
        {
            Failures.Add(failed);
        }
    }

    /// <summary>
    /// Checks the wallet switcher keys. Choosing a wallet starts its backend, so the keys and the wheel on the closed
    /// switcher must not step through the wallets; the keys open the list, the arrows move in it, and Enter chooses.
    /// </summary>
    private static void CheckSwitcherKeysOpenTheList()
    {
        WalletViewModel vm = Wallet();
        ProfileViewModel profile = vm.Profile;
        Window window = ShowWallet(vm);
        ComboBox switcher = Find<ComboBox>(window, "Wallet.Switcher");
        switcher.Focus();
        Settle();

        window.MouseWheel(switcher.TranslatePoint(new Point(20, 10), window) ?? default, new Vector(0, -1));
        Settle();
        bool wheelIgnored = profile.Active == vm && !switcher.IsDropDownOpen;

        Press(window, PhysicalKey.ArrowDown);
        bool opened = switcher.IsDropDownOpen && profile.Active == vm;
        Press(window, PhysicalKey.ArrowDown);
        Press(window, PhysicalKey.ArrowDown);
        bool browsing = switcher.IsDropDownOpen && profile.Active == vm;
        Press(window, PhysicalKey.Enter);
        string third = profile.Wallets[2].Id;
        string second = profile.Wallets[1].Id;
        bool chose = !switcher.IsDropDownOpen && profile.Active?.WalletId == third;
        bool skipped = !profile.IsOpen(second);
        window.Close();

        Expect(wheelIgnored && opened && browsing && chose && skipped,
            "Switcher ok: the wheel is ignored, Down opens the list, the arrows move in it, and Enter opens the chosen wallet alone.",
            $"Switcher keys: wheel ignored={wheelIgnored}, Down opened={opened}, browsing kept the wallet={browsing}, " +
            $"Enter chose the third={chose}, the second was never started={skipped}");
    }

    /// <summary>
    /// Checks that an edited contact reaches every form that pays it, in this wallet (where a list move drops the
    /// picker's selection) and in another open wallet, and that Pay applies the current address again even when the
    /// form already has that contact picked.
    /// </summary>
    private static void CheckContactEditsReachSendForms()
    {
        WalletViewModel everyday = Wallet();
        ProfileViewModel profile = everyday.Profile;
        Window window = ShowWallet(everyday);
        SelectTab(window, 1);
        Settle();

        ContactRow carol = profile.Contacts.First(c => c.Name == "Mira");
        everyday.SelectedSendContact = carol;
        profile.Switch(profile.Wallets[1].Id);
        WalletViewModel savings = profile.Active!;
        savings.SelectedSendContact = carol;
        var extra = new RecipientRow(2, profile) { Contact = carol };
        savings.ExtraRecipients.Add(extra);
        profile.Switch(everyday.WalletId);
        Settle();

        // From the Contacts tab she gets a new name that sorts last, so the list moves her, and a new address.
        string moved = SampleAddress('7', 77);
        SelectTab(window, 3);
        Settle();
        everyday.EditContactCommand.Execute(carol);
        everyday.ContactName = "Zoe";
        everyday.ContactAddress = moved;
        Run(everyday.SaveContactCommand.ExecuteAsync(null));
        SelectTab(window, 1);
        Settle();

        ComboBox picker = Find<ComboBox>(window, "Send.Contact");
        bool here = everyday.SendAddress == moved && ReferenceEquals(everyday.SelectedSendContact, carol)
            && ReferenceEquals(picker.SelectedItem, carol) && everyday.SendContactName == "Zoe";
        bool there = savings.SendAddress == moved && extra.Address == moved;
        bool sorted = ReferenceEquals(profile.Contacts[^1], carol);

        // Pay on the contact that is already picked gives the form the address as it is now.
        ContactRow bob = profile.Contacts.First(c => c.Name == "Juno's Prints");
        everyday.PayContactRowCommand.Execute(bob);
        string fresh = SampleAddress('5', 78);
        bob.Model.Address = fresh;
        everyday.PayContactRowCommand.Execute(bob);
        bool repaid = everyday.SendAddress == fresh;

        // Delete asks first, so one click keeps the contact and the second removes it. The forms then keep the
        // address they had, without the name.
        Run(everyday.DeleteContactCommand.ExecuteAsync(carol));
        bool asked = profile.Contacts.Any(c => c.Name == carol.Name);
        Run(everyday.DeleteContactCommand.ExecuteAsync(carol));
        bool released = asked && savings.SelectedSendContact is null && savings.SendAddress == moved && extra.Contact is null;
        window.Close();

        Expect(here && there && sorted && repaid && released,
            "Contacts ok: an edit reaches each form that pays the contact in every open wallet, Pay applies it again, and delete asks once.",
            $"Contact edits: this wallet's form followed={here} (address {everyday.SendAddress[..8]}…, picker shows " +
            $"{(picker.SelectedItem as ContactRow)?.Name ?? "nothing"}), other wallet followed={there}, list re-sorted={sorted}, " +
            $"Pay re-applied={repaid}, delete asked first and released={released}");
    }

    /// <summary>Checks that hiding amounts is one setting, followed at once by every open wallet and the account picker.</summary>
    private static void CheckHideAmountsEverywhere()
    {
        WalletViewModel first = Wallet();
        ProfileViewModel profile = first.Profile;
        profile.Switch(profile.Wallets[1].Id);
        WalletViewModel second = profile.Active!;
        profile.Switch(first.WalletId);
        first.Accounts[0].SetBalance(1_500_000_000_000, first.HideBalances);
        bool before = first.HideBalances;

        first.ToggleBalancesCommand.Execute(null);
        bool masked = second.HideBalances && first.Accounts[0].BalanceText == "●●●●●" && second.BalanceDisplay == "●●●●●";
        first.ToggleBalancesCommand.Execute(null);
        bool shown = !second.HideBalances && first.Accounts[0].BalanceText == "1.5 XMR";

        Expect(!before && masked && shown,
            "Hide amounts ok: the account picker and every open wallet follow the switch.",
            $"Hide amounts: started shown={!before}, all masked={masked}, all shown again={shown} ({first.Accounts[0].BalanceText})");
    }

    /// <summary>Checks that a note being typed survives a rebuild of the history list, as happens when a payment arrives.</summary>
    private static void CheckNoteDraftSurvivesRebuild()
    {
        WalletViewModel vm = Wallet();
        HistoryRow row = vm.History[1];
        vm.ToggleRowCommand.Execute(row);
        row.NoteDraft = "Half-typed note";
        vm.SetHistory([new Xrypt.Engine.Rpc.TransferEntry { TxId = SampleTxId(6), Type = "pool", Amount = 1, Timestamp = SampleEpoch }, .. vm.History.Select(r => r.Entry)]);
        HistoryRow again = vm.History.First(r => r.TxId == row.TxId);
        Expect(!ReferenceEquals(again, row) && again.IsExpanded && again.NoteDraft == "Half-typed note",
            "History ok: after a rebuild the open row is still open, with the note being typed.",
            $"History rebuild: rebuilt={!ReferenceEquals(again, row)}, open={again.IsExpanded}, draft='{again.NoteDraft}'");
    }

    /// <summary>Checks that the Manage sheet always opens with the seed and keys hidden.</summary>
    private static void CheckManageOpensWithSecretsHidden()
    {
        WalletViewModel vm = Wallet();
        vm.RevealedMnemonic = "abbey abbey abbey";
        vm.SecretsShown = true;
        vm.OpenManageCommand.Execute(null);
        Expect(vm.ShowManage && !vm.SecretsShown && vm.RevealedMnemonic.Length == 0,
            "Manage ok: the sheet opens with the seed and the keys hidden.",
            $"Manage sheet opened with secrets shown={vm.SecretsShown}, mnemonic kept={vm.RevealedMnemonic.Length > 0}");
    }

    /// <summary>Checks that the address of a seed wallet is kept once known, so the same wallet added again by its keys
    /// or as watch-only is recognized, even in a later session before the seed wallet is opened.</summary>
    private static void CheckSameWalletIsRecognized()
    {
        ProfileViewModel profile = ProfileViewModel.ForPreview(SampleProfile());
        WalletViewModel everyday = profile.Start();
        string address = SampleAddress('5', 7);
        Run(profile.NoteAddressAsync(everyday.WalletId, address)); // the same call that opening the wallet makes
        var add = new AddWalletViewModel(profile)
        {
            Mode = 3,
            Name = "Daily (watch)",
            DaemonAddress = "http://127.0.0.1:9", // nothing listens: the import check never gets far
            ImportAddress = address,
            ImportViewKey = new string('a', 64),
        };

        // If the duplicate went unnoticed, the import check has to fail fast instead of starting a real
        // monero-wallet-rpc from PATH, so it points at a file that does not exist.
        AppSettings settings = AppServices.Instance.Settings;
        string configured = settings.WalletRpcBinaryPath;
        settings.WalletRpcBinaryPath = Path.Combine(Path.GetTempPath(), "no-such-dir", "monero-wallet-rpc");
        try
        {
            Run(add.AddCommand.ExecuteAsync(null));
        }
        finally
        {
            settings.WalletRpcBinaryPath = configured;
        }

        Expect(add.Error == "This vault already holds that wallet, as “Daily”." && profile.Wallets.Count == 3,
            "Duplicates ok: a seed wallet added again as watch-only is recognized by the address on record.",
            $"Duplicate wallet: error '{add.Error}', wallets {profile.Wallets.Count}");
    }

    /// <summary>Runs <paramref name="check"/> with monero-wallet-rpc pointed at a missing file, so an import check fails
    /// fast instead of starting a real one from PATH.</summary>
    private static void WithoutWalletRpc(Action check)
    {
        AppSettings settings = AppServices.Instance.Settings;
        string configured = settings.WalletRpcBinaryPath;
        settings.WalletRpcBinaryPath = Path.Combine(Path.GetTempPath(), "no-such-dir", "monero-wallet-rpc");
        try
        {
            check();
        }
        finally
        {
            settings.WalletRpcBinaryPath = configured;
        }
    }

    private const string NoWalletRpc = "monero-wallet-rpc is not available, so the wallet cannot be checked. Set it up in Settings first.";

    private static readonly string TwentyFiveWords = string.Join(' ', Enumerable.Repeat("abbey", 24).Append("ability"));

    /// <summary>
    /// Checks the add-wallet screen while a slow node is asked for its height (it never answers, and the probe gives
    /// up after 10 s). The import continues with what was pressed however the form changes meanwhile, and is never
    /// saved unchecked as a new wallet; leaving the screen stops it and adds nothing. A node that times out counts as
    /// unreachable and not as a lock.
    /// </summary>
    private static void CheckAddWalletWhileTheNodeIsSlow()
    {
        using var silent = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        silent.Start(); // connections are accepted in the backlog and never answered
        string node = $"http://127.0.0.1:{((System.Net.IPEndPoint)silent.LocalEndpoint).Port}";
        ProfileViewModel profile = ProfileViewModel.ForPreview(SampleProfile());
        profile.Start();

        bool waited = false;
        string imported = "?", left = "?";
        WithoutWalletRpc(() =>
        {
            var add = new AddWalletViewModel(profile) { Mode = 1, Name = "Restored", DaemonAddress = node, ImportMnemonic = TwentyFiveWords };
            Task adding = add.AddCommand.ExecuteAsync(null);
            Pump(500);
            waited = add.Busy && !adding.IsCompleted;
            add.Mode = 0; // "New wallet", chosen during the wait
            imported = Finished(adding, 30) ? $"error '{add.Error}', {profile.Wallets.Count} wallets" : "still running after 30 s";

            // A second seed keeps this part independent of how the first one ended.
            var leaving = new AddWalletViewModel(profile) { Mode = 1, Name = "Left", DaemonAddress = node, ImportMnemonic = TwentyFiveWords.Replace("ability", "able", StringComparison.Ordinal) };
            int before = profile.Wallets.Count;
            Task stopping = leaving.AddCommand.ExecuteAsync(null);
            Pump(500);
            leaving.CancelCommand.Execute(null);
            left = Finished(stopping, 5) // the wait ends with the screen, before the probe gives up
                ? $"error '{leaving.Error}', busy {leaving.Busy}, {profile.Wallets.Count - before} added"
                : "still running 5 s after leaving";
        });

        string importedOk = $"error '{NoWalletRpc}', 3 wallets";
        string leftOk = "error '', busy False, 0 added";
        Expect(waited && imported == importedOk && left == leftOk,
            "Add wallet ok: a slow node delays an import without making it an unchecked one, and leaving the screen stops it.",
            $"Add wallet with a slow node: waited={waited}; import after the mode changed: {imported}; after leaving: {left}");
    }

    /// <summary>Checks that the same seed counts as the same wallet only on the same network.</summary>
    private static void CheckSameSeedOnAnotherNetwork()
    {
        var stagenet = new WalletCredentials { Name = "Stagenet", Network = MoneroNetwork.Stagenet, Mnemonic = TwentyFiveWords };
        ProfileViewModel profile = ProfileViewModel.ForPreview(new WalletProfile { Wallets = { stagenet }, ActiveWalletId = stagenet.Id });
        profile.Start();
        string onMainnet = string.Empty, onStagenet = string.Empty;
        WithoutWalletRpc(() =>
        {
            var mainnet = new AddWalletViewModel(profile) { Mode = 1, NetworkIndex = 0, Name = "Mainnet", DaemonAddress = "http://127.0.0.1:9", ImportMnemonic = TwentyFiveWords };
            Run(mainnet.AddCommand.ExecuteAsync(null));
            onMainnet = mainnet.Error;
            var again = new AddWalletViewModel(profile) { Mode = 1, NetworkIndex = 1, Name = "Again", DaemonAddress = "http://127.0.0.1:9", ImportMnemonic = TwentyFiveWords };
            Run(again.AddCommand.ExecuteAsync(null));
            onStagenet = again.Error;
        });

        Expect(onMainnet == NoWalletRpc && onStagenet == "This vault already holds that wallet, as “Stagenet”.",
            "Duplicates ok: the same seed on another network is another wallet; on the same network it is refused.",
            $"Same seed: on mainnet '{onMainnet}', on stagenet '{onStagenet}'");
    }

    /// <summary>Checks that hidden amounts stay hidden in the overspend message of Send.</summary>
    private static void CheckOverspendKeepsTheBalanceHidden()
    {
        WalletViewModel vm = Wallet();
        vm.HideBalances = true;
        vm.SendAddress = SampleAddress('5', 40);
        vm.SendAmountText = "100";
        Run(vm.ReviewSendCommand.ExecuteAsync(null));
        Expect(vm.SendResult.StartsWith("That is more than your spendable balance.", StringComparison.Ordinal) && !vm.SendResult.Contains("11.98", StringComparison.Ordinal),
            "Hide amounts ok: the overspend message of Send leaves the hidden balance out.",
            $"Overspend with amounts hidden: '{vm.SendResult}'");
    }

    /// <summary>Checks that only the first address of account 0 is titled the main address.</summary>
    private static void CheckAccountAddressTitles()
    {
        string main = new AddressRow(0, 0, SampleAddress('5', 1), "", used: false).Title;
        string account = new AddressRow(1, 0, SampleAddress('7', 2), "", used: false).Title;
        string sub = new AddressRow(1, 3, SampleAddress('7', 3), "", used: false).Title;
        Expect(main == "Main address" && account == "Account address" && sub == "Subaddress #3",
            "Addresses ok: the first address of another account is not titled the main address.",
            $"Address titles: (0,0) '{main}', (1,0) '{account}', (1,3) '{sub}'");
    }

    /// <summary>Checks that a lock (through its owner token) or the app's exit ends temporary backend work, and that
    /// waiting for it returns once the work has really ended.</summary>
    private static void CheckTemporaryBackendsEnd()
    {
        var backends = new ScratchBackends();
        using var owner = new CancellationTokenSource();
        bool ownedEnded = false, exitEnded = false;
        Task<int> owned = backends.RunAsync(async ct =>
        {
            try { await Task.Delay(Timeout.Infinite, ct); }
            finally { ownedEnded = true; }
            return 0;
        }, owner.Token);
        Task<int> loose = backends.RunAsync(async ct =>
        {
            try { await Task.Delay(Timeout.Infinite, ct); }
            finally { exitEnded = true; }
            return 0;
        });

        owner.Cancel();
        Run(backends.WhenEndedAsync(owner.Token));
        bool lockEndsOwn = ownedEnded && owned.IsCanceled && !loose.IsCompleted;
        Run(backends.StopAllAsync());
        bool exitEndsAll = exitEnded && loose.IsCanceled;
        bool refused = backends.RunAsync(_ => Task.FromResult(1)).IsCanceled;

        Expect(lockEndsOwn && exitEndsAll && refused,
            "Temporary backends ok: a lock ends its own, exit ends the rest, and nothing starts after exit.",
            $"Temporary backends: lock ended its own only={lockEndsOwn}, exit ended the rest={exitEndsAll}, refused after exit={refused}");
    }

    /// <summary>Checks that the pixel field of the backdrop lights up around the pointer, measured on the same patch of
    /// the rendered unlock screen before and after the pointer reaches it.</summary>
    private static void CheckBackdropFollowsPointer()
    {
        var window = new MainWindow { DataContext = new MainWindowViewModel(new UnlockViewModel()), Width = 1080, Height = 760 };
        window.Show();
        Settle();
        var patch = new PixelRect(800, 560, 120, 80);
        double before = Brightness(window, patch);
        window.MouseMove(new Point(860, 600));
        Settle();
        double after = Brightness(window, patch);
        window.MouseMove(new Point(-500, -500));
        window.Close();
        Expect(after > before * 1.15,
            "Backdrop ok: the pixel field lights up around the pointer.",
            $"Backdrop: the patch under the pointer went {before:F2} -> {after:F2} (expected brighter)");
    }

    /// <summary>Returns the mean of R+G+B over a patch of the rendered frame of the window.</summary>
    private static double Brightness(Window window, PixelRect patch)
    {
        using var frame = window.CaptureRenderedFrame()!;
        using var buffer = frame.Lock();
        var row = new byte[patch.Width * 4];
        double sum = 0;
        for (int y = patch.Y; y < patch.Bottom; y++)
        {
            System.Runtime.InteropServices.Marshal.Copy(buffer.Address + (y * buffer.RowBytes) + (patch.X * 4), row, 0, row.Length);
            for (int i = 0; i < row.Length; i += 4)
            {
                sum += row[i] + row[i + 1] + row[i + 2];
            }
        }

        return sum / (patch.Width * patch.Height);
    }

    /// <summary>Checks that stopping the built-in Tor while a start is still yielding leaves TorState.Off instead of
    /// Failed.</summary>
    private static void CheckTorStopWhileStartingStaysOff()
    {
        string temp = Path.Combine(Path.GetTempPath(), "xrt-tor-stop-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        try
        {
            var tor = new TorController(() => temp, () => temp, () => string.Empty, () => false);
            Task<string> start = tor.EnsureStartedAsync();
            Task stop = tor.StopAsync();
            Run(Task.WhenAll(
                start.ContinueWith(static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default),
                stop));
            Expect(tor.State == TorState.Off && tor.SocksAddress.Length == 0 && tor.Detail.Length == 0,
                "Tor lifecycle ok: stopping while starting leaves TorState.Off, not Failed.",
                $"Tor stop-during-start ended in {tor.State} ('{tor.Detail}')");

            // A stop with nothing running finishes at once and must not be kept as in flight. Otherwise every later
            // stop (Tor turned off, the app exiting) would return it and leave tor running.
            var idle = new TorController(() => temp, () => temp, () => string.Empty, () => false);
            Run(idle.StopAsync());
            Run(idle.StopAsync());
            Expect(!idle.StopInFlight && !tor.StopInFlight,
                "Tor lifecycle ok: a stop with nothing running is not kept, so the next stop does stop tor.",
                $"Tor stop left a finished stop in flight (idle={idle.StopInFlight}, after start={tor.StopInFlight})");
        }
        finally
        {
            try { Directory.Delete(temp, recursive: true); } catch (IOException) { }
        }
    }

    /// <summary>Checks that restoring a backup vault from Settings sets VaultExists, and that a locked profile refuses
    /// ChangePasswordAsync while still wiping the caller's password buffers.</summary>
    private static void CheckSettingsRestoreUpdatesVaultExists()
    {
        // The vault path lies inside the throwaway profile, since Main refuses to run otherwise. A vault left by an
        // earlier check is moved aside and put back, so later checks find what they expect.
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-restore-check";
        bool hadVault = File.Exists(vaultPath);
        string backupPath = Path.Combine(Path.GetTempPath(), "xrt-restore-test-" + Guid.NewGuid().ToString("N") + ".dat");
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            using (PinnedSecret pw = PinnedSecret.FromPassword("test-password-123".ToCharArray()))
            {
                VaultStore.Create(
                    backupPath,
                    pw,
                    new WalletCredentials
                    {
                        Name = WalletCredentials.DefaultName,
                        Network = MoneroNetwork.Stagenet,
                        Mnemonic = "abandon",
                        RestoreHeight = 1,
                        DaemonAddress = "http://127.0.0.1:38081",
                        EphemeralWalletPassword = "secret",
                    },
                    argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            var vm = new SettingsViewModel();
            bool before = vm.VaultExists;
            vm.RestorePickHandler = () => Task.FromResult<string?>(backupPath);
            Run(vm.RestoreVaultCommand.ExecuteAsync(null));
            Expect(!before && vm.BackupOk && vm.VaultExists && VaultStore.Exists(vaultPath),
                "Settings restore ok: VaultExists flips to true right after restoring a backup.",
                $"Settings restore: before={before}, backupOk={vm.BackupOk}, vaultExists={vm.VaultExists}, exists={VaultStore.Exists(vaultPath)}, msg='{vm.BackupResult}'");

            // A vault that is missing leaves its copy, which can be newer than the backup and is kept under a dated name.
            string copyPath = VaultStore.RecoveryPath(vaultPath);
            using (PinnedSecret pw = PinnedSecret.FromPassword("test-password-123".ToCharArray()))
            {
                VaultStore.Load(vaultPath).Unlock(pw);
            }

            File.Delete(vaultPath);
            byte[] copy = File.ReadAllBytes(copyPath);
            Run(vm.RestoreVaultCommand.ExecuteAsync(null));
            string[] kept = Directory.GetFiles(Path.GetDirectoryName(vaultPath)!, Path.GetFileName(vaultPath) + ".replaced-2*");
            Expect(vm.BackupOk && !File.Exists(copyPath) && kept.Length == 1 && File.ReadAllBytes(kept[0]).SequenceEqual(copy),
                "Settings restore ok: the copy of a missing vault is kept.",
                $"Settings restore over a missing vault: ok={vm.BackupOk}, copy still there={File.Exists(copyPath)}, kept {kept.Length}, msg='{vm.BackupResult}'");
            foreach (string file in kept)
            {
                File.Delete(file);
            }

            using PinnedSecret openPw = PinnedSecret.FromPassword("test-password-123".ToCharArray());
            using OpenVault session = VaultStore.Load(vaultPath).OpenSession(openPw)!;
            var profile = new ProfileViewModel(session);
            Run(profile.LockAsync());
            char[] cur = "test-password-123".ToCharArray();
            char[] nxt = "new-password-456".ToCharArray();
            bool disposedThrew = false;
            try
            {
                Run(profile.ChangePasswordAsync(cur, nxt));
            }
            catch (ObjectDisposedException)
            {
                disposedThrew = true;
            }

            Expect(disposedThrew && cur.All(c => c == '\0') && nxt.All(c => c == '\0'),
                "Profile lock ok: ChangePasswordAsync throws ObjectDisposedException after lock and wipes buffers.",
                $"Profile lock: threw={disposedThrew}, curZero={cur.All(c => c == '\0')}, nxtZero={nxt.All(c => c == '\0')}");
        }
        finally
        {
            try { File.Delete(backupPath); } catch (IOException) { }
            try
            {
                if (hadVault)
                {
                    File.Move(aside, vaultPath, overwrite: true);
                }
                else if (File.Exists(vaultPath))
                {
                    File.Delete(vaultPath);
                }
            }
            catch (IOException)
            {
            }
        }
    }

    /// <summary>Checks that Enhanced Security draws a green border around the whole window over every screen, and that
    /// the border takes no click (the title bar still drags and its buttons still press).</summary>
    private static void CheckEnhancedBorder()
    {
        var shell = new MainWindowViewModel(new UnlockViewModel());
        var window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
        window.Show();
        Settle();
        Border border = Find<Border>(window, "Shell.EnhancedBorder");
        bool hiddenWhenOff = !border.IsVisible;
        shell.EnhancedSecurityActive = true;
        Settle();
        bool coversWindow = border.IsEffectivelyVisible
                            && border.Bounds.Width >= window.ClientSize.Width - 1 && border.Bounds.Height >= window.ClientSize.Height - 1;
        bool clickPasses = !border.IsHitTestVisible && window.InputHitTest(new Point(1, 400)) != border;
        (byte c0, byte green, byte c2) = PixelAt(window, 0, 400);
        bool isGreen = green > 180 && green > c0 && green > c2;
        window.Close();
        Expect(hiddenWhenOff && coversWindow && clickPasses && isGreen,
            "Enhanced Security border ok: absent while off, and while on a green edge around the window that takes no click.",
            $"Enhanced Security border: hidden while off={hiddenWhenOff}, covers the window={coversWindow}, click passes={clickPasses}, edge pixel=({c0},{green},{c2})");
    }

    /// <summary>S5-04: checks that a start with Enhanced Security confirmed reports what Windows refused, says nothing
    /// when everything worked, and that a refused backend is reported once it is known.</summary>
    private static void CheckEnhancedStartShortfall()
    {
        var quiet = new MainWindowViewModel(new UnlockViewModel()) { EnhancedSecurityShortfall = () => null };
        quiet.EnhancedSecurityStarted();
        bool silentWhenWhole = !quiet.HasNotice;

        const string refused = "screenshots and screen sharing may still capture the window. Details are in the log.";
        var shell = new MainWindowViewModel(new UnlockViewModel()) { EnhancedSecurityShortfall = () => refused };
        shell.EnhancedSecurityStarted();
        bool toldAtStart = shell.Notice == MainWindowViewModel.ShortfallNoticeStart + refused && shell.NoticeIsWarning;
        shell.DismissNoticeCommand.Execute(null);
        shell.EnhancedSecurityBackendUnprotected();
        bool toldOfBackend = shell.Notice == MainWindowViewModel.BackendUnprotectedNotice && shell.NoticeIsWarning;
        Expect(silentWhenWhole && toldAtStart && toldOfBackend,
            "Enhanced Security start report ok: nothing when whole, a warning for what Windows refused, and one for a refused backend.",
            $"Enhanced Security start report: silent when whole={silentWhenWhole}, told at start={toldAtStart}, told of backend={toldOfBackend}");
    }

    /// <summary>Checks that Enhanced Security saved on Linux starts no countdown: it is kept, a closable notice asks for a
    /// restart, and turning it off takes that notice away.</summary>
    private static void CheckEnhancedWaitsForRestart()
    {
        AppSettings settings = AppServices.Instance.Settings;
        (bool wasOn, bool wasConfirmed) = (settings.EnhancedSecurity, settings.EnhancedSecurityConfirmed);
        try
        {
            bool applied = false;
            var shell = new MainWindowViewModel(new UnlockViewModel()) { EnhancedSecurityNeedsRestart = true, ApplyEnhancedSecurity = on => applied |= on };
            (settings.EnhancedSecurity, settings.EnhancedSecurityConfirmed) = (true, false);
            shell.OnEnhancedSecurityChanged(true);
            bool kept = settings.EnhancedSecurityConfirmed && !shell.ConfirmingEnhancedSecurity && !applied;
            bool asked = shell.Notice == MainWindowViewModel.OnAfterRestartNotice;
            shell.OnEnhancedSecurityChanged(false);
            bool takenBack = shell.Notice != MainWindowViewModel.OnAfterRestartNotice;
            shell.DismissNoticeCommand.Execute(null);
            Expect(kept && asked && takenBack && !shell.HasNotice,
                "Enhanced Security on Linux ok: it is kept without a countdown, and a closable notice asks for a restart.",
                $"Enhanced Security on Linux: kept={kept}, asked for a restart={asked}, notice taken back={takenBack}, closable={!shell.HasNotice}");
        }
        finally
        {
            (settings.EnhancedSecurity, settings.EnhancedSecurityConfirmed) = (wasOn, wasConfirmed);
            AppServices.Instance.SaveSettings();
        }
    }

    /// <summary>Checks that Keep sync progress is off by default, saves on, and removes the kept file when saved off.</summary>
    private static void CheckKeepSyncProgressSwitch()
    {
        AppSettings settings = AppServices.Instance.Settings;
        bool before = settings.KeepSyncProgress;
        string cache = ScanCache.PathFor(AppServices.Instance.VaultPath);
        try
        {
            bool offByDefault = !new AppSettings().KeepSyncProgress;
            var vm = new SettingsViewModel { KeepSyncProgress = true };
            Run(vm.SaveCommand.ExecuteAsync(null));
            bool savedOn = settings.KeepSyncProgress;

            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(cache)!);
            File.WriteAllBytes(cache, new byte[4096]);
            vm.KeepSyncProgress = false;
            Run(vm.SaveCommand.ExecuteAsync(null));
            bool removed = Finished(Task.Run(async () =>
            {
                while (File.Exists(cache))
                {
                    await Task.Delay(50);
                }
            }), 10);
            Expect(offByDefault && savedOn && !settings.KeepSyncProgress && removed,
                "Keep sync progress ok: off by default, saved on, and saved off it removes the kept file.",
                $"Keep sync progress: off by default={offByDefault}, saved on={savedOn}, saved off={!settings.KeepSyncProgress}, file removed={removed}");
        }
        finally
        {
            settings.KeepSyncProgress = before;
            try
            {
                AppServices.Instance.SaveSettings();
                File.Delete(cache);
            }
            catch (IOException)
            {
            }
        }
    }

    /// <summary>Checks the themes. Every color token has a value in each theme, Dark is the default and the meaning of an
    /// unknown value, each variant falls back to Dark or Light as it should, every theme saves and applies at once, and
    /// an open window repaints, including the backdrop drawn in code (black and warm in the Monero theme, dark in
    /// Dreamland and Sinister, light in Regal).</summary>
    private static void CheckTheme()
    {
        AppSettings settings = AppServices.Instance.Settings;
        string before = settings.Theme;
        Application app = Application.Current!;
        try
        {
            IDictionary<ThemeVariant, IThemeVariantProvider> themes = ((ResourceDictionary)app.Resources).ThemeDictionaries;
            var dark = (ResourceDictionary)themes[ThemeVariant.Dark];
            var light = (ResourceDictionary)themes[ThemeVariant.Light];
            var monero = (ResourceDictionary)themes[AppTheme.MoneroVariant];
            var others = new[] { light, monero, (ResourceDictionary)themes[AppTheme.DreamlandVariant],
                                 (ResourceDictionary)themes[AppTheme.RegalVariant], (ResourceDictionary)themes[AppTheme.SinisterVariant] };
            // Every theme has every Dark token. Light and Monero have no others; the newer themes also name the Fluent
            // brushes of a checked radio button, check box and switch, which Fluent would otherwise take from the base.
            // The names are Fluent's own (a misspelled one would be ignored and leave the base theme's accent), so the extras
            // of each newer theme are exactly this list.
            string[] fluentBrushes =
            [
                "CheckBoxCheckBackgroundFillChecked", "CheckBoxCheckBackgroundFillCheckedPointerOver", "CheckBoxCheckBackgroundFillCheckedPressed",
                "CheckBoxCheckBackgroundStrokeCheckedPointerOver", "CheckBoxCheckBackgroundStrokeCheckedPressed",
                "CheckBoxCheckGlyphForegroundChecked", "CheckBoxCheckGlyphForegroundCheckedPointerOver", "CheckBoxCheckGlyphForegroundCheckedPressed",
                "RadioButtonCheckGlyphFill", "RadioButtonCheckGlyphFillPointerOver", "RadioButtonCheckGlyphFillPressed",
                "RadioButtonOuterEllipseCheckedFill", "RadioButtonOuterEllipseCheckedFillPointerOver", "RadioButtonOuterEllipseCheckedFillPressed",
                "RadioButtonOuterEllipseCheckedStroke", "RadioButtonOuterEllipseCheckedStrokePointerOver", "RadioButtonOuterEllipseCheckedStrokePressed",
                "ToggleSwitchFillOn", "ToggleSwitchFillOnPointerOver", "ToggleSwitchFillOnPressed",
                "ToggleSwitchKnobFillOn", "ToggleSwitchKnobFillOnPointerOver", "ToggleSwitchKnobFillOnPressed",
                "ToggleSwitchStrokeOn", "ToggleSwitchStrokeOnPointerOver", "ToggleSwitchStrokeOnPressed",
            ];
            var newThemes = new[] { (ResourceDictionary)themes[AppTheme.DreamlandVariant], (ResourceDictionary)themes[AppTheme.RegalVariant],
                                (ResourceDictionary)themes[AppTheme.SinisterVariant] };
            bool sameKeys = others.All(d => dark.Keys.All(d.ContainsKey))
                            && newThemes.All(d => d.Keys.Where(k => !dark.ContainsKey(k)).Select(k => k as string).Order(StringComparer.Ordinal)
                                .SequenceEqual(fluentBrushes))
                            && light.Count == dark.Count && monero.Count == dark.Count;
            bool defaults = new AppSettings().Theme == AppTheme.Dark
                            && AppTheme.VariantFor(null) == ThemeVariant.Dark
                            && AppTheme.VariantFor("Sepia") == ThemeVariant.Dark
                            && AppTheme.VariantFor(AppTheme.System) == ThemeVariant.Default
                            && AppTheme.VariantFor(AppTheme.Monero) == AppTheme.MoneroVariant
                            && AppTheme.MoneroVariant.InheritVariant == ThemeVariant.Dark
                            && AppTheme.VariantFor(AppTheme.Dreamland) == AppTheme.DreamlandVariant
                            && AppTheme.DreamlandVariant.InheritVariant == ThemeVariant.Dark
                            && AppTheme.VariantFor(AppTheme.Regal) == AppTheme.RegalVariant
                            && AppTheme.RegalVariant.InheritVariant == ThemeVariant.Light
                            && AppTheme.VariantFor(AppTheme.Sinister) == AppTheme.SinisterVariant
                            && AppTheme.SinisterVariant.InheritVariant == ThemeVariant.Dark;

            var window = new MainWindow { DataContext = new MainWindowViewModel(new UnlockViewModel()), Width = 1080, Height = 760 };
            window.Show();
            Settle();
            var corner = new PixelRect(20, 680, 80, 60);
            double darkGround = Brightness(window, corner);

            // The first and third bytes of a pixel are its blue and red (or red and blue, by platform): which of the two
            // is larger flips between the blue dark theme and the warm Monero one, whichever order the frame uses.
            int Tint()
            {
                int first = 0, third = 0;
                foreach ((int x, int y) in new[] { (900, 140), (960, 100), (1000, 180) })
                {
                    (byte p0, _, byte p2) = PixelAt(window, x, y);
                    first += p0;
                    third += p2;
                }

                return Math.Sign(first - third);
            }

            int darkTint = Tint();

            var vm = new SettingsViewModel { ThemeMode = 1 };
            bool unsaved = vm.HasUnsavedChanges();
            Run(vm.SaveCommand.ExecuteAsync(null));
            Settle();
            bool savedLight = settings.Theme == AppTheme.Light && app.ActualThemeVariant == ThemeVariant.Light;
            double lightGround = Brightness(window, corner);

            vm.ThemeMode = 3;
            Run(vm.SaveCommand.ExecuteAsync(null));
            Settle();
            bool savedMonero = settings.Theme == AppTheme.Monero && app.ActualThemeVariant == AppTheme.MoneroVariant;
            double moneroGround = Brightness(window, corner);
            int moneroTint = Tint();

            // Dreamland and Sinister draw on a dark ground, Regal on a light one, each saved and applied at once.
            var newer = new List<(string Name, bool Saved, double Ground)>();
            foreach ((int mode, string name, ThemeVariant variant) in new[]
                     {
                         (4, AppTheme.Dreamland, AppTheme.DreamlandVariant), (5, AppTheme.Regal, AppTheme.RegalVariant),
                         (6, AppTheme.Sinister, AppTheme.SinisterVariant),
                     })
            {
                vm.ThemeMode = mode;
                Run(vm.SaveCommand.ExecuteAsync(null));
                Settle();
                newer.Add((name, settings.Theme == name && app.ActualThemeVariant == variant, Brightness(window, corner)));
            }

            vm.ThemeMode = 0;
            Run(vm.SaveCommand.ExecuteAsync(null));
            Settle();
            double backToDark = Brightness(window, corner);
            window.Close();

            bool warm = darkTint != 0 && moneroTint == -darkTint;
            bool newerOk = newer.All(n => n.Saved)
                           && newer[0].Ground < 200 && newer[1].Ground > 600 && newer[2].Ground < 120;
            Expect(sameKeys && defaults && unsaved && savedLight && savedMonero && warm && newerOk
                   && darkGround < 120 && lightGround > 600 && moneroGround < 120 && backToDark < 120,
                "Theme ok: each color token has a value in every theme, Dark is the default, each theme saves and applies at once, and an open window repaints.",
                $"Theme: same keys={sameKeys} ({dark.Count}/{string.Join("/", others.Select(o => o.Count))}), defaults={defaults}, unsaved={unsaved}, saved light={savedLight}, saved monero={savedMonero}, warm={warm} ({darkTint}/{moneroTint}), ground {darkGround:F0} -> {lightGround:F0} -> {moneroGround:F0} -> {backToDark:F0}, newer {string.Join(", ", newer.Select(n => $"{n.Name} saved={n.Saved} ground={n.Ground:F0}"))}");
        }
        finally
        {
            settings.Theme = before;
            AppTheme.Apply(before);
            AppServices.Instance.SaveSettings();
        }
    }

    /// <summary>Returns the first three bytes of one pixel of the rendered frame of the window.</summary>
    private static (byte, byte, byte) PixelAt(Window window, int x, int y)
    {
        using var frame = window.CaptureRenderedFrame()!;
        using var buffer = frame.Lock();
        var pixel = new byte[4];
        System.Runtime.InteropServices.Marshal.Copy(buffer.Address + (y * buffer.RowBytes) + (x * 4), pixel, 0, 4);
        return (pixel[0], pixel[1], pixel[2]);
    }

    /// <summary>Checks that turning Enhanced Security off takes a password of the vault. No password or a wrong one
    /// leaves it on and saves nothing; from the unlock screen either password works, and checking the decoy password
    /// does not fire its wipe. Also renders the screen that asks.</summary>
    private static void CheckEnhancedOffTakesThePassword(string outDir)
    {
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-enhanced-check";
        bool hadVault = File.Exists(vaultPath);
        AppSettings settings = AppServices.Instance.Settings;
        (bool wasOn, bool wasConfirmed) = (settings.EnhancedSecurity, settings.EnhancedSecurityConfirmed);
        Window? window = null;
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            static WalletCredentials Secrets(string words, bool wipe = false) => new()
            {
                Network = MoneroNetwork.Stagenet,
                Mnemonic = words,
                RestoreHeight = 1,
                DaemonAddress = "http://127.0.0.1:38081",
                EphemeralWalletPassword = "secret",
                WipeOtherSlotOnUnlock = wipe,
            };
            using (PinnedSecret main = PinnedSecret.FromPassword("main-password-123".ToCharArray()))
            using (PinnedSecret duress = PinnedSecret.FromPassword("duress-password-456".ToCharArray()))
            {
                VaultStore.Create(vaultPath, main, Secrets("real"), duress, Secrets("decoy", wipe: true), new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            (settings.EnhancedSecurity, settings.EnhancedSecurityConfirmed) = (true, true);
            var vm = new SettingsViewModel { Section = SettingsSection.Security };
            bool quietWhileOn = !vm.EnhancedOffNeedsPassword;
            vm.EnhancedSecurity = false;
            bool asks = vm.EnhancedOffNeedsPassword;

            window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 1080, Height = 760 };
            window.Show();
            Settle();
            ScrollToNamed(window, "Settings.EnhancedCard", above: 40);
            Settle();
            string path = Path.Combine(outDir, "settings-enhanced-off.png");
            using (var frame = window.CaptureRenderedFrame())
            {
                frame!.Save(path, Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
            }

            Console.WriteLine("wrote " + path);
            CheckAccessibleNames("settings-enhanced-off", window);
            bool panelShown = window.GetVisualDescendants().OfType<StackPanel>()
                .FirstOrDefault(p => Avalonia.Automation.AutomationProperties.GetAutomationId(p) == "Settings.EnhancedOffPanel")?.IsEffectivelyVisible == true
                && Find<Border>(window, "Settings.ConfirmPanel").IsEffectivelyVisible;

            Run(vm.SaveCommand.ExecuteAsync(null));
            bool emptyRefused = settings.EnhancedSecurity && vm.SavedMessage.StartsWith("Type your password", StringComparison.Ordinal);

            vm.ConfirmPassword.Set("not-the-password-789");
            Run(vm.SaveCommand.ExecuteAsync(null));
            bool wrongRefused = settings.EnhancedSecurity && vm.ConfirmPassword.Length == 0
                                && vm.SavedMessage.StartsWith("Wrong password.", StringComparison.Ordinal);

            vm.ConfirmPassword.Set("duress-password-456");
            Run(vm.SaveCommand.ExecuteAsync(null));
            bool turnedOff = !settings.EnhancedSecurity && !vm.EnhancedOffNeedsPassword
                             && !vm.SavedMessage.Contains("still on", StringComparison.Ordinal);

            using PinnedSecret realPassword = PinnedSecret.FromPassword("main-password-123".ToCharArray());
            bool noWipe = VaultStore.Load(vaultPath).CheckPassword(realPassword);

            Expect(quietWhileOn && asks && panelShown && emptyRefused && wrongRefused && turnedOff && noWipe,
                "Enhanced Security off ok: it takes a password of the vault, a missing or wrong one saves nothing, and the decoy password wipes nothing.",
                $"Enhanced Security off: quiet while on={quietWhileOn}, asks={asks}, panel={panelShown}, empty refused={emptyRefused}, wrong refused={wrongRefused}, turned off={turnedOff}, no wipe={noWipe}, message='{vm.SavedMessage}'");
        }
        finally
        {
            window?.Close();
            (settings.EnhancedSecurity, settings.EnhancedSecurityConfirmed) = (wasOn, wasConfirmed);
            try
            {
                AppServices.Instance.SaveSettings();
                if (hadVault)
                {
                    File.Move(aside, vaultPath, overwrite: true);
                }
                else if (File.Exists(vaultPath))
                {
                    File.Delete(vaultPath);
                }
            }
            catch (IOException)
            {
            }
        }
    }

    /// <summary>Checks the Settings gate. Settings choose the program each seed is handed to, so with a vault and no
    /// profile open they open only behind one of its passwords. A wrong one keeps them shut, either one opens them
    /// (the decoy password without a wipe), Back returns to the lock screen, and "Choose my copy" on the startup
    /// screen leads there too. Opened without the gate (a vault restored from the create screen, or a wallet open),
    /// another monero-wallet-rpc or tor takes a password, and with a wallet open it takes that wallet's own. Also
    /// renders the gate and the question.</summary>
    private static void CheckSettingsGate(string outDir)
    {
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-gate-check";
        bool hadVault = File.Exists(vaultPath);
        AppSettings settings = AppServices.Instance.Settings;
        string rpcBefore = settings.WalletRpcBinaryPath;
        const string Other = "/opt/other/monero-wallet-rpc";
        const string Third = "/opt/third/monero-wallet-rpc";
        var windows = new List<Window>();
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            static WalletCredentials Secrets(string words, bool wipe = false) => new()
            {
                Network = MoneroNetwork.Stagenet,
                Mnemonic = words,
                RestoreHeight = 1,
                DaemonAddress = "http://127.0.0.1:38081",
                EphemeralWalletPassword = "secret",
                WipeOtherSlotOnUnlock = wipe,
            };
            using (PinnedSecret main = PinnedSecret.FromPassword("main-password-123".ToCharArray()))
            using (PinnedSecret duress = PinnedSecret.FromPassword("duress-password-456".ToCharArray()))
            {
                VaultStore.Create(vaultPath, main, Secrets("real"), duress, Secrets("decoy", wipe: true), new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            // "Choose my copy" on the startup screen leads to Settings and not to a file picker.
            var startup = new StartupViewModel(preview: true);
            bool picked = false;
            bool toSettings = false;
            startup.BrowseHandler = () =>
            {
                picked = true;
                return Task.FromResult<string?>(null);
            };
            startup.SettingsRequested += () => toSettings = true;
            Run(startup.ChooseOwnCopyCommand.ExecuteAsync(null));
            bool startupDefers = toSettings && !picked;

            var shell = new MainWindowViewModel(new UnlockViewModel());
            shell.OpenSettingsCommand.Execute(null);
            var gate = shell.Current as SettingsGateViewModel;
            bool gated = gate is not null && shell.SettingsOpen;
            Window window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
            windows.Add(window);
            window.Show();
            Settle();
            Shoot(window, Path.Combine(outDir, "settings-locked.png"));
            CheckAccessibleNames("settings-locked", window);

            gate!.Password.Set("not-the-password-789");
            Run(gate.OpenCommand.ExecuteAsync(null));
            bool wrongKeepsShut = ReferenceEquals(shell.Current, gate) && gate.Error.Length > 0 && gate.Password.Length == 0;

            gate.Password.Set("duress-password-456");
            Run(gate.OpenCommand.ExecuteAsync(null));
            var opened = shell.Current as SettingsViewModel;
            opened!.WalletRpcBinaryPath = Other;
            bool quietBehindGate = !opened.SaveNeedsPassword;
            Run(opened.SaveCommand.ExecuteAsync(null));
            bool savedBehindGate = settings.WalletRpcBinaryPath == Other;
            opened.CloseCommand.Execute(null);
            bool closedToLock = shell.Current is UnlockViewModel && !shell.SettingsOpen;

            shell.OpenSettingsCommand.Execute(null);
            (shell.Current as SettingsGateViewModel)?.BackCommand.Execute(null);
            bool backToLock = shell.Current is UnlockViewModel && !shell.SettingsOpen;

            // Without the gate, another program takes either password of the vault.
            var plain = new SettingsViewModel { WalletRpcBinaryPath = Third };
            bool plainAsks = plain.ProgramChangeNeedsPassword && plain.ConfirmReason.Contains("monero-wallet-rpc", StringComparison.Ordinal);
            Run(plain.SaveCommand.ExecuteAsync(null));
            bool emptyRefused = settings.WalletRpcBinaryPath == Other && plain.SavedMessage.StartsWith("Type your password", StringComparison.Ordinal);
            plain.ConfirmPassword.Set("not-the-password-789");
            Run(plain.SaveCommand.ExecuteAsync(null));
            bool wrongRefused = settings.WalletRpcBinaryPath == Other && plain.ConfirmPassword.Length == 0
                                && plain.SavedMessage.StartsWith("Wrong password.", StringComparison.Ordinal);
            plain.TorBinaryPath = "/opt/other/tor";
            bool torAsks = plain.ConfirmReason.Contains("a different tor", StringComparison.Ordinal);
            plain.TorBinaryPath = settings.TorBinaryPath;
            plain.WalletRpcBinaryPath = Other;
            bool takenBack = !plain.SaveNeedsPassword;
            plain.WalletRpcBinaryPath = Third;
            plain.ConfirmPassword.Set("main-password-123");
            Run(plain.SaveCommand.ExecuteAsync(null));
            bool rightSaves = settings.WalletRpcBinaryPath == Third && !plain.SaveNeedsPassword;

            // With a wallet open, it takes that wallet's password and not the other one in the vault.
            using PinnedSecret openPw = PinnedSecret.FromPassword("main-password-123".ToCharArray());
            using OpenVault session = VaultStore.Load(vaultPath).OpenSession(openPw)!;
            var profile = new ProfileViewModel(session);
            var unlocked = new SettingsViewModel(profile) { WalletRpcBinaryPath = Other };
            bool unlockedAsks = unlocked.SaveNeedsPassword && unlocked.ConfirmReason.Contains("the password you unlocked with", StringComparison.Ordinal);
            Window askWindow = new MainWindow { DataContext = new MainWindowViewModel(unlocked), Width = 1080, Height = 760 };
            windows.Add(askWindow);
            askWindow.Show();
            Settle();
            Shoot(askWindow, Path.Combine(outDir, "settings-program-password.png"));
            CheckAccessibleNames("settings-program-password", askWindow);
            unlocked.ConfirmPassword.Set("duress-password-456");
            Run(unlocked.SaveCommand.ExecuteAsync(null));
            bool otherSlotRefused = settings.WalletRpcBinaryPath == Third
                                    && unlocked.SavedMessage.StartsWith("Wrong password.", StringComparison.Ordinal);
            unlocked.ConfirmPassword.Set("main-password-123");
            Run(unlocked.SaveCommand.ExecuteAsync(null));
            bool unlockedSaves = settings.WalletRpcBinaryPath == Other;
            Run(profile.LockAsync());

            using PinnedSecret realPw = PinnedSecret.FromPassword("main-password-123".ToCharArray());
            using PinnedSecret decoyPw = PinnedSecret.FromPassword("duress-password-456".ToCharArray());
            VaultStore after = VaultStore.Load(vaultPath);
            bool noWipe = after.CheckPassword(realPw) && after.CheckPassword(decoyPw);

            Expect(startupDefers && gated && wrongKeepsShut && quietBehindGate && savedBehindGate && closedToLock && backToLock
                   && plainAsks && emptyRefused && wrongRefused && torAsks && takenBack && rightSaves
                   && unlockedAsks && otherSlotRefused && unlockedSaves && noWipe,
                "Settings gate ok: while locked, Settings take either password of the vault with no wipe and startup leads there; without the gate another program takes a password, and with a wallet open that wallet's own.",
                $"Settings gate: startup defers={startupDefers}, gated={gated}, wrong keeps shut={wrongKeepsShut}, quiet behind gate={quietBehindGate}, saved behind gate={savedBehindGate}, " +
                $"closed to lock={closedToLock}, back to lock={backToLock}, plain asks={plainAsks}, empty refused={emptyRefused}, wrong refused={wrongRefused}, tor asks={torAsks}, " +
                $"taken back={takenBack}, right saves={rightSaves}, unlocked asks={unlockedAsks}, other slot refused={otherSlotRefused}, unlocked saves={unlockedSaves}, no wipe={noWipe}, " +
                $"messages='{plain.SavedMessage}' / '{unlocked.SavedMessage}'");
        }
        finally
        {
            foreach (Window w in windows)
            {
                w.Close();
            }

            settings.WalletRpcBinaryPath = rpcBefore;
            try
            {
                AppServices.Instance.SaveSettings();
                if (hadVault)
                {
                    File.Move(aside, vaultPath, overwrite: true);
                }
                else if (File.Exists(vaultPath))
                {
                    File.Delete(vaultPath);
                }
            }
            catch (IOException)
            {
            }
        }
    }

    /// <summary>Checks the privacy defaults. Wallets opened through the built-in Tor take its wallet ports in turn,
    /// one each; the app checks a node at intervals that vary by up to a quarter; and locking with Windows is on by
    /// default.</summary>
    private static void CheckPrivacyDefaults()
    {
        TorController tor = AppServices.Instance.Tor;
        tor.ShowForPreview(TorState.Ready, socks: "127.0.0.1:9050", walletPorts: [9101, 9102, 9103]);
        string[] given = [.. Enumerable.Range(0, 4).Select(_ => tor.WalletSocksAddress("127.0.0.1:9050"))];
        tor.ShowForPreview(TorState.Off, walletPorts: []);
        string shared = tor.WalletSocksAddress("127.0.0.1:9050");
        bool inTurn = given.Take(3).Distinct().Count() == 3 && given[3] == given[0]
                      && given.All(a => a.StartsWith("127.0.0.1:910", StringComparison.Ordinal)) && shared == "127.0.0.1:9050";

        int[] waits = [.. Enumerable.Range(0, 400).Select(_ => WalletViewModel.Jittered(60_000))];
        bool jittered = waits.All(w => w is >= 45_000 and <= 75_000) && waits.Distinct().Count() > 300;
        bool lockOn = new AppSettings().LockWhenSystemLocks;

        Expect(inTurn && jittered && lockOn,
            "Privacy ok: wallets take the built-in Tor's wallet ports in turn, node checks are jittered, and locking with Windows is on by default.",
            $"Privacy: ports in turn={inTurn} ({string.Join(", ", given)}; shared {shared}), jittered={jittered} ({waits.Min()}..{waits.Max()}), lock with Windows by default={lockOn}");
    }

    /// <summary>Checks that the Send form calls out an address that begins and ends like a contact's without being it
    /// (the contact's own address passes), and that a copied wallet address swapped on the clipboard by another
    /// program is cleared, with a warning that stays. Text the user copies in its place is not a swap.</summary>
    private static void CheckAddressSwapsAreCaught(string outDir)
    {
        WalletViewModel wallet = Wallet();
        Window window = ShowWallet(wallet);
        var shell = (MainWindowViewModel)window.DataContext!;
        try
        {
            SelectTab(window, 1);
            ContactRow carol = wallet.Profile.Contacts.First(c => c.Name == "Mira");
            string lookalike = carol.Address[..MoneroAddressEnds] + SampleAddress(carol.Address[0], 4242)[MoneroAddressEnds..^MoneroAddressEnds] + carol.Address[^MoneroAddressEnds..];
            wallet.SendAddress = carol.Address;
            bool contactQuiet = wallet.SendAddressLookalike.Length == 0;
            wallet.SendAddress = lookalike;
            Settle();
            bool warned = wallet.SendAddressLookalike.Contains("Mira's address", StringComparison.Ordinal)
                          && Find<TextBlock>(window, "Send.Lookalike").IsEffectivelyVisible;
            Shoot(window, Path.Combine(outDir, "send-lookalike.png"));
            wallet.SendAddress = string.Empty;

            if (window.Clipboard is not { } clipboard)
            {
                Failures.Add("Address swaps: the headless window offers no clipboard to check with.");
                return;
            }

            SelectTab(window, 0);
            wallet.CopyAddressCommand.Execute(null);
            Run(Task.Delay(300));
            Task<string?> copied = clipboard.TryGetTextAsync();
            Run(copied);
            bool ours = copied.Result == wallet.ReceiveAddress;

            Run(clipboard.SetTextAsync(SampleAddress(wallet.ReceiveAddress[0], 999))); // what a clipboard hijacker does
            Run(Task.Delay(700));
            Task<string?> after = clipboard.TryGetTextAsync();
            Run(after);
            bool cleared = string.IsNullOrEmpty(after.Result);
            bool told = shell.Notice == MainWindowViewModel.ClipboardSwapNotice;
            Settle();
            Shoot(window, Path.Combine(outDir, "clipboard-swap.png"));
            shell.DismissNoticeCommand.Execute(null);

            wallet.CopyAddressCommand.Execute(null);
            Run(Task.Delay(300));
            Run(clipboard.SetTextAsync("lunch at noon"));
            Run(Task.Delay(700));
            bool userCopyQuiet = !shell.HasNotice;

            Expect(contactQuiet && warned && ours && cleared && told && userCopyQuiet,
                "Address swaps ok: Send calls out a lookalike of a contact's address, a copied address swapped on the clipboard is cleared with a warning, and the user's own copy is not a swap.",
                $"Address swaps: contact quiet={contactQuiet}, lookalike warned={warned}, copied ours={ours}, swap cleared={cleared}, told={told}, user's copy quiet={userCopyQuiet}");
        }
        finally
        {
            window.Close();
        }
    }

    private const int MoneroAddressEnds = Xrypt.Engine.Money.MoneroAddress.LookalikeEnds;

    /// <summary>Checks the Keep sync progress hint. It shows under the sync bar after half a minute of catch-up from the
    /// restore height with the setting off, and is gone with the setting on or once dismissed. Also renders it.</summary>
    private static void CheckKeepSyncHint(string outDir)
    {
        AppSettings settings = AppServices.Instance.Settings;
        (bool keep, bool hidden) = (settings.KeepSyncProgress, settings.HideKeepSyncHint);
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        try
        {
            (settings.KeepSyncProgress, settings.HideKeepSyncHint) = (false, false);
            vm.IsSynced = false;
            vm.Height = 3_400_000;
            vm.DaemonHeight = 3_412_000;
            vm.SyncProgress = 40;
            vm.SyncText = "Syncing · 40.0%  ·  3,400,000 / 3,412,000  (12,000 behind)  ·  about 9 min left";
            DateTime t0 = DateTime.UtcNow;
            vm.UpdateKeepSyncHint(t0);
            bool waits = !vm.ShowKeepSyncHint;
            vm.UpdateKeepSyncHint(t0 + WalletViewModel.KeepSyncHintDelay);
            bool shows = vm.ShowKeepSyncHint;
            Settle();
            bool visible = Find<Grid>(window, "Wallet.KeepSyncHint").IsEffectivelyVisible;
            Shoot(window, Path.Combine(outDir, "wallet-sync-hint.png"));
            CheckAccessibleNames("wallet-sync-hint", window);

            settings.KeepSyncProgress = true;
            vm.UpdateKeepSyncHint(t0 + TimeSpan.FromMinutes(1));
            bool goneWhenOn = !vm.ShowKeepSyncHint;

            settings.KeepSyncProgress = false;
            vm.UpdateKeepSyncHint(t0 + TimeSpan.FromMinutes(1));
            bool back = vm.ShowKeepSyncHint;
            vm.DismissKeepSyncHintCommand.Execute(null);
            vm.UpdateKeepSyncHint(t0 + TimeSpan.FromMinutes(2));
            bool dismissed = !vm.ShowKeepSyncHint && settings.HideKeepSyncHint;

            Expect(waits && shows && visible && goneWhenOn && back && dismissed,
                "Keep sync hint ok: it shows after half a minute of catch-up with the setting off, and is gone with it on or once dismissed.",
                $"Keep sync hint: waits={waits}, shows={shows}, visible={visible}, gone when on={goneWhenOn}, back when off={back}, dismissed={dismissed}");
        }
        finally
        {
            window.Close();
            (settings.KeepSyncProgress, settings.HideKeepSyncHint) = (keep, hidden);
            try
            {
                AppServices.Instance.SaveSettings();
            }
            catch (IOException)
            {
            }
        }
    }

    /// <summary>Checks that the time left is measured on blocks only, over the last two minutes. Below the start of the
    /// scan wallet-rpc runs through block hashes quickly, which would make a ten-minute scan read "less than a minute
    /// left"; a slower stretch later shows up within the window.</summary>
    private static void CheckSyncEstimate()
    {
        WalletViewModel vm = Wallet();
        var t0 = new DateTime(2030, 3, 14, 12, 0, 0, DateTimeKind.Utc);
        const ulong Start = 3_500_000;
        const ulong Tip = 3_510_000;

        // Block hashes from the checkpoint to the restore height, 600,000 "blocks" in 90 seconds.
        bool quietOnHashes = vm.EstimateTimeLeft(2_900_000, Tip - 2_900_000, Start, t0) is null
                             && vm.EstimateTimeLeft(3_499_000, Tip - 3_499_000, Start, t0.AddSeconds(90)) is null;

        // Then blocks at 1,000 a minute for four minutes, and at 500 a minute for three.
        var said = new Dictionary<int, string?>();
        ulong height = Start;
        for (int s = 0; s <= 420; s += 3)
        {
            height = Start + (ulong)(Math.Min(s, 240) * 1000 / 60) + (ulong)(Math.Max(0, s - 240) * 500 / 60);
            said[s] = vm.EstimateTimeLeft(height, Tip - height, Start, t0.AddSeconds(120 + s));
        }

        static int Minutes(string? eta) =>
            eta is not null && eta.StartsWith("roughly ", StringComparison.Ordinal) && eta.EndsWith(" min to go", StringComparison.Ordinal)
                ? int.Parse(eta["roughly ".Length..^" min to go".Length], System.Globalization.CultureInfo.InvariantCulture)
                : -1;

        // 9,000 and then 6,000 blocks left at 1,000 a minute, then 4,500 left at 500 a minute (9 minutes, so it goes up).
        bool steady = Minutes(said[60]) is 9 or 10 && Minutes(said[240]) is 6 or 7;
        bool followsTheSlowdown = Minutes(said[420]) is 9 or 10;
        Expect(quietOnHashes && steady && followsTheSlowdown,
            "Sync estimate ok: block hashes give no estimate, blocks give minutes, and a slower stretch shows within two minutes.",
            $"Sync estimate: quiet on hashes={quietOnHashes}, at 1 min '{said[60]}', at 4 min '{said[240]}', at 7 min '{said[420]}'");
    }

    /// <summary>Checks a passphrase for a new seed. Typed two different ways, nothing is sealed; typed the same, the vault
    /// keeps it with the words (the wallet uses both), and the backup file says it is needed without holding it.</summary>
    private static void CheckNewSeedPassphrase()
    {
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-passphrase-check";
        bool hadVault = File.Exists(vaultPath);
        const string Words = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels " +
                             "nabbing oyster pyramid duke vulture lukewarm tunnel efficient luggage gearbox glass tunnel";
        const string Passphrase = "violet ferry 7";
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            var vm = new CreateWalletViewModel
            {
                DaemonAddress = "http://127.0.0.1:9", // nothing listens: the height check gives up at once
                RealMnemonic = Words,
                RealSeedGenerated = true,
                RealVerified = true,
                RealPassphrase = Passphrase,
                RealPassphraseConfirm = Passphrase + "!",
            };
            vm.MainPassword.Set("granite-otter-lantern-41");
            vm.MainPasswordConfirm.Set("granite-otter-lantern-41");
            bool created = false;
            vm.Created += () => created = true;
            Run(vm.CreateCommand.ExecuteAsync(null), seconds: 90);
            bool mismatchRefused = !created && vm.Error.Contains("do not match", StringComparison.Ordinal) && !File.Exists(vaultPath);

            vm.RealPassphraseConfirm = Passphrase;
            Run(vm.CreateCommand.ExecuteAsync(null), seconds: 90);
            using PinnedSecret pw = PinnedSecret.FromPassword("granite-otter-lantern-41".ToCharArray());
            using OpenVault? session = created ? VaultStore.Load(vaultPath).OpenSession(pw) : null;
            WalletCredentials? wallet = session?.Profile.Wallets.FirstOrDefault();
            bool sealedBoth = wallet is not null && wallet.Mnemonic == Words && wallet.SeedOffset == Passphrase;
            bool cleared = vm.RealPassphrase.Length == 0 && vm.RealPassphraseConfirm.Length == 0;

            string backup = CreateWalletViewModel.BackupText(Words, 1, MoneroNetwork.Stagenet, needsPassphrase: true);
            bool backupSays = backup.Contains("Seed passphrase: needed", StringComparison.Ordinal) && !backup.Contains(Passphrase, StringComparison.Ordinal)
                              && !CreateWalletViewModel.BackupText(Words, 1, MoneroNetwork.Stagenet).Contains("passphrase", StringComparison.OrdinalIgnoreCase);

            Expect(mismatchRefused && created && sealedBoth && cleared && backupSays,
                "Seed passphrase ok: two different entries seal nothing, matching ones are kept with the words, and the backup says the passphrase is needed without holding it.",
                $"Seed passphrase: mismatch refused={mismatchRefused} ('{vm.Error}'), created={created}, sealed with the words={sealedBoth}, fields cleared={cleared}, backup says so={backupSays}");
        }
        finally
        {
            try
            {
                if (hadVault)
                {
                    File.Move(aside, vaultPath, overwrite: true);
                }
                else if (File.Exists(vaultPath))
                {
                    File.Delete(vaultPath);
                }
            }
            catch (IOException)
            {
            }
        }
    }

    /// <summary>Checks the Balance column of the History ledger, counted from the oldest transfer. Incoming adds, outgoing
    /// takes its amount and fee, a failed transfer moves nothing, and transfers waiting for a block come last.</summary>
    private static void CheckHistoryBalanceColumn()
    {
        static Xrypt.Engine.Rpc.TransferEntry T(string type, decimal xmr, ulong height, ulong time, decimal fee = 0m) => new()
        {
            TxId = type + height + time,
            Type = type,
            Amount = Xrypt.Engine.Rpc.MoneroRpcClient.XmrToAtomic(xmr),
            Fee = Xrypt.Engine.Rpc.MoneroRpcClient.XmrToAtomic(fee),
            Height = height,
            Timestamp = time,
        };

        var waiting = T("pool", 1m, 0, 0);
        var paid = T("out", 2m, 120, 2000, fee: 0.1m);
        var failed = T("failed", 5m, 0, 2500);
        var first = T("in", 10m, 100, 1000);
        Dictionary<Xrypt.Engine.Rpc.TransferEntry, decimal> after = WalletViewModel.RunningBalances([waiting, paid, failed, first]);
        bool counted = after[first] == 10m && after[paid] == 7.9m && after[waiting] == 7.9m + 1m && after.Count == 4;

        var row = new HistoryRow(paid, 200, hideAmounts: false, labels: ["Mira"], balanceText: "7.9");
        bool columns = row.OutgoingText.Contains("2 XMR", StringComparison.Ordinal) && row.IncomingText.Length == 0
                       && row.BalanceText == "7.9" && row.IsUnlocked && row.Labels.SequenceEqual(["Mira"]) && row.Matches("mira");

        Expect(counted && columns,
            "History ledger ok: the Balance column counts incoming, outgoing with its fee, nothing for a failure and waiting rows last; rows fill Incoming/Outgoing/Labels.",
            $"History ledger: balances {string.Join(", ", after.Values)}, columns={columns} (out '{row.OutgoingText}', in '{row.IncomingText}', unlocked={row.IsUnlocked})");
    }

    private static void Shoot(Window window, string path)
    {
        using (var frame = window.CaptureRenderedFrame())
        {
            frame!.Save(path, Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
        }

        Console.WriteLine("wrote " + path);
    }
}
