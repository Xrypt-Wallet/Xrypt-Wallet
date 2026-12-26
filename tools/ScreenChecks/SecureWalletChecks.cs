using Avalonia.Controls;
using Xrypt.App.Browser;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the secure wallet, a separate wallet derived from the seed of the open wallet and a passphrase typed
/// each time and never stored. Each new screen is rendered in both themes. The vault, its sync cache and the data folder
/// must hold the same bytes before and after the whole life of a secure wallet, for the real profile and the decoy
/// alike; nothing of it may remain in the vault or the sync cache after a lock; it takes nothing from the browser
/// link; and the form enforces its rules.</summary>
internal static partial class Program
{
    private const string SecureSeed = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels " +
                                      "nabbing oyster pyramid duke vulture lukewarm tunnel efficient luggage gearbox glass tunnel";

    private static void CheckSecureWallet(string outDir)
    {
        RunCheck(nameof(CheckSecureWalletScreens), () => CheckSecureWalletScreens(outDir));
        RunCheck(nameof(CheckSecureFormRules), CheckSecureFormRules);
        RunCheck(nameof(CheckSecureWalletTakesNothingFromOutside), CheckSecureWalletTakesNothingFromOutside);
        RunCheck(nameof(CheckSecureWalletCloses), CheckSecureWalletCloses);
        RunCheck(nameof(CheckSecureWalletAfterTheBackendGoes), CheckSecureWalletAfterTheBackendGoes);
        RunCheck(nameof(CheckSecureWalletLeavesTheVaultAlone), CheckSecureWalletLeavesTheVaultAlone);
    }

    private static WalletFiles SampleFiles() => new(Enumerable.Repeat((byte)0xA1, 300).ToArray(), Enumerable.Repeat((byte)0xB2, 900).ToArray(), SampleAddress('4', 77));

    /// <summary>
    /// Checks closing a secure wallet. It never closes while a payment from it is being sent, and asks again after saying
    /// that a payment waits to be checked. Its files are written to its folder once; when that fails it stays open with a
    /// way to close without them. A failure at a lock is reported at the next unlock of the same profile alone, never on
    /// the lock screen or to the profile of the other password.
    /// </summary>
    private static void CheckSecureWalletCloses()
    {
        var failed = new List<string>();
        string root = Directory.CreateTempSubdirectory("xrt-secure-close-").FullName;
        try
        {
            string folder = Path.Combine(root, "usb"); // missing for now, like a removed drive
            ProfileViewModel profile = SecureDemoProfile();
            profile.Start();
            SentPayment toCheck = new() { TxKey = SampleTxId(9), NeedsCheck = false };
            WalletViewModel secure = OpenSecureForPreview(profile, folder, w => w.Payments[SampleTxId(8)] = toCheck);
            string id = secure.WalletId;
            int takes = 0;
            secure.TakeFilesForCheck = () => { takes++; return Task.FromResult<WalletFiles?>(SampleFiles()); };

            secure.RelayingForCheck(true);
            Run(secure.CloseSecureWalletCommand.ExecuteAsync(null));
            if (!profile.IsSessionOnly(id) || !secure.ManageNotice.Contains("being confirmed or sent", StringComparison.Ordinal) || takes != 0)
            {
                failed.Add($"closed while a payment was being sent: open={profile.IsSessionOnly(id)}, notice='{secure.ManageNotice}'");
            }

            secure.RelayingForCheck(false);
            toCheck.NeedsCheck = true; // its broadcast was cut short, so it may have gone out
            Run(secure.CloseSecureWalletCommand.ExecuteAsync(null));
            if (!profile.IsSessionOnly(id) || !secure.ManageNotice.Contains("is not checked yet", StringComparison.Ordinal))
            {
                failed.Add($"no word of a payment still to check: open={profile.IsSessionOnly(id)}, notice='{secure.ManageNotice}'");
            }

            Run(secure.CloseSecureWalletCommand.ExecuteAsync(null)); // with the folder missing it stays open and nothing is shredded
            if (!profile.IsSessionOnly(id) || !secure.SecureKeepFailed || !secure.ManageNotice.Contains("is still open", StringComparison.Ordinal) || takes != 1)
            {
                failed.Add($"a failed write closed it: open={profile.IsSessionOnly(id)}, offered={secure.SecureKeepFailed}, notice='{secure.ManageNotice}', takes={takes}");
            }

            Directory.CreateDirectory(folder); // the drive returns
            Run(secure.CloseSecureWalletCommand.ExecuteAsync(null));
            string[] files = Directory.EnumerateFileSystemEntries(folder).Select(p => Path.GetFileName(p)!).Order(StringComparer.Ordinal).ToArray();
            if (profile.IsSessionOnly(id) || !secure.IsDisposedForCheck || takes != 2 || !files.SequenceEqual(["Spare jar", "Spare jar.keys"]))
            {
                failed.Add($"the retry: open={profile.IsSessionOnly(id)}, takes={takes} (written once), folder=[{string.Join(", ", files)}]");
            }

            // After a failed write, "Close without keeping its files" closes it and leaves the folder as it was.
            WalletViewModel other = OpenSecureForPreview(profile, Path.Combine(root, "gone"));
            other.TakeFilesForCheck = () => Task.FromResult<WalletFiles?>(SampleFiles());
            Run(other.CloseSecureWalletCommand.ExecuteAsync(null));
            Run(other.CloseSecureWalletWithoutFilesCommand.ExecuteAsync(null));
            if (profile.IsSessionOnly(other.WalletId) || Directory.Exists(Path.Combine(root, "gone")))
            {
                failed.Add("Close without keeping its files did not close it, or wrote something");
            }

            CheckLockLeavesAStalledDrive(root, failed);

            // At a lock, the failure is reported to this profile at its next unlock, and not to another profile first.
            var shell = new MainWindowViewModel(new UnlockViewModel());
            WalletProfile mine = new() { Wallets = { new WalletCredentials { Name = "Main Purse", Network = MoneroNetwork.Mainnet, Mnemonic = SecureSeed } } };
            ProfileViewModel first = ProfileViewModel.ForPreview(mine);
            shell.AttachProfile(first);
            WalletViewModel locked = OpenSecureForPreview(first, Path.Combine(root, "gone"));
            locked.TakeFilesForCheck = () => Task.FromResult<WalletFiles?>(SampleFiles());
            Run(first.LockAsync());
            Settle();
            bool lockScreenQuiet = !shell.Notice.Contains("could not be saved", StringComparison.Ordinal);
            ProfileViewModel decoy = SecureDemoProfile();
            shell.AttachProfile(decoy);
            bool otherQuiet = !shell.Notice.Contains("could not be saved", StringComparison.Ordinal) && shell.NoticesWaitingText.Length == 0;
            Run(decoy.LockAsync());
            Settle();
            shell.AttachProfile(ProfileViewModel.ForPreview(mine));
            bool said = shell.Notice.Contains("could not be saved", StringComparison.Ordinal) && shell.Notice.Contains("Spare jar", StringComparison.Ordinal);
            if (!lockScreenQuiet || !otherQuiet || !said)
            {
                failed.Add($"a failure at the lock: lock screen quiet={lockScreenQuiet}, other profile quiet={otherQuiet}, said to its own profile={said} ('{shell.Notice}')");
            }
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch (IOException) { }
        }

        Expect(failed.Count == 0,
            "Secure wallet close ok: no close while sending, a payment to check is reported first, files are written once, a failed write keeps it open with Close without keeping, and a failure at a lock goes to its own profile alone.",
            "Secure wallet close: " + string.Join("; ", failed));
    }

    /// <summary>A drive that stops answering never ends the write of a secure wallet's files. The lock goes on after its limit all
    /// the same: the vault key is zeroed, the next unlock of this profile is told, and the files are zeroed when the drive
    /// answers after all.</summary>
    private static void CheckLockLeavesAStalledDrive(string root, List<string> failed)
    {
        string path = Path.Combine(root, "stalled.dat");
        const string Password = "granite-otter-lantern-41";
        using (PinnedSecret main = PinnedSecret.FromPassword(Password.ToCharArray()))
        {
            VaultStore.Create(path, main, new WalletCredentials
            {
                Name = "Main Purse", Network = MoneroNetwork.Mainnet, Mnemonic = SecureSeed, Address = SampleAddress('4', 31), DaemonAddress = "http://127.0.0.1:18081",
            }, argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
        }

        using PinnedSecret open = PinnedSecret.FromPassword(Password.ToCharArray());
        OpenVault session = VaultStore.Load(path).OpenSession(open)!;
        var profile = new ProfileViewModel(session);
        profile.OpenForPreview(WalletViewModel.ForPreview(profile, profile.Profile.ActiveWallet!));
        profile.Switch(profile.Profile.ActiveWallet!.Id);
        WalletViewModel secure = OpenSecureForPreview(profile, Path.Combine(root, "usb"));
        WalletFiles files = SampleFiles();
        using var answers = new ManualResetEventSlim();
        secure.TakeFilesForCheck = () => Task.FromResult<WalletFiles?>(files);
        secure.WriteFilesForCheck = (_, _, _) => answers.Wait(TimeSpan.FromMinutes(2));
        secure.WriteLimitForCheck = TimeSpan.FromMilliseconds(200);
        bool locked = Finished(profile.LockAsync(), 60);
        bool isZeroed = Throws<ObjectDisposedException>(session.Save);
        bool wholeMeanwhile = files.Keys.Any(b => b != 0);
        answers.Set();
        Run(Task.Run(async () =>
        {
            for (int i = 0; i < 2000 && files.Keys.Any(b => b != 0); i++)
            {
                await Task.Delay(5);
            }
        }));
        string told = string.Join(" | ", profile.LockProblems);
        if (!locked || !isZeroed || !wholeMeanwhile || files.Keys.Any(b => b != 0) || !told.Contains("its drive did not answer in time", StringComparison.Ordinal))
        {
            failed.Add($"a drive that stalls: locked={locked}, key zeroed={isZeroed}, files whole while written={wholeMeanwhile}, zeroed after={files.Keys.All(b => b == 0)}, told '{told}'");
        }
    }

    private static bool Throws<T>(Action action) where T : Exception
    {
        try
        {
            action();
            return false;
        }
        catch (T)
        {
            return true;
        }
    }

    /// <summary>
    /// Checks a secure wallet whose backend cannot continue. There is no Retry (the passphrase is not held), Refresh in the
    /// header does not restart it, and it asks to be closed and opened again. A sleep zeroes the typed keys held by a wallet
    /// still waiting to start; its frozen coins come from its own files and are never thawed for lack of a vault list; the
    /// browser link hears the same refusal as for a payment being confirmed; and its cards and sheet are named in full for a
    /// screen reader.
    /// </summary>
    private static void CheckSecureWalletAfterTheBackendGoes()
    {
        var failed = new List<string>();

        ProfileViewModel profile = SecureDemoProfile();
        WalletViewModel stored = profile.Start();
        WalletViewModel secure = OpenSecureForPreview(profile);
        secure.IsReady = false; // the state after its backend stops
        secure.ShowStartupFailure("The backend of the secure wallet stopped. " + WalletViewModel.SecureRetryText);
        Run(secure.RetryStartupCommand.ExecuteAsync(null));
        Window window = ShowWallet(secure);
        bool retryHidden = !OnScreen(window, "Wallet.Retry");
        bool saidWhy = OnScreen(window, "Wallet.StartupFailed") && secure.Status.Contains(WalletViewModel.SecureRetryText, StringComparison.Ordinal);
        window.Close();
        if (!retryHidden || !saidWhy || secure.CanRefresh)
        {
            failed.Add($"a stopped secure wallet: Retry hidden={retryHidden}, said why={saidWhy}, Refresh on={secure.CanRefresh}, status '{secure.Status}'");
        }

        // A sleep before it started, while waiting for Tor, zeroes the keys typed for it then and not at the later lock.
        WalletCredentials parent = profile.SecureBase()!;
        WalletCredentials waiting = SecureSecretsFor(parent, "Waiting");
        EnteredKeys keys = SecureKeys();
        profile.OpenSessionWallet(waiting, new SecureWalletSession(keys, null, null, waiting.Name, parent.Name), startBackend: false);
        profile.Active!.KillBackendNow();
        if (!keys.IsDisposed)
        {
            failed.Add("a sleep leaves a waiting secure wallet's keys in memory");
        }

        // For frozen coins a stored wallet follows the vault list, while a secure wallet keeps the flags of the backend.
        var coins = new List<OwnedOutput>
        {
            new() { Amount = 5, Frozen = true, KeyImage = SampleTxId(21) },
            new() { Amount = 6, Frozen = false, KeyImage = SampleTxId(22) },
            new() { Amount = 7, Frozen = true, KeyImage = "not-a-key-image" },
        };
        var list = new List<string>();
        WalletViewModel.NoteBackendFreezes(list, coins);
        WalletViewModel.NoteBackendFreezes(list, coins);
        if (!stored.ThawsUnlistedCoins || secure.ThawsUnlistedCoins || !list.SequenceEqual([SampleTxId(21)]))
        {
            failed.Add($"frozen coins: stored thaws={stored.ThawsUnlistedCoins}, secure thaws={secure.ThawsUnlistedCoins}, kept=[{string.Join(", ", list)}]");
        }

        // The browser link gets the same reply for a payment to a secure wallet as while another screen covers the
        // wallet, which is also what a request for an address hears in both cases (review 103, S4-01).
        AppSettings settings = AppServices.Instance.Settings;
        string vaultPath = AppServices.Instance.VaultPath;
        bool hadVault = File.Exists(vaultPath);
        string chromeKey = CompanionAccess.PairingKey(CompanionCaller.Chrome)!;
        bool wasConnected = settings.ConnectedBrowsers.Contains("chrome");
        bool wasAllowed = settings.AllowedExtensions.Contains(chromeKey);
        try
        {
            if (!hadVault)
            {
                RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
                File.WriteAllBytes(vaultPath, [0]); // present for VaultStore.Exists alone
            }

            settings.ConnectedBrowsers.Add("chrome");
            settings.AllowedExtensions.Add(chromeKey);
            var request = new CompanionRequest("b", CompanionRequestType.Pay, CompanionCaller.Chrome, "monero:" + SampleAddress('4', 91) + "?tx_amount=1", "https://shop.example");
            var shell = new MainWindowViewModel(new UnlockViewModel());
            ProfileViewModel onScreen = SecureDemoProfile();
            shell.AttachProfile(onScreen);
            var otherShell = new MainWindowViewModel(new UnlockViewModel());
            otherShell.AttachProfile(ProfileViewModel.ForPreview(SampleProfile()));
            otherShell.Current = new UnlockViewModel(); // stands in for Settings or another screen over the wallet
            string covered = Ask(new CompanionHandler(otherShell, () => { }), request);
            OpenSecureForPreview(onScreen);
            string toSecure = Ask(new CompanionHandler(shell, () => { }), request);
            if (covered != toSecure || !toSecure.Contains("\"waiting\"", StringComparison.Ordinal) || toSecure.Contains("secure", StringComparison.OrdinalIgnoreCase))
            {
                failed.Add($"the browser link tells a secure wallet apart: '{toSecure}' vs '{covered}'");
            }
        }
        finally
        {
            if (!wasConnected)
            {
                settings.ConnectedBrowsers.Remove("chrome");
            }

            if (!wasAllowed)
            {
                settings.AllowedExtensions.Remove(chromeKey);
            }

            if (!hadVault)
            {
                try { File.Delete(vaultPath); } catch (IOException) { }
            }
        }

        // Names a screen reader speaks in full, for the two cards with their captions, the busy bar and the sheet.
        var form = new SecureWalletViewModel(SecureDemoProfile()) { Busy = true };
        Window formWindow = ShowScreen(form);
        string NameOf(string automationId) => FindIn<Control>(formWindow, automationId) is { } c
            ? Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(c).GetName() : string.Empty;
        bool named = NameOf("Secure.FirstTime").Contains("type it twice", StringComparison.Ordinal)
                     && NameOf("Secure.Again").Contains("compare its address", StringComparison.Ordinal)
                     && NameOf("Secure.Busy").Length > 0;
        formWindow.Close();
        if (!named)
        {
            failed.Add($"names: first time '{NameOf("Secure.FirstTime")}'");
        }

        Expect(failed.Count == 0,
            "Secure wallet ok when its backend goes: no Retry, keys zeroed at a sleep, its own frozen coins kept, the usual browser link refusal, cards named in full.",
            "Secure wallet when its backend goes: " + string.Join("; ", failed));
    }

    /// <summary>Builds a preview profile whose wallet on screen has seed words, with a watch-only wallet beside it.</summary>
    private static ProfileViewModel SecureDemoProfile(WalletKind kind = WalletKind.Seed)
    {
        var main = new WalletCredentials
        {
            Name = "Main Purse",
            Kind = kind,
            Network = MoneroNetwork.Mainnet,
            Mnemonic = kind == WalletKind.Seed ? SecureSeed : string.Empty,
            Address = SampleAddress('4', 31),
            ViewKey = kind == WalletKind.Seed ? string.Empty : SampleTxId(31),
            DaemonAddress = "http://127.0.0.1:18081",
        };
        var watch = new WalletCredentials { Name = "Tips (watch)", Network = MoneroNetwork.Mainnet, Kind = WalletKind.ViewOnly, Address = SampleAddress('4', 32) };
        return ProfileViewModel.ForPreview(new WalletProfile { Wallets = { main, watch }, ActiveWalletId = main.Id });
    }

    private static EnteredKeys SecureKeys() => new(new CharSecret("rainy day lantern 9"), CharSecret.RandomHex(24));

    private static WalletCredentials SecureSecretsFor(WalletCredentials parent, string name = "Spare jar") => new()
    {
        Name = name,
        Kind = WalletKind.Seed,
        Network = parent.Network,
        Mnemonic = parent.Mnemonic,
        DaemonAddress = parent.DaemonAddress,
        Address = SampleAddress(parent.Network == MoneroNetwork.Mainnet ? '4' : '5', 77),
        RestoreHeight = 3_150_000,
    };

    /// <summary>Opens a secure wallet in <paramref name="profile"/> with no backend, on screen and filled like the sample wallet.</summary>
    private static WalletViewModel OpenSecureForPreview(ProfileViewModel profile, string? folder = null, Action<WalletCredentials>? prepare = null)
    {
        WalletCredentials parent = profile.SecureBase()!;
        WalletCredentials wallet = SecureSecretsFor(parent);
        prepare?.Invoke(wallet);
        profile.OpenSessionWallet(wallet, new SecureWalletSession(SecureKeys(), null, folder, wallet.Name, parent.Name), startBackend: false);
        WalletViewModel vm = profile.Active!;
        vm.IsReady = true;
        vm.Balance = 4.2m;
        vm.UnlockedBalance = 4.2m;
        vm.PrimaryAddress = wallet.Address;
        vm.ReceiveAddress = wallet.Address;
        vm.ShowRouteForPreview("Tor");
        return vm;
    }

    private static Window ShowScreen(ViewModelBase screen)
    {
        var window = new MainWindow { DataContext = new MainWindowViewModel(screen), Width = 1080, Height = 760 };
        window.Show();
        Settle();
        return window;
    }

    /// <summary>Checks each new screen in both themes: the secure wallet form (the first time, again with a kept folder, and
    /// for a wallet with no seed), its address sheet, a secure wallet on screen, its Manage sheet, and the entries in Manage
    /// and Add wallet. Each is checked for names a screen reader can speak and for passphrase boxes that expose nothing.</summary>
    private static void CheckSecureWalletScreens(string outDir)
    {
        var failed = new List<string>();
        string kept = Directory.CreateTempSubdirectory("xrt-secure-folder-").FullName;
        File.WriteAllBytes(KeptWalletFiles.KeysPath(kept, "Spare jar"), [1, 2, 3]);
        File.WriteAllBytes(KeptWalletFiles.CachePath(kept, "Spare jar"), [4, 5, 6]);
        try
        {
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                string suffix = theme == AppTheme.Dark ? string.Empty : "-light";

                void Shot(string file, ViewModelBase screen, Action<Window>? arrange, Func<Window, string?> check)
                {
                    Window window = ShowScreen(screen);
                    try
                    {
                        arrange?.Invoke(window);
                        Settle();
                        if (check(window) is { } problem)
                        {
                            failed.Add($"{file}{suffix}: {problem}");
                        }

                        CheckAccessibleNames(file + suffix, window);
                        CheckPasswordsStayPrivate(file + suffix, window);
                        SaveShot(window, outDir, file + suffix);
                    }
                    finally
                    {
                        window.Close();
                    }
                }

                // The form the first time shows both passphrase boxes and the warning before anything opens, with keeping files off.
                var first = new SecureWalletViewModel(SecureDemoProfile());
                first.Passphrase.Set("rainy day lantern 9");
                first.PassphraseConfirm.Set("rainy day lantern 9");
                Shot("secure-wallet", first, null, w =>
                    !OnScreen(w, "Secure.Passphrase") || !OnScreen(w, "Secure.PassphraseConfirm") ? "the passphrase boxes are not both there"
                    : !OnScreen(w, "Secure.TypoWarning") ? "no warning that a typo opens another, empty wallet"
                    : OnScreen(w, "Secure.ChooseFolder") || FindIn<ToggleSwitch>(w, "Secure.KeepFiles") is not { IsChecked: false } ? "keeping files is not off by default"
                    : OnScreen(w, "Secure.NoSeed") ? "a wallet with seed words is said to have none"
                    : !OnScreen(w, "Secure.Open") ? "no Open button"
                    : null);

                // Again with files kept in a folder, it asks for the passphrase once and shows the folder and its contents under that name.
                var again = new SecureWalletViewModel(SecureDemoProfile()) { IsFirstTime = false, Name = "Spare jar", KeepFiles = true, KeepFolder = kept };
                again.Passphrase.Set("rainy day lantern 9");
                Shot("secure-wallet-kept", again, w => { Run(again.KeptLookForCheck); Settle(); ScrollToNamed(w, "Secure.KeepFiles", above: 260); }, w =>
                    OnScreen(w, "Secure.PassphraseConfirm") ? "the passphrase is asked twice on a later open"
                    : !OnScreen(w, "Secure.ChooseFolder") || !OnScreen(w, "Secure.Folder") ? "the folder is not shown"
                    : !OnScreen(w, "Secure.KeepWarning") ? "nothing says what a kept folder shows"
                    : !again.KeptStatus.Contains("contains the files", StringComparison.Ordinal) ? $"the files in the folder are not recognized: '{again.KeptStatus}'"
                    : null);

                // A watch-only wallet on screen says plainly that it has no seed and offers nothing to open.
                ProfileViewModel watchOnly = SecureDemoProfile(WalletKind.ViewOnly);
                Shot("secure-wallet-no-seed", new SecureWalletViewModel(watchOnly), null, w =>
                    !OnScreen(w, "Secure.NoSeed") || OnScreen(w, "Secure.Open") || OnScreen(w, "Secure.Passphrase") ? "a wallet with no seed is offered a secure wallet"
                    : null);

                // The sheet before it opens shows the start and end of its address, to compare with the user's own note.
                var confirm = new SecureWalletViewModel(SecureDemoProfile())
                {
                    AddressStart = SampleAddress('4', 77)[..8],
                    AddressEnd = SampleAddress('4', 77)[^8..],
                    ConfirmText = "Note the beginning and end of its address on paper, together with the passphrase. Compare them next time: another address means the passphrase was typed another way, and that wallet is empty.",
                    HeightNote = "Its scan starts at block 3,250,112. Note that as well and type it as the block height next time: nothing earlier is found.",
                    ShowConfirm = true,
                };
                Shot("secure-wallet-confirm", confirm, null, w =>
                    !OnScreen(w, "Secure.AddressStart") || !OnScreen(w, "Secure.AddressEnd") || !OnScreen(w, "Secure.ConfirmNo") || !OnScreen(w, "Secure.ConfirmYes")
                        ? "the address sheet is missing a part" : null);

                // A secure wallet on screen is in the switcher for this session and named as such.
                ProfileViewModel open = SecureDemoProfile();
                open.Start();
                WalletViewModel secure = OpenSecureForPreview(open);
                Shot("wallet-secure", secure, w => SelectTab(w, 0), w =>
                    open.Wallets.Count != 3 || !open.Wallets[^1].Subtitle.Contains("secure, for this session", StringComparison.Ordinal)
                        ? $"the switcher has {open.Wallets.Count} wallets, the last '{open.Wallets[^1].Subtitle}'" : null);

                // Its Manage sheet has nothing to rename, back up or remove, and it closes.
                secure.OpenManageCommand.Execute(null);
                Shot("wallet-manage-secure", secure, null, w =>
                    !OnScreen(w, "Secure.ManagePanel") || !OnScreen(w, "Secure.Close") ? "no way to close it in Manage"
                    : OnScreen(w, "Manage.Sections") || OnScreen(w, "Manage.Reveal") || OnScreen(w, "Manage.Remove") ? "Manage offers what a secure wallet does not have"
                    : null);
                secure.CloseManageCommand.Execute(null);

                // The Accounts section in Manage of a stored wallet links to a secure wallet, and a watch-only one says it cannot.
                WalletViewModel stored = SecureDemoProfile().Start();
                stored.OpenManageCommand.Execute(null);
                stored.ManageSection = 1;
                Shot("wallet-manage-secure-link", stored, null, w =>
                    !OnScreen(w, "Secure.ManageOpen") || OnScreen(w, "Secure.ManageNoSeed") || OnScreen(w, "Secure.ManagePanel") ? "the Accounts section has no link to a secure wallet" : null);
                WalletViewModel watch = SecureDemoProfile(WalletKind.ViewOnly).Start();
                watch.OpenManageCommand.Execute(null);
                watch.ManageSection = 1;
                Window watchWindow = ShowScreen(watch);
                if (OnScreen(watchWindow, "Secure.ManageOpen") || !OnScreen(watchWindow, "Secure.ManageNoSeed"))
                {
                    failed.Add($"wallet-manage{suffix}: a watch-only wallet is offered a secure wallet");
                }

                watchWindow.Close();

                // The entry in Add wallet.
                Window add = ShowScreen(new AddWalletViewModel(SecureDemoProfile()));
                if (!OnScreen(add, "Secure.AddWalletEntry"))
                {
                    failed.Add($"add-wallet{suffix}: no entry for a secure wallet");
                }

                add.Close();
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
            try { Directory.Delete(kept, recursive: true); } catch (IOException) { }
        }

        Expect(failed.Count == 0,
            "Secure wallet screens ok: the form (first time, again with a kept folder, no seed), the address sheet, the wallet on screen, Manage and the entries, in both themes.",
            "Secure wallet screens: " + string.Join("; ", failed));
    }

    /// <summary>Checks the rules of the form before anything starts. The passphrase is typed twice the first time, the name
    /// must be usable for its files, the passphrase of the parent is refused, so is a folder inside the data folder of the
    /// app and a first-time name that would overwrite files, and leaving the screen zeroes the typing.</summary>
    private static void CheckSecureFormRules()
    {
        var failed = new List<string>();
        string kept = Directory.CreateTempSubdirectory("xrt-secure-rules-").FullName;
        try
        {
            string Try(Action<SecureWalletViewModel> fill, ProfileViewModel? profile = null)
            {
                var vm = new SecureWalletViewModel(profile ?? SecureDemoProfile());
                fill(vm);
                Run(vm.OpenCommand.ExecuteAsync(null));
                return vm.Error;
            }

            if (!Try(vm => { vm.Passphrase.Set("rainy day lantern 9"); vm.PassphraseConfirm.Set("rainy day lantern 8"); }).Contains("do not match", StringComparison.Ordinal))
            {
                failed.Add("a first passphrase typed differently twice is taken");
            }

            if (Try(_ => { }).Length == 0)
            {
                failed.Add("an empty passphrase is taken");
            }

            if (!Try(vm => { vm.Name = "a/b"; vm.Passphrase.Set("p"); vm.PassphraseConfirm.Set("p"); }).Contains("names the wallet's files", StringComparison.Ordinal))
            {
                failed.Add("a name unusable as a file name is accepted");
            }

            ProfileViewModel withOffset = SecureDemoProfile();
            withOffset.SecureBase()!.SeedOffset = "own passphrase";
            if (!Try(vm => { vm.Passphrase.Set("own passphrase"); vm.PassphraseConfirm.Set("own passphrase"); }, withOffset).Contains("itself", StringComparison.Ordinal))
            {
                failed.Add("the parent's own passphrase is taken as a separate wallet");
            }

            const string Long = "rainy day lantern 9";
            Action<SecureWalletViewModel> KeepIn(string folder, string passphrase = Long) => vm =>
            {
                vm.Passphrase.Set(passphrase);
                vm.PassphraseConfirm.Set(passphrase);
                vm.KeepFiles = true;
                vm.KeepFolder = folder;
            };

            if (!Try(KeepIn(kept, "eleven char")).Contains($"use {SecureWalletViewModel.MinKeptPassphraseLength} characters or more", StringComparison.Ordinal))
            {
                failed.Add("a passphrase under 12 characters is taken with its files kept in a folder");
            }

            string local = AppServices.Instance.OwnFolders[^1];
            Directory.CreateDirectory(local);
            foreach ((string folder, string expected) in new[]
                     {
                         (AppServices.Instance.DataDirectory, "outside"),
                         (local, "outside"), // the local data of the app (%LOCALAPPDATA%\Xrypt) as well
                         (@"\\server\share", "on this computer"),
                         ("//server/share", "on this computer"),
                     })
            {
                if (!Try(KeepIn(folder)).Contains(expected, StringComparison.Ordinal))
                {
                    failed.Add($"{folder} is taken as the kept folder");
                }
            }

            File.WriteAllBytes(KeptWalletFiles.KeysPath(kept, "Secure wallet"), [1]);
            if (!Try(KeepIn(kept)).Contains("already contains", StringComparison.Ordinal))
            {
                failed.Add("a first time would write over a wallet kept under the same name");
            }

            // Two open secure wallets with one place would write over each other's files at their close, and nothing is in the
            // folder yet to say so. Another profile is told nothing.
            string empty = Path.Combine(kept, "empty");
            Directory.CreateDirectory(empty);
            ProfileViewModel busy = SecureDemoProfile();
            busy.Start();
            WalletViewModel openThere = OpenSecureForPreview(busy, empty); // named Spare jar
            bool Refused(ProfileViewModel profile, string name, string folder, bool firstTime = true) =>
                Try(vm =>
                {
                    KeepIn(folder)(vm);
                    (vm.Name, vm.IsFirstTime) = (name, firstTime);
                    vm.ValidateForCheck = (_, _, _) => Task.FromResult(SampleAddress('4', 79));
                }, profile).Contains("already saves its files there", StringComparison.Ordinal);
            bool same = Refused(busy, "Spare jar", empty), again = Refused(busy, "spare JAR", empty + "/", firstTime: false);
            bool otherName = Refused(busy, "Rainy days", empty), otherFolder = Refused(busy, "Spare jar", Directory.CreateDirectory(Path.Combine(kept, "second")).FullName);
            bool otherProfile = Refused(SecureDemoProfile(), "Spare jar", empty);
            openThere.TakeFilesForCheck = () => Task.FromResult<WalletFiles?>(null);
            Run(openThere.CloseSecureWalletCommand.ExecuteAsync(null));
            bool afterClose = Refused(busy, "Spare jar", empty);
            if (!same || !again || otherName || otherFolder || otherProfile || afterClose)
            {
                failed.Add($"the place of an open secure wallet: refused={same}, in other words={again}, another name={otherName}, another folder={otherFolder}, another profile={otherProfile}, once it is closed={afterClose}");
            }

            // Kept files that do not open with this passphrase are reported (with the other form the seed may have), and nothing opens.
            File.WriteAllBytes(KeptWalletFiles.CachePath(kept, "Secure wallet"), [2]);
            EnteredKeys? refusedKeys = null;
            var refused = new SecureWalletViewModel(SecureDemoProfile()) { IsFirstTime = false };
            KeepIn(kept)(refused);
            refused.ValidateForCheck = (_, keys, files) =>
            {
                refusedKeys = keys;
                return files is null ? Task.FromResult("none") : Task.FromException<string>(new MoneroRpcClient.MoneroRpcException(-1, "open_wallet: Failed to open wallet"));
            };
            Run(refused.OpenCommand.ExecuteAsync(null), 60);
            if (!refused.Error.Contains("do not open with this passphrase", StringComparison.Ordinal) || !refused.Error.Contains("another form", StringComparison.Ordinal)
                || refused.ShowConfirm || refusedKeys is not { IsDisposed: true } || !refused.Passphrase.IsEmpty)
            {
                failed.Add($"kept files that do not open: '{refused.Error}', sheet={refused.ShowConfirm}, keys zeroed={refusedKeys?.IsDisposed}");
            }

            // Once the address is checked the sheet shows its start and end, and Back (or No, go back) zeroes the keys held for it.
            foreach (bool back in new[] { true, false })
            {
                EnteredKeys? held = null;
                var checkedOne = new SecureWalletViewModel(SecureDemoProfile());
                checkedOne.Passphrase.Set(Long);
                checkedOne.PassphraseConfirm.Set(Long);
                checkedOne.ValidateForCheck = (_, keys, _) => { held = keys; return Task.FromResult(SampleAddress('4', 78)); };
                Run(checkedOne.OpenCommand.ExecuteAsync(null));
                bool shown = checkedOne.ShowConfirm && checkedOne.AddressStart == SampleAddress('4', 78)[..8]
                             && checkedOne.ConfirmAnnouncement.Contains(checkedOne.AddressEnd, StringComparison.Ordinal) && held is { IsDisposed: false };
                (back ? checkedOne.CancelCommand : checkedOne.CancelConfirmCommand).Execute(null);
                if (!shown || held is not { IsDisposed: true })
                {
                    failed.Add($"the address sheet (left by {(back ? "Back" : "No, go back")}): shown={shown}, keys zeroed={held?.IsDisposed}");
                }
            }

            var none = new SecureWalletViewModel(SecureDemoProfile(WalletKind.Keys));
            none.Passphrase.Set("p");
            Run(none.OpenCommand.ExecuteAsync(null));
            if (none.CanMake || !none.NoSeedText.Contains("from its keys", StringComparison.Ordinal) || none.ShowConfirm)
            {
                failed.Add("a key-restored wallet is offered a secure wallet");
            }

            var left = new SecureWalletViewModel(SecureDemoProfile());
            left.Passphrase.Set("rainy day lantern 9");
            left.PassphraseConfirm.Set("rainy day lantern 9");
            left.Leave();
            if (!left.Passphrase.IsEmpty || !left.PassphraseConfirm.IsEmpty)
            {
                failed.Add("leaving the screen leaves the passphrase in its fields");
            }
        }
        finally
        {
            try { Directory.Delete(kept, recursive: true); } catch (IOException) { }
        }

        Expect(failed.Count == 0,
            "Secure wallet form ok: the passphrase is typed twice the first time (12 characters with a kept folder), the name suits its files, the parent passphrase, app folders and shares are refused, nothing is overwritten, unopenable kept files are refused, and keys are zeroed when the sheet is left.",
            "Secure wallet form: " + string.Join("; ", failed));
    }

    /// <summary>Checks that a secure wallet on screen takes nothing from outside. A payment request stays out of its form,
    /// with the browser hearing what it hears while another screen is open, and a request for an address gets the answer
    /// the browser gets while another screen is open, with no address created.</summary>
    private static void CheckSecureWalletTakesNothingFromOutside()
    {
        string vaultPath = AppServices.Instance.VaultPath;
        bool hadVault = File.Exists(vaultPath);
        if (!hadVault)
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            File.WriteAllBytes(vaultPath, [0]); // present for VaultStore.Exists alone
        }

        try
        {
            ProfileViewModel profile = SecureDemoProfile();
            var shell = new MainWindowViewModel(new UnlockViewModel());
            shell.AttachProfile(profile);
            WalletViewModel secure = OpenSecureForPreview(profile);
            bool onScreen = ReferenceEquals(shell.Current, secure);
            PaymentOffer offer = shell.OfferPayment(new OutsidePayment("monero:" + SampleAddress('4', 90) + "?tx_amount=1.5", CompanionCaller.Chrome, "https://shop.example"));
            bool untouched = secure.SendAddress.Length == 0 && secure.SelectedTab == 0;
            int before = secure.Addresses.Count;
            var ask = shell.AddressForCompanionAsync(CompanionCaller.Chrome, string.Empty, "https://shop.example");
            Run(ask);
            CompanionAddress answer = ask.Result;
            Expect(onScreen && offer == PaymentOffer.Waiting && untouched && answer.Address is null && answer.Error?.Code == CompanionErrors.Busy
                   && secure.Addresses.Count == before && !shell.HasReceiveAsk,
                "Secure wallet ok: a payment request is refused, the browser receives no address, and no question is asked.",
                $"Secure wallet and the Browser link: on screen={onScreen}, offer={offer}, form untouched={untouched}, address={answer.Address ?? "(none)"}, error={answer.Error?.Code}, ask={shell.HasReceiveAsk}");
        }
        finally
        {
            if (!hadVault)
            {
                try { File.Delete(vaultPath); } catch (IOException) { }
            }
        }
    }

    /// <summary>
    /// Checks deniability. For the real password and the duress one alike, the whole life of a secure wallet (opened, a
    /// note, a label, a payment marked checked, switched away and back, closed) asks for no save and leaves the vault, its
    /// sync cache and every file of the data folder as they were. Then one is open at a lock with Keep sync progress on;
    /// the lock writes the sync cache as usual, and nothing of the secure wallet is in it or in the vault.
    /// </summary>
    private static void CheckSecureWalletLeavesTheVaultAlone()
    {
        string vaultPath = AppServices.Instance.VaultPath;
        string syncPath = ScanCache.PathFor(vaultPath);
        string aside = vaultPath + ".before-secure-check";
        bool hadVault = File.Exists(vaultPath);
        AppSettings settings = AppServices.Instance.Settings;
        bool keepBefore = settings.KeepSyncProgress;
        var failed = new List<string>();
        var timings = new List<string>();
        var traces = new Dictionary<string, string[]>(StringComparer.Ordinal);
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            WalletCredentials Stored(string name, string words) => new()
            {
                Name = name,
                Network = MoneroNetwork.Stagenet,
                Mnemonic = words,
                Address = SampleAddress('5', name.Length),
                RestoreHeight = 1_580_000,
                DaemonAddress = "http://127.0.0.1:38081",
                EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
            };

            const string RealPw = "granite-otter-lantern-41";
            const string DecoyPw = "harbour-violet-copper-77";
            using (PinnedSecret main = PinnedSecret.FromPassword(RealPw.ToCharArray()))
            using (PinnedSecret duress = PinnedSecret.FromPassword(DecoyPw.ToCharArray()))
            {
                VaultStore.Create(vaultPath, main, Stored("Main Purse", SecureSeed), duress, Stored("My wallet", "abbey " + SecureSeed),
                    new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            settings.KeepSyncProgress = true;
            AppServices.Instance.SaveSettings();

            OpenVault Open(string pw)
            {
                using PinnedSecret b = PinnedSecret.FromPassword(pw.ToCharArray());
                return VaultStore.Load(vaultPath).OpenSession(b)!;
            }

            string DataFolder() => string.Join("\n", Directory.EnumerateFiles(AppServices.Instance.DataDirectory, "*", SearchOption.AllDirectories)
                .Order(StringComparer.Ordinal)
                .Select(f => $"{Path.GetRelativePath(AppServices.Instance.DataDirectory, f)} {new FileInfo(f).Length} {File.GetLastWriteTimeUtc(f).Ticks}"));

            foreach ((string who, string pw) in new[] { ("real", RealPw), ("decoy", DecoyPw) })
            {
                // A lock with Keep sync progress on writes wallets.cache, and the next unlock rewrites the vault, as every unlock does.
                Run(new ProfileViewModel(Open(pw)).LockAsync());
                var profile = new ProfileViewModel(Open(pw));
                WalletCredentials parent = profile.Profile.ActiveWallet!;
                WalletViewModel storedVm = WalletViewModel.ForPreview(profile, parent);
                profile.OpenForPreview(storedVm);
                profile.Switch(parent.Id);

                byte[] vault0 = File.ReadAllBytes(vaultPath);
                byte[] sync0 = File.Exists(syncPath) ? File.ReadAllBytes(syncPath) : [];
                string data0 = DataFolder();
                long saves0 = profile.SaveCountForCheck;
                string active0 = profile.Profile.ActiveWalletId;

                var form = new SecureWalletViewModel(profile);
                if (!form.CanMake || form.BaseName != parent.Name)
                {
                    failed.Add($"{who}: the form does not derive it from “{parent.Name}”");
                }

                var clock = System.Diagnostics.Stopwatch.StartNew();
                var notices = new List<string>();
                profile.SessionNotice += notices.Add;
                WalletCredentials wallet = SecureSecretsFor(parent);
                wallet.Payments[SampleTxId(5)] = new SentPayment { TxKey = SampleTxId(6), NeedsCheck = true };
                EnteredKeys keys = SecureKeys();
                profile.OpenSessionWallet(wallet, new SecureWalletSession(keys, null, null, wallet.Name, parent.Name), startBackend: false);
                WalletViewModel secure = profile.Active!;
                string subtitle = profile.Wallets.First(c => c.Id == wallet.Id).Subtitle;
                int listed = profile.Wallets.Count;
                secure.IsReady = true;
                secure.SetHistory([new TransferEntry { TxId = SampleTxId(5), Type = "out", Amount = 1, Height = 1_000, Timestamp = 1 }]);
                HistoryRow row = secure.History[0];
                row.NoteDraft = "Rent, August";
                Run(secure.SaveNoteCommand.ExecuteAsync(row));
                var address = new AddressRow(0, 1, SampleAddress('7', 5), string.Empty, used: false) { LabelDraft = "Shop" };
                secure.Addresses.Add(address);
                Run(secure.SaveLabelCommand.ExecuteAsync(address));
                secure.IsSynced = true;
                secure.WholeHistoryForCheck = _ => Task.FromResult<IReadOnlyList<TransferEntry>>([.. secure.History.Select(r => r.Entry)]); // it lists the payment, so one press records the check
                Run(secure.DismissSendResultCommand.ExecuteAsync(null));
                profile.Switch(parent.Id);
                profile.Switch(wallet.Id);
                bool inSwitcher = profile.Wallets.Any(c => c.Id == wallet.Id);
                bool keptInMemory = wallet.TxNotes.GetValueOrDefault(SampleTxId(5)) == "Rent, August" && address.Label == "Shop" && !wallet.Payments[SampleTxId(5)].NeedsCheck;
                Run(secure.CloseSecureWalletCommand.ExecuteAsync(null));
                timings.Add($"{who} {clock.ElapsedMilliseconds} ms");

                // The steps of each profile, step by step, do the same work, with nothing that tells which one it was.
                traces[who] =
                [
                    $"saves {profile.SaveCountForCheck - saves0}",
                    $"vault same {File.ReadAllBytes(vaultPath).AsSpan().SequenceEqual(vault0)}",
                    $"sync same {(File.Exists(syncPath) ? File.ReadAllBytes(syncPath) : []).AsSpan().SequenceEqual(sync0)}",
                    $"data same {DataFolder() == data0}",
                    $"switcher {listed} '{subtitle}' then {profile.Wallets.Count}",
                    $"kept for the session {keptInMemory}, in switcher {inSwitcher}",
                    $"keys zeroed {keys.IsDisposed}, screen gone {secure.IsDisposedForCheck}, notice '{secure.ManageNotice}'",
                    .. notices,
                ];

                if (!inSwitcher || !keptInMemory || !secure.IsSecureWallet)
                {
                    failed.Add($"{who}: while open, in switcher={inSwitcher}, changes kept for the session={keptInMemory}");
                }

                if (profile.SaveCountForCheck != saves0)
                {
                    failed.Add($"{who}: {profile.SaveCountForCheck - saves0} save(s) asked for");
                }

                if (!File.ReadAllBytes(vaultPath).AsSpan().SequenceEqual(vault0))
                {
                    failed.Add($"{who}: the vault file changed");
                }

                if (!(File.Exists(syncPath) ? File.ReadAllBytes(syncPath) : []).AsSpan().SequenceEqual(sync0) || sync0.Length == 0)
                {
                    failed.Add($"{who}: wallets.cache changed (or was never written: {sync0.Length} bytes)");
                }

                if (DataFolder() != data0)
                {
                    failed.Add($"{who}: the data folder changed:\n{data0}\n---\n{DataFolder()}");
                }

                if (profile.Wallets.Any(c => c.Id == wallet.Id) || profile.IsSessionOnly(wallet.Id) || profile.Profile.Wallets.Count != 1
                    || profile.Profile.ActiveWalletId != active0 || !ReferenceEquals(profile.Active, storedVm) || !keys.IsDisposed || !secure.IsDisposedForCheck)
                {
                    failed.Add($"{who}: after it closed, in switcher={profile.Wallets.Any(c => c.Id == wallet.Id)}, wallets={profile.Profile.Wallets.Count}, keys zeroed={keys.IsDisposed}, screen gone={secure.IsDisposedForCheck}");
                }

                // Open at a lock, the lock keeps sync progress as usual and nothing of the secure wallet with it.
                WalletCredentials again = SecureSecretsFor(parent, "Spare jar 2");
                EnteredKeys keys2 = SecureKeys();
                profile.OpenSessionWallet(again, new SecureWalletSession(keys2, null, null, again.Name, parent.Name), startBackend: false);
                Run(profile.LockAsync());
                using OpenVault after = Open(pw);
                string text = System.Text.Json.JsonSerializer.Serialize(after.Profile); // all that the slot opened to
                using WalletFiles? synced = after.ReadSync(again);
                if (!keys2.IsDisposed || synced is not null || after.Profile.Wallets.Count != 1
                    || text.Contains("Spare jar", StringComparison.Ordinal) || text.Contains(again.Address, StringComparison.Ordinal))
                {
                    failed.Add($"{who}: after a lock with it open, keys zeroed={keys2.IsDisposed}, in the sync cache={synced is not null}, in the vault={text.Contains("Spare jar", StringComparison.Ordinal)}");
                }
            }

            if (!traces.TryGetValue("real", out string[]? real) || !traces.TryGetValue("decoy", out string[]? decoy) || !real.SequenceEqual(decoy) || real.Length < 8)
            {
                failed.Add("the real and decoy profiles did different work:\n" + string.Join("\n", traces.Select(t => t.Key + ": " + string.Join(" | ", t.Value))));
            }
        }
        finally
        {
            settings.KeepSyncProgress = keepBefore;
            AppServices.Instance.SaveSettings();
            try { File.Delete(syncPath); } catch (IOException) { }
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

        Expect(failed.Count == 0,
            $"Secure wallet deniability ok: no save is asked, the vault, wallets.cache and data folder stay unchanged through its life, nothing of it remains after a lock, and the real and decoy profiles do the same work step by step ({string.Join(", ", timings)}).",
            "Secure wallet deniability: " + string.Join("; ", failed));
    }
}
