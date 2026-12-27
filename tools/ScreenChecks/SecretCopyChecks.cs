using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input.Platform;
using Xrypt.App.Browser;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Files;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks how the desktop app handles copied secrets, typed secrets, the browser link and the start of a wallet.</summary>
internal static partial class Program
{
    private static void CheckSecretCopiesAndWalletStart()
    {
        CheckALockWaitsForTheWalletStart();
        CheckAShownPasswordStaysOffTheClipboard();
        CheckLeftFormsDropTheirSecrets();
        CheckACopiedKeyIsNotKept();
        CheckAReviewSaveReadsPinsUnderTheirGate();
        CheckBrowserCopyIsForTheBrowserGivenIt();
    }

    /// <summary>Checks that Copy from the browser copies an address only for the browser it was given to. With Chrome and
    /// Firefox both connected, an address given to Chrome is refused to Firefox.</summary>
    private static void CheckBrowserCopyIsForTheBrowserGivenIt()
    {
        AppSettings settings = AppServices.Instance.Settings;
        string vaultPath = AppServices.Instance.VaultPath;
        bool hadVault = File.Exists(vaultPath);
        string chromeKey = CompanionAccess.PairingKey(CompanionCaller.Chrome)!, firefoxKey = CompanionAccess.PairingKey(CompanionCaller.Firefox)!;
        List<string> connectedBefore = [.. settings.ConnectedBrowsers], allowedBefore = [.. settings.AllowedExtensions];
        try
        {
            if (!hadVault)
            {
                RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
                File.WriteAllBytes(vaultPath, [0]);
            }

            settings.ConnectedBrowsers.AddRange(["chrome", "firefox"]);
            settings.AllowedExtensions.AddRange([chromeKey, firefoxKey]);
            var shell = new MainWindowViewModel(new UnlockViewModel());
            var copied = new List<string>();
            shell.CopyToClipboard = text =>
            {
                copied.Add(text);
                return Task.CompletedTask;
            };
            var handler = new CompanionHandler(shell, () => { });
            string given = SampleAddress('4', 73);
            shell.AttachProfile(ProfileViewModel.ForPreview(SampleProfile()));
            shell.NoteGivenToBrowser(CompanionCaller.Chrome, given);
            string fromFirefox = Ask(handler, new CompanionRequest("a", CompanionRequestType.Copy, CompanionCaller.Firefox, Address: given));
            string fromChrome = Ask(handler, new CompanionRequest("b", CompanionRequestType.Copy, CompanionCaller.Chrome, Address: given));
            bool otherRefused = fromFirefox.Contains("\"ok\":false", StringComparison.Ordinal);
            bool givenCopied = fromChrome.Contains("\"ok\":true", StringComparison.Ordinal) && copied.SequenceEqual([given]);
            Expect(otherRefused && givenCopied,
                "Browser copy per browser ok: an address given to one browser is copied for it and refused to another.",
                $"Browser copy per browser: other browser refused={otherRefused} ('{fromFirefox}'), given browser copied={givenCopied} ('{fromChrome}')");
        }
        finally
        {
            settings.ConnectedBrowsers.Clear();
            settings.ConnectedBrowsers.AddRange(connectedBefore);
            settings.AllowedExtensions.Clear();
            settings.AllowedExtensions.AddRange(allowedBefore);
            if (!hadVault) { try { File.Delete(vaultPath); } catch (IOException) { } }
        }
    }

    /// <summary>Checks that a save while the settings wait for a review reads the pinned programs under the pin gate, as
    /// every other save does, so a backend pinning a program on another thread cannot change the list while it is written.</summary>
    private static void CheckAReviewSaveReadsPinsUnderTheirGate()
    {
        string dir = Path.Combine(Path.GetTempPath(), "xrt-review-save-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string path = Path.Combine(dir, "settings.json");
            var settings = new AppSettings();
            for (int i = 0; i < 39; i++)
            {
                settings.PinnedPrograms["/opt/monero-" + i + "/monero-wallet-rpc"] = new string('A', 64);
            }

            settings.RequireReview("test");
            bool stop = false;
            var pinner = new Thread(() =>
            {
                while (!Volatile.Read(ref stop))
                {
                    lock (settings.PinGate)
                    {
                        settings.PinnedPrograms.Remove("/opt/monero/monero-wallet-rpc");
                        settings.PinnedPrograms["/opt/monero/monero-wallet-rpc"] = new string('B', 64);
                    }

                    Thread.Yield(); // gives a save the chance to take the gate between pins
                }
            }) { IsBackground = true };
            pinner.Start();
            Exception? broke = null;
            int saves = 0;
            var sw = System.Diagnostics.Stopwatch.StartNew();
            while (broke is null && sw.Elapsed < TimeSpan.FromSeconds(3))
            {
                try
                {
                    settings.Save(path);
                    saves++;
                }
                catch (Exception ex)
                {
                    broke = ex;
                }
            }

            Volatile.Write(ref stop, true);
            pinner.Join(TimeSpan.FromSeconds(5));
            Expect(broke is null && saves > 0,
                "Review save ok: a save while the settings wait for a review reads the pins under their gate.",
                $"Review save: {saves} saves, broke={broke?.GetType().Name}: {broke?.Message}");
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { /* temporary folder */ }
        }
    }

    /// <summary>Checks that copying a key keeps no string of it in the app. What it remembers to clear later (at a lock, an
    /// exit or after 30 seconds) is a fingerprint of the copy, so once the clipboard drops it nothing in the app holds it.</summary>
    private static void CheckACopiedKeyIsNotKept()
    {
        var window = new Window { Width = 300, Height = 120 };
        window.Show();
        Settle();
        bool released = false, remembered = false, forgotten = false;
        if (TopLevel.GetTopLevel(window)?.Clipboard is { } clipboard)
        {
            WeakReference copied = CopyAKey(clipboard, out string other);
            remembered = GuardedClipboard.RemembersAny && !GuardedClipboard.Remembers(other);
            Run(clipboard.ClearAsync());
            for (int i = 0; i < 3; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }

            released = !copied.IsAlive;
            Run(GuardedClipboard.ClearIfStillOursAsync()); // the clipboard no longer holds it, so it is forgotten
            forgotten = !GuardedClipboard.RemembersAny;
        }

        window.Close();
        Settle();
        Expect(released && remembered && forgotten,
            "Copied key ok: the app keeps a fingerprint of what it copied and never the text.",
            $"Copied key: text released={released}, copy remembered={remembered}, forgotten once gone={forgotten}");
    }

    /// <summary>Copies a fresh view key as the copy button of the wallet does, returning only a weak reference to its text.
    /// <paramref name="other"/> is another key of the same length, which the app must not mistake for the copy.</summary>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static WeakReference CopyAKey(IClipboard clipboard, out string other)
    {
        string key = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        other = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        Run(AddressClipboard.CopyAsync(clipboard, key, null));
        return new WeakReference(key);
    }

    /// <summary>Checks that a form lets go of its typing as soon as it is left. The create screen left for Settings (closing
    /// them builds a new one) zeroes the passwords held under the address confirmation and its password fields, Back on
    /// the Settings gate zeroes its password field, and Cancel on Add a wallet empties its import fields.</summary>
    private static void CheckLeftFormsDropTheirSecrets()
    {
        var create = new CreateWalletViewModel { DaemonAddress = "http://127.0.0.1:9", EnableDuress = true };
        create.MainPassword.Set("granite-otter-lantern-41");
        create.DuressPassword.Set("copper-heron-meadow-77");
        create.RealMnemonic = "typed seed words";
        create.HoldPasswordsForCheck();
        CreateWalletViewModel.PendingPasswords? held = create.PendingPasswordsForChecks;
        var shell = new MainWindowViewModel(create);
        shell.OpenSettingsCommand.Execute(null);
        Settle();
        bool keyGone;
        try
        {
            _ = held?.Main();
            keyGone = false;
        }
        catch (ObjectDisposedException)
        {
            keyGone = true;
        }

        bool createDropped = held is not null && keyGone && create.PendingPasswordsForChecks is null
                             && create.MainPassword.IsEmpty && create.DuressPassword.IsEmpty && create.RealMnemonic.Length == 0;

        var gate = new SettingsGateViewModel(Path.Combine(Path.GetTempPath(), "no-such-wallets.dat"));
        gate.Password.Set("hunter2-Rover");
        gate.BackCommand.Execute(null);
        bool gateDropped = gate.Password.IsEmpty;

        EndIdleWatch(shell);
        var add = new AddWalletViewModel(ProfileViewModel.ForPreview(SampleProfile()))
        {
            ImportMnemonic = "typed seed words", ImportSeedOffset = "offset", ImportViewKey = new string('a', 64), ImportSpendKey = new string('b', 64),
        };
        add.CancelCommand.Execute(null);
        bool addDropped = add.ImportMnemonic.Length == 0 && add.ImportSeedOffset.Length == 0 && add.ImportViewKey.Length == 0 && add.ImportSpendKey.Length == 0;

        Expect(createDropped && gateDropped && addDropped,
            "Left forms ok: leaving the create screen, the Settings gate or Add a wallet drops the typing held there.",
            $"Left forms: create dropped={createDropped} (held key gone={keyGone}, main empty={create.MainPassword.IsEmpty}), " +
            $"gate dropped={gateDropped}, add dropped={addDropped}");
    }

    /// <summary>Checks that a password field with the password shown, where TextBox would allow copying, still keeps it off
    /// the clipboard. The context menu offers Paste alone, and Copy and Cut (called by the stock menu items, Ctrl+Insert and
    /// Shift+Delete) put nothing there and delete nothing. A field without a holder (a seed passphrase) refuses them too,
    /// and Paste in the menu pastes into the holder.</summary>
    private static void CheckAShownPasswordStaysOffTheClipboard()
    {
        var secret = new SecretText();
        var box = new SecretTextBox { PasswordChar = '\u2022', Secret = secret };
        var plain = new SecretTextBox { PasswordChar = '\u2022', RevealPassword = true, Text = "seed-offset-Plain7" };
        var window = new Window { Content = new StackPanel { Children = { box, plain } }, Width = 400, Height = 160 };
        window.Show();
        Settle();
        box.Focus();
        foreach (char c in "Shown-Pass4")
        {
            window.KeyTextInput(c.ToString());
        }

        box.RevealPassword = true;
        Settle();
        bool shown = box.Text == "Shown-Pass4";

        bool menuPasteOnly = box.ContextFlyout is MenuFlyout menu && menu.Items.Count == 1
                             && menu.Items[0] is MenuItem { Header: "Paste" } && plain.ContextFlyout is MenuFlyout { Items.Count: 1 };
        bool copyRefused = false, cutRefused = false, plainRefused = false, menuPastes = false;
        if (TopLevel.GetTopLevel(window)?.Clipboard is { } clipboard)
        {
            string? Read()
            {
                Task<string?> read = clipboard.TryGetTextAsync();
                Run(read);
                return read.Result;
            }

            Run(clipboard.SetTextAsync("something else"));
            box.SelectAll();
            box.Copy();
            Run(Task.Delay(100));
            Settle();
            copyRefused = Read() == "something else";
            box.SelectAll();
            box.Cut();
            Run(Task.Delay(100));
            Settle();
            cutRefused = Read() == "something else" && new string(secret.Span) == "Shown-Pass4";

            plain.SelectAll();
            plain.Copy();
            plain.Cut();
            Run(Task.Delay(100));
            Settle();
            plainRefused = Read() == "something else" && plain.Text == "seed-offset-Plain7";

            Run(clipboard.SetTextAsync("menu-Paste5"));
            box.SelectAll();
            if (box.ContextFlyout is MenuFlyout { Items: [MenuItem item, ..] })
            {
                item.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(MenuItem.ClickEvent));
            }

            Run(Task.Delay(200));
            Settle();
            menuPastes = new string(secret.Span) == "menu-Paste5";
        }

        secret.Clear();
        window.Close();
        Settle();

        Expect(shown && menuPasteOnly && copyRefused && cutRefused && plainRefused && menuPastes,
            "Shown password ok: the context menu offers Paste alone, and copy and cut take nothing out of a shown password or passphrase.",
            $"Shown password: shown={shown}, menu paste only={menuPasteOnly}, copy refused={copyRefused}, cut refused={cutRefused}, " +
            $"passphrase refused={plainRefused}, menu pastes={menuPastes}");
    }

    /// <summary>Checks that a lock arriving while a wallet is still starting (reading its kept files, a step that cannot be
    /// canceled) waits for the start to end, and that the start then opens nothing.</summary>
    private static void CheckALockWaitsForTheWalletStart()
    {
        var secrets = new WalletCredentials { Name = "Main", Network = MoneroNetwork.Stagenet, DaemonAddress = "http://127.0.0.1:38081" };
        WalletViewModel vm = WalletViewModel.ForPreview(secrets);
        var read = new TaskCompletionSource<WalletFiles?>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool asked = false;
        vm.KeptFilesForCheck = () =>
        {
            asked = true;
            return read.Task;
        };

        Task start = vm.StartForCheck();
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (!asked && sw.Elapsed < TimeSpan.FromSeconds(5))
        {
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
            Thread.Sleep(5);
        }

        bool parked = asked && !start.IsCompleted;
        Task lockTask = vm.DisposeAsync().AsTask();
        bool waited = !Finished(lockTask, 1);
        read.SetResult(null); // the read finishes after the lock
        bool ended = Finished(lockTask, 10) && Finished(start, 1);
        bool quiet = !vm.StartupFailed && !vm.IsReady && vm.IsDisposedForCheck;

        Expect(parked && waited && ended && quiet,
            "Start and lock ok: a lock waits for a wallet that is still starting, and the start opens nothing afterward.",
            $"Start and lock: start parked={parked}, lock waited={waited}, both ended={ended}, " +
            $"quiet after (no failure, not ready)={quiet} (failed={vm.StartupFailed}, '{vm.Status}')");
    }
}
