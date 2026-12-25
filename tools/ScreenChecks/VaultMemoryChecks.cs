using System.Reflection;
using System.Text;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the vault, memory and network behavior that the screens rely on.</summary>
internal static partial class Program
{
    private static void CheckVaultMemoryAndPorts()
    {
        CheckDecoySealedWithItsAddress();
        CheckPasswordLeavesTheEditBuffer();
        CheckTorPortsHeldBetweenRuns();
        CheckCreatePasswordsSealedAndCompared();
        CheckTorPortTakenLocks();
        CheckEveryLockKeepsItsOwnSyncPart();
        CheckSecretFieldEditsWithoutStrings();
        CheckTypedPasswordGoneAfterLock();
        CheckTestNetworkWarning();
    }

    /// <summary>
    /// Checks that creating a wallet on a test network says so first. A yellow warning at the top of Create your vault and
    /// Add a wallet names the network (stagenet, testnet), and none shows on mainnet, which has its own. Like every warning
    /// it can be dismissed and returns when the network changes, and every dismissable callout on the create screen has
    /// its close button.
    /// </summary>
    private static void CheckTestNetworkWarning()
    {
        static Border? Callout(Window window, string id) => Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(window).OfType<Border>()
            .FirstOrDefault(b => Avalonia.Automation.AutomationProperties.GetAutomationId(b) == id);
        static string Title(Border? callout) => callout is { IsVisible: true }
            ? Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(callout).OfType<TextBlock>().FirstOrDefault()?.Text ?? "(no title)"
            : "(hidden)";

        var create = new CreateWalletViewModel { DaemonAddress = "http://127.0.0.1:9" }; // nothing listens: no test chain
        var window = new Window { Content = new Xrypt.App.Views.CreateWalletView { DataContext = create }, Width = 1080, Height = 760 };
        window.Show();
        Settle();
        Border? banner = Callout(window, "Create.TestNetwork");
        var seen = new List<string>();
        foreach (int index in new[] { 1, 2, 0 })
        {
            create.NetworkIndex = index;
            Settle();
            seen.Add(Title(banner));
        }

        bool shown = seen.SequenceEqual(new[] { "THIS WALLET IS ON STAGENET.", "THIS WALLET IS ON TESTNET.", "(hidden)" });
        bool yellow = banner?.Classes.Contains("warning") == true;

        // Once dismissed it stays away on that network and returns when the network changes.
        create.NetworkIndex = 1;
        Settle();
        Button? close = banner is null ? null : Xrypt.App.CloseButtons.CloseButtonOf(banner);
        close?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
        Settle();
        bool dismissed = close is not null && banner is { IsVisible: false };
        create.NetworkIndex = 2;
        Settle();
        bool back = Title(banner) == "THIS WALLET IS ON TESTNET.";

        // Each callout marked dismissable on this screen has its close button.
        Border[] dismissable = Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(window).OfType<Border>()
            .Where(Xrypt.App.CloseButtons.GetEnabled).ToArray();
        bool allClosable = dismissable.Length >= 3 && dismissable.All(b => Xrypt.App.CloseButtons.CloseButtonOf(b) is not null);
        Border? github = Callout(window, "Create.OnlyOnGitHub");
        if (github is not null)
        {
            Xrypt.App.CloseButtons.CloseButtonOf(github)?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Settle();
        }

        bool githubGone = github is null; // the banner about the origin of Xrypt is gone
        window.Close();
        Settle();

        var add = new AddWalletViewModel(ProfileViewModel.ForPreview(SampleProfile())) { DaemonAddress = "http://127.0.0.1:9" };
        var addWindow = new Window { Content = new Xrypt.App.Views.AddWalletView { DataContext = add }, Width = 1080, Height = 760 };
        addWindow.Show();
        Settle();
        add.NetworkIndex = 1;
        Settle();
        bool addShown = Title(Callout(addWindow, "AddWallet.TestNetwork")) == "THIS WALLET IS ON STAGENET.";
        add.NetworkIndex = 0;
        Settle();
        bool addHiddenOnMainnet = Title(Callout(addWindow, "AddWallet.TestNetwork")) == "(hidden)";
        addWindow.Close();
        Settle();

        Expect(shown && yellow && dismissed && back && allClosable && githubGone && addShown && addHiddenOnMainnet,
            "Test network warning ok: on stagenet or testnet, Create your vault and Add a wallet open with a yellow warning naming the network and none on mainnet; it can be dismissed, returns with another network, and every warning on the screen can be dismissed.",
            $"Test network warning: create [{string.Join(" | ", seen)}], yellow={yellow}, dismissed={dismissed}, back on another network={back}, " +
            $"dismissable callouts={dismissable.Length} all with a close button={allClosable}, GitHub note dismissed={githubGone}, add shows={addShown}, add hidden on mainnet={addHiddenOnMainnet}");
    }

    /// <summary>
    /// Checks a vault password field bound to a <see cref="SecretText"/>. Typed or deleted characters land in the holder,
    /// Text holds the same number of mask characters, and editing works as in any field (Backspace, Delete, Home, typing
    /// over a selection, Ctrl+Backspace, input through UI Automation, Show password, a clear from the view model). It
    /// keeps no undo history.
    /// </summary>
    private static void CheckSecretFieldEditsWithoutStrings()
    {
        var secret = new SecretText();
        var box = new SecretTextBox { PasswordChar = '\u2022', Secret = secret };
        var window = new Window { Content = box, Width = 400, Height = 120 };
        window.Show();
        Settle();
        box.Focus();
        Settle();
        string Held() => new string(secret.Span);
        bool Masked() => box.Text == new string('\u2022', secret.Length);
        void Key(PhysicalKey key, RawInputModifiers modifiers = RawInputModifiers.None)
        {
            window.KeyPressQwerty(key, modifiers);
            window.KeyReleaseQwerty(key, modifiers);
            Settle();
        }

        foreach (char c in "hunter2-Rover")
        {
            window.KeyTextInput(c.ToString());
        }

        Settle();
        bool typed = Held() == "hunter2-Rover" && Masked();
        Key(PhysicalKey.Backspace);
        bool backspace = Held() == "hunter2-Rove" && Masked();
        Key(PhysicalKey.Home);
        Key(PhysicalKey.Delete);
        bool delete = Held() == "unter2-Rove" && Masked();
        window.KeyTextInput("H");
        Settle();
        bool insertAtCaret = Held() == "Hunter2-Rove";
        Key(PhysicalKey.A, RawInputModifiers.Control);
        window.KeyTextInput("xy");
        Settle();
        bool typedOver = Held() == "xy" && Masked();
        Key(PhysicalKey.Backspace, RawInputModifiers.Control);
        bool wordBack = secret.IsEmpty && string.IsNullOrEmpty(box.Text);

        var peer = (Avalonia.Automation.Provider.IValueProvider)Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(box);
        peer.SetValue("from-automation");
        Settle();
        bool automation = Held() == "from-automation" && Masked() && peer.Value is null;
        box.RevealPassword = true;
        Settle();
        bool shown = box.Text == "from-automation";
        box.RevealPassword = false;
        Settle();
        bool hiddenAgain = Masked();

        // A paste goes into the holder, and copy and cut never take the password out, shown or not.
        bool pasted = false, notCopied = false;
        if (TopLevel.GetTopLevel(window)?.Clipboard is { } clipboard)
        {
            Run(clipboard.SetTextAsync("pasted-Secret9"));
            Key(PhysicalKey.A, RawInputModifiers.Control);
            Key(PhysicalKey.V, RawInputModifiers.Control);
            Run(Task.Delay(200));
            Settle();
            pasted = Held() == "pasted-Secret9" && Masked();
            Run(clipboard.SetTextAsync("something else"));
            box.RevealPassword = true;
            Settle();
            Key(PhysicalKey.A, RawInputModifiers.Control);
            Key(PhysicalKey.C, RawInputModifiers.Control);
            Key(PhysicalKey.X, RawInputModifiers.Control);
            Task<string?> after = clipboard.TryGetTextAsync();
            Run(after);
            notCopied = after.Result == "something else" && Held() == "pasted-Secret9";
            box.RevealPassword = false;
            Settle();
        }

        // A paste from another clipboard, as a middle click on X11 makes from the PRIMARY selection, takes what that one holds.
        IClipboard primary = DispatchProxy.Create<IClipboard, OtherClipboard>();
        box.SelectAll();
        box.RaiseEvent(new PastingFromClipboardEventArgs(TextBox.PastingFromClipboardEvent, primary));
        Run(Task.Delay(200));
        Settle();
        bool fromItsClipboard = Held() == OtherClipboard.Text && Masked();

        secret.Clear();
        Settle();
        bool cleared = string.IsNullOrEmpty(box.Text);
        window.Close();
        Settle();

        Expect(typed && backspace && delete && insertAtCaret && typedOver && wordBack && automation && shown && hiddenAgain && pasted && notCopied && fromItsClipboard && cleared && !box.IsUndoEnabled,
            "Password field ok: typed, pasted and deleted characters go to the holder of the field, its text is mask characters alone, editing, automation input, Show password and a clear work, nothing is copied or cut out, and there is no undo history.",
            $"Password field: typed={typed}, backspace={backspace}, delete={delete}, insert at caret={insertAtCaret}, typed over a selection={typedOver}, " +
            $"ctrl+backspace={wordBack}, automation={automation}, shown={shown}, hidden again={hiddenAgain}, pasted={pasted}, not copied or cut={notCopied}, pasted from the clipboard of the event={fromItsClipboard}, cleared={cleared}, undo off={!box.IsUndoEnabled}");
    }

    /// <summary>Stands for a clipboard other than the regular one (Avalonia lets no program implement the interface). It holds
    /// <see cref="Text"/> and answers nothing else.</summary>
    private class OtherClipboard : DispatchProxy
    {
        internal const string Text = "primary-Secret7";

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name != nameof(IClipboard.TryGetDataAsync))
            {
                throw new NotSupportedException(targetMethod.Name);
            }

            var data = new DataTransfer();
            data.Add(DataTransferItem.CreateText(Text));
            return Task.FromResult<IAsyncDataTransfer?>(data);
        }
    }

    private const string TypedAlphabet = "abcdefghjkmnpqrstuvwxyz23456789";
    private const int TypedLength = 28;
    private const int TypedRun = 12;

    /// <summary>
    /// Measures end to end that a vault password typed key by key into the unlock screen opens the vault and that, once
    /// the profile has locked, no run of 12 of its characters remains in the memory of the app, in UTF-16 (the text of a
    /// field, a new string per key, the edit buffer, an undo history, the copy made by the unlock) or in UTF-8 (the input
    /// of the key derivation). Memory is read through /proc/self/mem, so the check runs on Linux alone. The password is
    /// never one string here; it is kept masked, one character at a time.
    /// </summary>
    private static void CheckTypedPasswordGoneAfterLock()
    {
        if (!OperatingSystem.IsLinux())
        {
            Console.WriteLine("Typed password after lock: skipped, since it reads process memory through /proc, which exists on Linux alone.");
            return;
        }

        int[] mask = new int[TypedLength];
        int[] masked = new int[TypedLength];
        for (int i = 0; i < TypedLength; i++)
        {
            mask[i] = System.Security.Cryptography.RandomNumberGenerator.GetInt32(1 << 16);
            masked[i] = System.Security.Cryptography.RandomNumberGenerator.GetInt32(TypedAlphabet.Length) ^ mask[i];
        }

        char At(int i) => TypedAlphabet[masked[i] ^ mask[i]];

        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-typed-password-check";
        bool hadVault = File.Exists(vaultPath);
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            char[] chars = GC.AllocateArray<char>(TypedLength, pinned: true);
            for (int i = 0; i < TypedLength; i++)
            {
                chars[i] = At(i);
            }

            using (PinnedSecret pw = PinnedSecret.FromPassword(chars)) // zeroes the chars
            {
                VaultStore.Create(vaultPath, pw, new WalletCredentials
                {
                    Network = MoneroNetwork.Stagenet,
                    Mnemonic = "abandon",
                    DaemonAddress = "http://127.0.0.1:38081",
                    EphemeralWalletPassword = "secret",
                }, argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            (int whileTyped, OpenVault? session) = TypeIntoTheUnlockScreen(At);
            if (session is not null)
            {
                Run(new ProfileViewModel(session).LockAsync()); // with no wallet opened, this is the clean-up of the lock itself
            }

            Settle();
            string afterLock = PasswordRunsInMemory(At);
            // While typed, the holder of the field has it once, as its first and last 12 characters in UTF-16.
            Expect(session is not null && whileTyped == 2 && afterLock.Length == 0,
                "Typed password after lock ok: typed into the unlock screen it lives in the characters of the field alone, it opens the vault, and after the lock no 12 characters of it remain in UTF-16 or UTF-8.",
                $"Typed password after lock: unlocked={session is not null}, runs seen while typed={whileTyped} (2 expected: the field's holder only), left after the lock: {(afterLock.Length == 0 ? "none" : afterLock)}");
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

    /// <summary>Shows the unlock screen as the app does, types the password key by key, presses Unlock and replaces the
    /// screen as the wallet would. It runs in its own frame so nothing of the screen is reachable once it returns. Returns
    /// the runs of the password seen in memory while it was typed (the control of the check) and the opened session.</summary>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static (int WhileTyped, OpenVault? Session) TypeIntoTheUnlockScreen(Func<int, char> at)
    {
        var vm = new UnlockViewModel();
        OpenVault? session = null;
        vm.Unlocked += s => session = s;
        var window = new Window { Content = new Xrypt.App.Views.UnlockView { DataContext = vm }, Width = 1080, Height = 760 };
        window.Show();
        Settle();
        SecretTextBox box = Avalonia.VisualTree.VisualExtensions.GetVisualDescendants(window).OfType<SecretTextBox>().First();
        box.Focus();
        Settle();
        for (int i = 0; i < TypedLength; i++)
        {
            window.KeyTextInput(at(i).ToString());
        }

        Settle();
        int whileTyped = box.Text?.Length == TypedLength ? PasswordRunsInMemory(at).Split(';', StringSplitOptions.RemoveEmptyEntries).Length : 0;
        Run(vm.UnlockCommand.ExecuteAsync(null), seconds: 60);
        window.Content = new TextBlock { Text = "Wallet" };
        Settle();
        window.Close();
        Settle();
        return (whileTyped, session);
    }

    /// <summary>Returns where the memory of this process (its readable mappings other than files) holds a run of
    /// <see cref="TypedRun"/> characters of the password from its start or its end, in UTF-16 or UTF-8, or nothing when
    /// none is found. The pattern is computed a byte at a time and never stored, and the buffer the memory is read into
    /// is excluded.</summary>
    private static string PasswordRunsInMemory(Func<int, char> at)
    {
        var found = new List<string>();
        byte[] chunk = GC.AllocateArray<byte>(1 << 20, pinned: true);
        long chunkStart = System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(chunk, 0);
        using var memory = new FileStream("/proc/self/mem", FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1);
        (string Name, int From, int Width)[] patterns =
        [
            ("start utf-16", 0, 2), ("end utf-16", TypedLength - TypedRun, 2), ("start utf-8", 0, 1), ("end utf-8", TypedLength - TypedRun, 1),
        ];
        foreach (string line in File.ReadAllLines("/proc/self/maps"))
        {
            string[] field = line.Split(' ', 6, StringSplitOptions.RemoveEmptyEntries);
            string name = field.Length > 5 ? field[5].Trim() : string.Empty;
            if (!field[1].StartsWith('r') || (name.StartsWith('/') && !name.Contains("memfd", StringComparison.Ordinal)))
            {
                continue;
            }

            string[] range = field[0].Split('-');
            long start = (long)ulong.Parse(range[0], System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);
            long end = (long)ulong.Parse(range[1], System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);
            for (long offset = start; offset < end; offset += chunk.Length)
            {
                int read;
                try
                {
                    memory.Seek(offset, SeekOrigin.Begin);
                    read = memory.Read(chunk, 0, (int)Math.Min(chunk.Length, end - offset));
                }
                catch (IOException)
                {
                    break; // a mapping that cannot be read or has gone away meanwhile
                }

                foreach ((string pattern, int from, int width) in patterns)
                {
                    int bytes = TypedRun * width;
                    byte first = (byte)at(from);
                    for (int i = 0; i + bytes <= read; i++)
                    {
                        int next = chunk.AsSpan(i, read - i).IndexOf(first);
                        if (next < 0 || i + next + bytes > read)
                        {
                            break;
                        }

                        i += next;
                        int k = 1;
                        while (k < bytes && chunk[i + k] == (k % width == 0 ? (byte)at(from + (k / width)) : (byte)0))
                        {
                            k++;
                        }

                        long address = offset + i;
                        if (k == bytes && (address < chunkStart || address >= chunkStart + chunk.Length))
                        {
                            found.Add($"{pattern} at {address:x} in {line.Trim()}");
                        }
                    }
                }

                Array.Clear(chunk);
            }
        }

        return string.Join("; ", found);
    }

    /// <summary>
    /// Checks that with Keep sync progress on, the own part of wallets.cache of a profile is sealed at every lock, even one
    /// that opened no wallet. Otherwise a decoy opened without starting its wallet would leave no part its password reads,
    /// and the holder of that password would find the file written by another one. With the setting off, a lock writes
    /// nothing.
    /// </summary>
    private static void CheckEveryLockKeepsItsOwnSyncPart()
    {
        AppSettings settings = AppServices.Instance.Settings;
        bool keptBefore = settings.KeepSyncProgress;
        string vaultPath = Path.Combine(Path.GetTempPath(), "xrt-syncpart-" + Guid.NewGuid().ToString("N") + ".dat");
        string syncPath = Xrypt.Engine.Vault.ScanCache.PathFor(vaultPath);
        try
        {
            using (PinnedSecret pw = PinnedSecret.FromPassword("sync-part-password-1".ToCharArray()))
            {
                VaultStore.Create(vaultPath, pw, new WalletCredentials
                {
                    Network = MoneroNetwork.Stagenet,
                    Mnemonic = "abandon",
                    DaemonAddress = "http://127.0.0.1:38081",
                    EphemeralWalletPassword = "secret",
                }, argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            bool WritesAtLock(bool keep)
            {
                settings.KeepSyncProgress = keep;
                using PinnedSecret pw = PinnedSecret.FromPassword("sync-part-password-1".ToCharArray());
                var profile = new ProfileViewModel(VaultStore.Load(vaultPath).OpenSession(pw)!); // opens no wallet
                Run(profile.LockAsync());
                return File.Exists(syncPath);
            }

            bool notWhenOff = !WritesAtLock(keep: false);
            bool writtenWhenOn = WritesAtLock(keep: true);
            Expect(notWhenOff && writtenWhenOn,
                "Sync part ok: with Keep sync progress on, a lock seals the part of wallets.cache that belongs to the profile even with no wallet opened, and with it off a lock writes nothing.",
                $"Sync part: nothing written when off={notWhenOff}, written when on={writtenWhenOn}");
        }
        finally
        {
            settings.KeepSyncProgress = keptBefore;
            try { File.Delete(vaultPath); } catch (IOException) { }
            try { File.Delete(syncPath); } catch (IOException) { }
        }
    }

    /// <summary>
    /// Checks that the create screen keeps the two passwords sealed in RAM under a key of their own while the user
    /// compares the derived addresses (gone once used or dropped), instead of in the clear, and that it compares a password
    /// with its confirmation as the vault derives keys, in Unicode normalization form C, so the same password typed
    /// through two input methods matches.
    /// </summary>
    private static void CheckCreatePasswordsSealedAndCompared()
    {
        const string Main = "granite-otter-lantern-41";
        const string Duress = "copper-heron-meadow-77";
        var pending = new CreateWalletViewModel.PendingPasswords(Main, Duress);
        static bool Holds(byte[] haystack, string text) =>
            haystack.AsSpan().IndexOf(System.Runtime.InteropServices.MemoryMarshal.AsBytes(text.AsSpan()[..8])) >= 0
            || haystack.AsSpan().IndexOf(Encoding.UTF8.GetBytes(text[..8])) >= 0;
        bool sealedOnly = pending.SealedForms.All(f => !Holds(f, Main) && !Holds(f, Duress));
        bool opens = new string(pending.Main()) == Main && new string(pending.Duress()!) == Duress;
        pending.Dispose();
        bool goneAfter;
        try
        {
            _ = pending.Main();
            goneAfter = false;
        }
        catch (ObjectDisposedException)
        {
            goneAfter = true;
        }

        // A Vietnamese password typed precomposed and confirmed with combining marks is the same password.
        string composed = "M\u1EADt-kh\u1EA9u-r\u1EA5t-d\u00E0i-2026";
        string decomposed = composed.Normalize(NormalizationForm.FormD);
        var form = new CreateWalletViewModel { DaemonAddress = "http://127.0.0.1:9" };
        form.MainPassword.Set(composed);
        form.MainPasswordConfirm.Set(decomposed);
        Run(form.CreateCommand.ExecuteAsync(null), seconds: 30);
        bool matched = decomposed != composed && form.Error == "Create the seed first.";
        form.MainPasswordConfirm.Set(composed + "x");
        Run(form.CreateCommand.ExecuteAsync(null), seconds: 30);
        bool mismatch = form.Error == "The two passwords are different.";

        Expect(sealedOnly && opens && goneAfter && matched && mismatch,
            "Create passwords ok: while the addresses are confirmed both passwords wait sealed in RAM and are gone once used, and a password matches its confirmation in either Unicode form.",
            $"Create passwords: sealed only={sealedOnly}, opens={opens}, gone after={goneAfter}, forms match={matched} ('{form.Error}'), mismatch caught={mismatch}");
    }

    /// <summary>
    /// Checks that a port of the built-in Tor taken between its runs by another account on this computer, where the guard
    /// cannot hold it, locks the profile, because that account would receive the node traffic of a wallet started through
    /// the port. The lock stops every backend. A port held only by programs of the user's own account does not lock. No
    /// other account exists here, so the check stands in for one.
    /// </summary>
    private static void CheckTorPortTakenLocks()
    {
        TorController tor = AppServices.Instance.Tor;
        Func<int, bool> realCheck = tor.PortHeldByAnotherAccount;
        string vaultPath = Path.Combine(Path.GetTempPath(), "xrt-torlock-" + Guid.NewGuid().ToString("N") + ".dat");
        var taker = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        var free = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        try
        {
            using (PinnedSecret pw = PinnedSecret.FromPassword("tor-lock-password-1".ToCharArray()))
            {
                VaultStore.Create(vaultPath, pw, new WalletCredentials
                {
                    Network = MoneroNetwork.Stagenet,
                    Mnemonic = "abandon",
                    DaemonAddress = "http://node.example:38081",
                    EphemeralWalletPassword = "secret",
                }, argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            taker.Start(); // a program holds one of the wallet ports while no tor does
            free.Start();
            int takenPort = ((System.Net.IPEndPoint)taker.LocalEndpoint).Port;
            int socksPort = ((System.Net.IPEndPoint)free.LocalEndpoint).Port;
            free.Stop();

            bool LocksWhen(bool anotherAccount)
            {
                using PinnedSecret pw = PinnedSecret.FromPassword("tor-lock-password-1".ToCharArray());
                OpenVault session = VaultStore.Load(vaultPath).OpenSession(pw)!;
                var profile = new ProfileViewModel(session);
                Task teardown = Task.CompletedTask;
                profile.Locking += t => teardown = t;
                WalletViewModel wallet = WalletViewModel.ForPreview(profile, profile.Profile.Wallets[0]);
                wallet.ShowRouteForPreview("Tor", torUp: false, proxy: "127.0.0.1:" + takenPort.ToString(System.Globalization.CultureInfo.InvariantCulture));
                profile.OpenForPreview(wallet);
                tor.PortHeldByAnotherAccount = port => anotherAccount && port == takenPort;
                tor.UsePortsForPreview(socksPort, [takenPort]);
                Run(tor.StopAsync());
                Settle();
                bool locked = profile.IsLocked;
                tor.ReleasePortGuards();
                if (!locked)
                {
                    Run(profile.LockAsync());
                }
                else
                {
                    Run(teardown); // the lock finishes (backends, key) before the next opening
                }

                return locked;
            }

            bool lockedForOther = LocksWhen(anotherAccount: true);
            bool keptForOwn = !LocksWhen(anotherAccount: false);
            Expect(lockedForOther && keptForOwn,
                "Tor port taken ok: another account holding a port of the built-in Tor between its runs locks the profile that sends through it, and a port held by a program of the user does not.",
                $"Tor port taken: locked for another account={lockedForOther}, kept for the user's own={keptForOwn}");
        }
        finally
        {
            tor.PortHeldByAnotherAccount = realCheck;
            tor.ReleasePortGuards();
            tor.UsePortsForPreview(0, []);
            taker.Stop();
            try { File.Delete(vaultPath); } catch (IOException) { }
            try { File.Delete(Xrypt.Engine.Vault.ScanCache.PathFor(vaultPath)); } catch (IOException) { }
        }
    }

    /// <summary>
    /// Checks that both slots carry the address of their wallet from the first byte, so a decoy nobody has opened has the
    /// same fields filled as a profile in use and cannot be told apart by never having been opened, and that a generated
    /// decoy whose address was not recorded is refused instead of sealed without it.
    /// </summary>
    private static void CheckDecoySealedWithItsAddress()
    {
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-address-check";
        bool hadVault = File.Exists(vaultPath);
        const string MainWords = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels " +
                                 "nabbing oyster pyramid duke vulture lukewarm tunnel efficient luggage gearbox glass tunnel";
        const string DecoyWords = "jaded pumpkins woes vipers sushi nostril eavesdrop tuxedo agenda fifteen gnome yields " +
                                  "uneven hijack building lexicon dwindling inexact bevel pioneer alley wolf cuisine eavesdrop";
        string mainAddress = "5" + new string('M', 94);
        string decoyAddress = "5" + new string('D', 94);
        const string MainPw = "granite-otter-lantern-41";
        const string DecoyPw = "copper-heron-meadow-77";
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            CreateWalletViewModel Form()
            {
                var form = new CreateWalletViewModel
                {
                    DaemonAddress = "http://127.0.0.1:9", // nothing listens: the height check gives up at once
                    RealMnemonic = MainWords,
                    RealSeedGenerated = true,
                    RealVerified = true,
                    EnableDuress = true,
                    DuressMnemonic = DecoyWords,
                    DuressSeedGenerated = true,
                    GeneratedRealAddress = (MainWords, mainAddress),
                };
                form.MainPassword.Set(MainPw);
                form.MainPasswordConfirm.Set(MainPw);
                form.DuressPassword.Set(DecoyPw);
                form.DuressPasswordConfirm.Set(DecoyPw);
                return form;
            }

            // A generated decoy without the address its generation gave is refused, and nothing is written.
            CreateWalletViewModel refused = Form();
            Run(refused.CreateCommand.ExecuteAsync(null), seconds: 90);
            bool refusedWithout = !File.Exists(vaultPath) && refused.Error.Contains("address", StringComparison.Ordinal);

            CreateWalletViewModel vm = Form();
            vm.GeneratedDuressAddress = (DecoyWords, decoyAddress);
            bool created = false;
            vm.Created += () => created = true;
            Run(vm.CreateCommand.ExecuteAsync(null), seconds: 90);

            WalletCredentials? Open(string password)
            {
                using PinnedSecret pw = PinnedSecret.FromPassword(password.ToCharArray());
                using OpenVault? session = VaultStore.Load(vaultPath).OpenSession(pw);
                return session?.Profile.Wallets.FirstOrDefault();
            }

            WalletCredentials? decoy = created ? Open(DecoyPw) : null;
            WalletCredentials? main = created ? Open(MainPw) : null;
            static string Filled(WalletCredentials w) => string.Join(",", typeof(WalletCredentials).GetProperties()
                .Where(p => p.PropertyType == typeof(string) && ((string?)p.GetValue(w))?.Length > 0)
                .Select(p => p.Name).Order(StringComparer.Ordinal));
            bool addresses = main?.Address == mainAddress && decoy?.Address == decoyAddress;
            bool sameFields = main is not null && decoy is not null && Filled(main) == Filled(decoy);

            Expect(refusedWithout && created && addresses && sameFields,
                "Decoy address ok: both slots are sealed with the address of their wallet, so an unopened decoy fills the same fields as the main profile, and a decoy without a recorded address is refused.",
                $"Decoy address: refused without one={refusedWithout} ('{refused.Error}'), created={created} ('{vm.Error}'), addresses sealed={addresses}, " +
                $"same fields filled={sameFields} (main: {(main is null ? "-" : Filled(main))}; decoy: {(decoy is null ? "-" : Filled(decoy))})");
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

    /// <summary>
    /// Checks the edit buffer of Avalonia. TextBox builds each edit in a StringBuilder cached per thread, which would keep the
    /// whole vault password after the field is cleared and past a lock. Typed key by key into a SecretTextBox the password
    /// is in that buffer; once the field is cleared, as the unlock screen clears it, no part of it remains there.
    /// </summary>
    private static void CheckPasswordLeavesTheEditBuffer()
    {
        const string Password = "QuietHarbor7Lantern2Moss9Vale";
        var box = new SecretTextBox { PasswordChar = '\u2022' };
        var window = new Window { Content = box, Width = 400, Height = 120 };
        window.Show();
        Settle();
        box.Focus();
        Settle();
        foreach (char c in Password)
        {
            window.KeyTextInput(c.ToString());
        }

        Settle();
        bool typed = box.Text == Password;
        bool heldWhileTyped = EditBufferHolds(Password);
        box.Text = string.Empty; // the same as the clear of the view model through the binding
        Settle();
        bool goneAfterClear = !EditBufferHolds(Password[..6]) && !EditBufferHolds(Password[^6..]);

        // Typing again works, and leaving the screen wipes it as well.
        window.KeyTextInput("again-and-again");
        Settle();
        bool typesAgain = box.Text == "again-and-again" && EditBufferHolds("again-and");
        window.Close();
        Settle();
        bool goneAfterClose = !EditBufferHolds("again-and");

        Expect(SecretTextBox.CanScrubEditBuffer && typed && heldWhileTyped && goneAfterClear && typesAgain && goneAfterClose,
            "Password edit buffer ok: the typed password is wiped from the cached edit buffer of Avalonia when the field is cleared or leaves the screen, and typing still works.",
            $"Password edit buffer: found={SecretTextBox.CanScrubEditBuffer}, typed={typed}, held while typed={heldWhileTyped}, gone after clear={goneAfterClear}, " +
            $"types again={typesAgain}, gone after close={goneAfterClose}");
    }

    /// <summary>Returns whether any character array of the cached edit builder, its unused capacity included, holds
    /// <paramref name="text"/>.</summary>
    private static bool EditBufferHolds(string text)
    {
        StringBuilder? builder = SecretTextBox.CachedEditBuffer();
        FieldInfo? chars = typeof(StringBuilder).GetField("m_ChunkChars", BindingFlags.Instance | BindingFlags.NonPublic);
        FieldInfo? previous = typeof(StringBuilder).GetField("m_ChunkPrevious", BindingFlags.Instance | BindingFlags.NonPublic);
        for (StringBuilder? chunk = builder; chunk is not null && chars is not null; chunk = previous?.GetValue(chunk) as StringBuilder)
        {
            if (chars.GetValue(chunk) is char[] array && new string(array).Contains(text, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Checks that a wallet started through the built-in Tor keeps its SOCKS port. Between the runs of Tor (stopped,
    /// switched off, restarting) the app holds those ports itself, so another program cannot listen there for the node
    /// traffic of the wallet; a connection is closed at once, and a start hands the ports back to tor.
    /// </summary>
    private static void CheckTorPortsHeldBetweenRuns()
    {
        string temp = Path.Combine(Path.GetTempPath(), "xrt-torguard-" + Guid.NewGuid().ToString("N"));
        var tor = new TorController(() => temp, () => temp, () => string.Empty, () => false);
        int[] ports = new int[1 + TorController.WalletPortCount];
        var probes = new List<System.Net.Sockets.TcpListener>();
        for (int i = 0; i < ports.Length; i++)
        {
            var probe = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            probe.Start();
            ports[i] = ((System.Net.IPEndPoint)probe.LocalEndpoint).Port;
            probes.Add(probe);
        }

        probes.ForEach(p => p.Stop());
        tor.UsePortsForPreview(ports[0], ports[1..]);
        Run(tor.StopAsync());
        bool guarded = tor.PortsGuarded && tor.State == TorState.Off;

        static bool CanListen(int port)
        {
            var other = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, port);
            try
            {
                other.Start();
                return true;
            }
            catch (System.Net.Sockets.SocketException)
            {
                return false;
            }
            finally
            {
                other.Stop();
            }
        }

        bool othersRefused = ports.All(p => !CanListen(p));
        bool closedAtOnce;
        try
        {
            using var client = new System.Net.Sockets.TcpClient();
            client.Connect(System.Net.IPAddress.Loopback, ports[3]);
            client.ReceiveTimeout = 5000;
            closedAtOnce = client.GetStream().Read(new byte[1], 0, 1) == 0;
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or IOException)
        {
            closedAtOnce = true; // refused or reset, and either way nothing was carried
        }

        tor.ReleasePortGuards();
        // The port connected to above may wait out TIME_WAIT; tor reuses such a port, while a plain listener may not.
        bool givenBack = !tor.PortsGuarded && ports.Where((_, i) => i != 3).All(CanListen);
        Expect(guarded && othersRefused && closedAtOnce && givenBack,
            "Tor ports ok: between runs the app holds the ports of the built-in Tor, so nothing else can listen there and a wallet connection is closed at once, and a start hands them back.",
            $"Tor ports: guarded={guarded}, others refused={othersRefused}, closed at once={closedAtOnce}, given back={givenBack}");
    }
}
