using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;
using Xrypt.App;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the wallet info view under Backup and keys in Manage.</summary>
internal static partial class Program
{
    // The published donation address of the Monero project, and the same keys under the stagenet prefix. All are public values.
    private const string InfoMainnetAddress = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
    private const string InfoStagenetAddress = "54NHLfzi6KNBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGRtzGna";
    private const string InfoOtherStagenetAddress = "5AqWsUSEwACcfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv23X7tqA";
    private const string InfoPublicSpend = "42f18fc61586554095b0799b5c4b6f00cdeb26a93b20540d366932c6001617b7";
    private const string InfoPublicView = "5db35109fbba7d5f275fef4b9c49e0cc1c84b219ec6ff652fda54f89f7f63c88";
    private const string InfoNotYet = "Available after startup.";

    /// <summary>Builds a wallet for the vault of the check; <paramref name="decoy"/> gives it other keys, seed and address, since a vault refuses a decoy that is the real wallet.</summary>
    private static WalletCredentials InfoWallet(string name, WalletKind kind, ulong height, bool decoy = false) => new()
    {
        Name = name,
        Network = MoneroNetwork.Stagenet,
        Kind = kind,
        Address = decoy ? InfoOtherStagenetAddress : InfoStagenetAddress,
        RestoreHeight = height,
        Mnemonic = kind != WalletKind.Seed ? string.Empty
            : decoy ? "zones zodiac yawning yearbook yellow yodel youthful zealous zebra zigzag zinger zombie zoom zero" : "abbey ability able about above absent absorb abyss accent acid across act action actor",
        ViewKey = kind == WalletKind.Seed ? string.Empty : SampleTxId(decoy ? 91 : 81),
        SpendKey = kind == WalletKind.Keys ? SampleTxId(decoy ? 92 : 82) : string.Empty,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = "unused",
    };

    /// <summary>Returns the text of every row of the wallet info view with each letter and digit reduced to one mark, so it
    /// shows what a wallet looks like and not what it holds. A real wallet and a decoy must give the same result.</summary>
    private static string InfoShape(Window window)
    {
        Control? panel = FindIn<Control>(window, "Manage.Info");
        if (panel is null || !panel.IsEffectivelyVisible)
        {
            return "(not shown)";
        }

        var rows = new List<string>();
        foreach (Control c in panel.GetVisualDescendants().OfType<Control>().Where(c => c.IsEffectivelyVisible))
        {
            string id = IdOf(c);
            if (id.Length == 0)
            {
                continue;
            }

            string text = c is TextBlock t ? new string((t.Text ?? string.Empty).Select(ch => char.IsLetterOrDigit(ch) ? 'x' : ch).ToArray()) : c.GetType().Name;
            rows.Add(id + "=" + text);
        }

        return string.Join("|", rows);
    }

    private static string InfoText(Window window, string id) => FindIn<TextBlock>(window, id) is { IsEffectivelyVisible: true } t ? t.Text ?? string.Empty : "(not on screen)";

    /// <summary>Types <paramref name="password"/> into the box of the Backup section and asks for the wallet info.</summary>
    private static void AskForInfo(WalletViewModel vm, string password)
    {
        vm.RevealPassword.Set(password);
        Run(vm.ShowInfoCommand.ExecuteAsync(null));
        Settle();
    }

    private static (WalletViewModel Wallet, Window Window) OpenInfoSheet(ProfileViewModel profile, WalletCredentials secrets)
    {
        WalletViewModel vm = WalletViewModel.ForPreview(profile, secrets);
        profile.OpenForPreview(vm);
        Window window = ShowWallet(vm);
        vm.OpenManageCommand.Execute(null);
        vm.ManageSection = 2;
        Settle();
        return (vm, window);
    }

    /// <summary>Checks that the wallet info sits behind the same password as the seed. With a wrong or missing password
    /// nothing shows; with the right one it lists the keys, address and facts of the wallet, without the seed. A watch-only
    /// wallet shows no spend key and says what it is, a decoy shows the exact shape of a real wallet, and the view goes on
    /// Hide, a section change, closing the sheet and a lock. Copies go through the copy path of the wallet.</summary>
    private static void CheckWalletInfo(string outDir)
    {
        var failed = new List<string>();
        var heights = new List<string>();
        string path = Path.Combine(Path.GetTempPath(), "xrt-info-check-" + Guid.NewGuid().ToString("N") + ".dat");
        const string Main = "info-main-password-1";
        const string Duress = "info-duress-password-2";
        try
        {
            WalletCredentials realKeys = InfoWallet("Daily", WalletKind.Keys, 1_580_000);
            WalletCredentials realWatch = InfoWallet("Donations", WalletKind.ViewOnly, 1_580_000);
            WalletCredentials realSeed = InfoWallet("Reserve", WalletKind.Seed, 1_580_000);
            WalletCredentials decoyKeys = InfoWallet("Daily", WalletKind.Keys, 1_691_000, decoy: true);
            WalletCredentials decoySeed = InfoWallet("Reserve", WalletKind.Seed, 1_691_000, decoy: true);
            using (PinnedSecret main = PinnedSecret.FromPassword(Main.ToCharArray()))
            using (PinnedSecret duress = PinnedSecret.FromPassword(Duress.ToCharArray()))
            {
                VaultStore.Create(path, main,
                    new WalletProfile { Wallets = { realKeys, realWatch, realSeed }, ActiveWalletId = realKeys.Id },
                    duress,
                    new WalletProfile { Wallets = { decoyKeys, decoySeed }, ActiveWalletId = decoyKeys.Id },
                    new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            string realKeysShape = string.Empty, realSeedShape = string.Empty, decoyKeysShape = string.Empty, decoySeedShape = string.Empty;
            string realNotice = string.Empty, decoyNotice = string.Empty;
            try
            {
                foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
                {
                    AppTheme.Apply(theme);
                    string suffix = theme.ToLowerInvariant();
                    using PinnedSecret open = PinnedSecret.FromPassword(Main.ToCharArray());
                    using OpenVault session = VaultStore.Load(path).OpenSession(open)!;
                    var profile = new ProfileViewModel(session);

                    // A full wallet from keys.
                    (WalletViewModel vm, Window window) = OpenInfoSheet(profile, profile.Profile.Wallets[0]);
                    try
                    {
                        if (OnScreen(window, "Manage.Info") || !OnScreen(window, "Manage.ShowInfo") || !OnScreen(window, "Manage.RevealPassword"))
                        {
                            failed.Add($"{suffix}: before the password the info is on screen or its button is not");
                        }

                        Run(vm.ShowInfoCommand.ExecuteAsync(null)); // with nothing typed
                        Settle();
                        bool saidSo = vm.ManageNotice.Length > 0 && !vm.InfoShown;
                        AskForInfo(vm, "not-the-password");
                        bool refused = vm.ManageNotice == "Wrong password." && !vm.InfoShown && vm.RevealedInfo == WalletInfo.Empty && vm.RevealPassword.IsEmpty && !OnScreen(window, "Manage.Info");
                        AskForInfo(vm, Duress.Replace("duress", "main", StringComparison.Ordinal)); // close to the real one, still refused
                        refused &= !vm.InfoShown && vm.RevealedViewKey.Length == 0;
                        if (!saidSo || !refused)
                        {
                            failed.Add($"{suffix}: no password said so={saidSo}, a wrong one refused={refused} ('{vm.ManageNotice}')");
                        }

                        var copied = new List<(string Text, string What)>();
                        vm.CopyRequested += (text, what) => copied.Add((text, what));
                        AskForInfo(vm, Main);
                        bool shown = vm.InfoShown && !vm.SecretsShown && vm.RevealedInfo != WalletInfo.Empty && OnScreen(window, "Manage.Info")
                                     && !OnScreen(window, "Manage.RevealPassword") && !OnScreen(window, "Manage.Seed") && vm.RevealedMnemonic.Length == 0;
                        if (!shown)
                        {
                            failed.Add($"{suffix}: the right password did not show the info alone (info={vm.InfoShown}, seed={vm.SecretsShown}, mnemonic kept={vm.RevealedMnemonic.Length > 0}, notice '{vm.ManageNotice}')");
                        }

                        var expected = new (string Id, string Text)[]
                        {
                            ("Manage.Info.Kind", "Full wallet, made from its keys"),
                            ("Manage.Info.Network", "Stagenet"),
                            ("Manage.Info.Address", InfoStagenetAddress),
                            ("Manage.Info.PublicSpendKey", InfoPublicSpend),
                            ("Manage.Info.PublicViewKey", InfoPublicView),
                            ("Manage.Info.ViewKey", SampleTxId(81)),
                            ("Manage.Info.SpendKey", SampleTxId(82)),
                            ("Manage.Info.RestoreHeight", "1,580,000"),
                            ("Manage.Info.Accounts", "Available after startup."), // a preview wallet never starts
                        };
                        foreach ((string id, string text) in expected)
                        {
                            if (InfoText(window, id) != text)
                            {
                                failed.Add($"{suffix}: {id} reads '{InfoText(window, id)}', expected '{text}'");
                            }
                        }

                        if (FindIn<Control>(window, "Manage.Info")!.GetVisualDescendants().OfType<SelectableTextBlock>().Any()
                            || FindIn<Button>(window, "Manage.Info.CopySpendKey") is not null)
                        {
                            failed.Add($"{suffix}: the info has selectable text or a copy button for the spend key");
                        }

                        if (suffix == "dark")
                        {
                            realKeysShape = InfoShape(window);
                            realNotice = vm.ManageNotice;
                        }

                        double sheetHeight = window.GetVisualDescendants().OfType<Xrypt.App.Views.Wallet.ManageSheet>().First().Bounds.Height + 32;
                        if (suffix == "dark")
                        {
                            heights.Add($"info shown {sheetHeight:0} px");
                        }

                        if (sheetHeight > 760 - 46)
                        {
                            failed.Add($"{suffix}: the info is {sheetHeight:0} px tall, the window shows {760 - 46}");
                        }

                        SaveFrame(window, outDir, $"sheets-manage-info-{suffix}");
                        if (suffix == "dark")
                        {
                            CheckAccessibleNames("manage-info", window);

                            // The copy buttons hand these texts to the copy path of the wallet, which is the clipboard handling of the window.
                            vm.CopyPublicSpendKeyCommand.Execute(null);
                            vm.CopyPublicViewKeyCommand.Execute(null);
                            vm.CopyInfoAddressCommand.Execute(null);
                            vm.CopyViewKeyCommand.Execute(null);
                            (string, string)[] wanted = [(InfoPublicSpend, "Public spend key"), (InfoPublicView, "Public view key"), (InfoStagenetAddress, "Main address"), (SampleTxId(81), "View key")];
                            if (!copied.Select(c => (c.Text, c.What)).SequenceEqual(wanted))
                            {
                                failed.Add("copy buttons: " + string.Join(", ", copied.Select(c => c.What)));
                            }
                        }

                        // The view goes on Hide, a section change and closing the sheet, and the password is asked again each time.
                        bool Cleared() => !vm.InfoShown && vm.RevealedInfo == WalletInfo.Empty && vm.RevealedViewKey.Length == 0 && vm.RevealedSpendKey.Length == 0 && !OnScreen(window, "Manage.Info");
                        vm.HideSecretsCommand.Execute(null);
                        Settle();
                        bool hidden = Cleared() && OnScreen(window, "Manage.RevealPassword") && vm.ManageNotice.Length == 0;
                        AskForInfo(vm, Main);
                        vm.ManageSection = 0;
                        Settle();
                        bool tabbed = Cleared() && vm.RevealPassword.IsEmpty;
                        vm.ManageSection = 2;
                        AskForInfo(vm, Main);
                        vm.CloseManageCommand.Execute(null);
                        Settle();
                        bool closed = Cleared();
                        vm.OpenManageCommand.Execute(null);
                        vm.ManageSection = 2;
                        Settle();
                        bool reopened = Cleared() && OnScreen(window, "Manage.ShowInfo");
                        if (!hidden || !tabbed || !closed || !reopened)
                        {
                            failed.Add($"{suffix}: cleared by Hide={hidden}, by a section change={tabbed}, by closing={closed}, still clear on reopening={reopened}");
                        }
                    }
                    finally
                    {
                        window.Close();
                    }

                    // A watch-only wallet has no spend key and says what it is.
                    (WalletViewModel watch, Window watchWindow) = OpenInfoSheet(profile, profile.Profile.Wallets[1]);
                    try
                    {
                        AskForInfo(watch, Main);
                        string kind = InfoText(watchWindow, "Manage.Info.Kind");
                        string note = InfoText(watchWindow, "Manage.Info.SpendKeyNote");
                        bool noSpend = watch.InfoShown && watch.RevealedSpendKey.Length == 0 && !OnScreen(watchWindow, "Manage.Info.SpendKey")
                                       && kind.StartsWith("Watch-only", StringComparison.Ordinal) && note.Contains("cannot spend", StringComparison.Ordinal)
                                       && InfoText(watchWindow, "Manage.Info.ViewKey") == SampleTxId(81)
                                       && InfoText(watchWindow, "Manage.Info.PublicSpendKey") == InfoPublicSpend
                                       && !watch.ManageNotice.Contains("spend key", StringComparison.Ordinal);
                        if (!noSpend)
                        {
                            failed.Add($"{suffix}: watch-only: shown={watch.InfoShown}, spend key kept={watch.RevealedSpendKey.Length > 0}, kind '{kind}', note '{note}', notice '{watch.ManageNotice}'");
                        }

                        SaveFrame(watchWindow, outDir, $"sheets-manage-info-watch-{suffix}");
                    }
                    finally
                    {
                        watchWindow.Close();
                    }

                    // A seed wallet that has not started says so for keys it does not have yet, while the address still gives its public keys.
                    (WalletViewModel seed, Window seedWindow) = OpenInfoSheet(profile, profile.Profile.Wallets[2]);
                    try
                    {
                        AskForInfo(seed, Main);
                        bool notYet = InfoText(seedWindow, "Manage.Info.ViewKeyNote") == InfoNotYet && InfoText(seedWindow, "Manage.Info.SpendKeyNote") == InfoNotYet
                                      && InfoText(seedWindow, "Manage.Info.PublicSpendKey") == InfoPublicSpend && InfoText(seedWindow, "Manage.Info.Kind") == "Full wallet, made from a seed";
                        if (!notYet)
                        {
                            failed.Add($"{suffix}: seed wallet not started: view note '{InfoText(seedWindow, "Manage.Info.ViewKeyNote")}', kind '{InfoText(seedWindow, "Manage.Info.Kind")}'");
                        }

                        if (suffix == "dark")
                        {
                            realSeedShape = InfoShape(seedWindow);
                        }

                        // The two views show one at a time, and the seed view leaves the info closed.
                        seed.HideSecretsCommand.Execute(null);
                        seed.RevealPassword.Set(Main);
                        Run(seed.RevealSecretsCommand.ExecuteAsync(null));
                        Settle();
                        bool seedAlone = seed.SecretsShown && !seed.InfoShown && seed.RevealedInfo == WalletInfo.Empty && !OnScreen(seedWindow, "Manage.Info") && OnScreen(seedWindow, "Manage.Seed");
                        if (!seedAlone)
                        {
                            failed.Add($"{suffix}: the seed view showed the info too (seed={seed.SecretsShown}, info={seed.InfoShown})");
                        }
                    }
                    finally
                    {
                        seedWindow.Close();
                    }

                    Run(profile.LockAsync()); // left open, its idle lock would clear the fields of a later check
                }

                // The duress password opens the decoy, and its info has the shape of the real wallet.
                AppTheme.Apply(AppTheme.Dark);
                using (PinnedSecret open = PinnedSecret.FromPassword(Duress.ToCharArray()))
                using (OpenVault session = VaultStore.Load(path).OpenSession(open)!)
                {
                    var profile = new ProfileViewModel(session);
                    (WalletViewModel vm, Window window) = OpenInfoSheet(profile, profile.Profile.Wallets[0]);
                    try
                    {
                        AskForInfo(vm, Main); // the main password does not open the slot of the decoy
                        bool mainRefused = !vm.InfoShown;
                        AskForInfo(vm, Duress);
                        decoyKeysShape = InfoShape(window);
                        decoyNotice = vm.ManageNotice;
                        if (!mainRefused || !vm.InfoShown)
                        {
                            failed.Add($"decoy: the other profile's password refused={mainRefused}, its own opened it={vm.InfoShown}");
                        }

                        SaveFrame(window, outDir, "sheets-manage-info-decoy-dark");
                    }
                    finally
                    {
                        window.Close();
                    }

                    (WalletViewModel seed, Window seedWindow) = OpenInfoSheet(profile, profile.Profile.Wallets[1]);
                    try
                    {
                        AskForInfo(seed, Duress);
                        decoySeedShape = InfoShape(seedWindow);
                    }
                    finally
                    {
                        seedWindow.Close();
                    }

                    Run(profile.LockAsync());
                }

                if (realKeysShape.Length == 0 || realKeysShape == "(not shown)" || realKeysShape != decoyKeysShape || realSeedShape == "(not shown)" || realSeedShape != decoySeedShape || realNotice != decoyNotice)
                {
                    failed.Add($"decoy shape differs: keys '{realKeysShape}' vs '{decoyKeysShape}'; seed '{realSeedShape}' vs '{decoySeedShape}'; notice '{realNotice}' vs '{decoyNotice}'");
                }

                // A lock takes the view with it.
                using PinnedSecret lockPw = PinnedSecret.FromPassword(Main.ToCharArray());
                OpenVault lockSession = VaultStore.Load(path).OpenSession(lockPw)!;
                var lockProfile = new ProfileViewModel(lockSession);
                (WalletViewModel locked, Window lockWindow) = OpenInfoSheet(lockProfile, lockProfile.Profile.Wallets[0]);
                try
                {
                    AskForInfo(locked, Main);
                    bool was = locked.InfoShown && locked.RevealedViewKey.Length > 0;
                    Run(lockProfile.LockAsync());
                    if (!was || locked.InfoShown || locked.RevealedInfo != WalletInfo.Empty || locked.RevealedViewKey.Length > 0 || locked.RevealedSpendKey.Length > 0)
                    {
                        failed.Add($"lock: shown before={was}, after: info={locked.InfoShown}, keys kept={locked.RevealedViewKey.Length > 0 || locked.RevealedSpendKey.Length > 0}");
                    }
                }
                finally
                {
                    lockWindow.Close();
                }
            }
            finally
            {
                AppTheme.Apply(AppTheme.Dark);
            }
        }
        finally
        {
            try { File.Delete(path); } catch (IOException) { /* a temporary file */ }
        }

        Expect(failed.Count == 0,
            $"Wallet info ok: it shows only behind the right password (a wrong or missing one shows nothing), the public keys come from the address, a watch-only wallet has no spend key and says so, a decoy has the shape of a real wallet, the view goes on Hide, a section change, closing and a lock, and copies use the copy path ({string.Join(", ", heights)}).",
            "Wallet info: " + string.Join("; ", failed));
    }
}
