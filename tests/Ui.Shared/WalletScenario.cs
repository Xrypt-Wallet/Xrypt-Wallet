using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;

namespace Xrypt.Ui;

/// <summary>
/// Runs the whole product end to end through the UI alone. It creates a vault (verified seed backup, a duress password
/// with a decoy), unlocks each wallet, receives mined coins, sends to the decoy, confirms in History and sees the decoy
/// receive it. It then adds a second wallet to the open vault, switches between wallets, saves a contact, pays the
/// contact and the second wallet in a single transaction, and checks that the duress password still opens the decoy
/// alone. Mining on the private regtest chain is the one action taken outside the UI, standing in for someone paying
/// this wallet.
/// </summary>
public sealed partial class WalletScenario
{
    // Passwords for tests alone, strong enough for the estimator of the app.
    public const string MainPassword = "Tundra-Violin-Marble-9431";
    public const string DuressPassword = "Orchid-Lantern-Basalt-2786";
    private const decimal SendAmount = 12.5m;

    // The first wallet of the vault keeps the default name, and the one added later is named here.
    private const string FirstWalletName = "My wallet";
    private const string SecondWalletName = "Second";
    private const string ContactName = "Decoy";
    private const decimal ContactAmount = 1.5m;
    private const decimal SecondAmount = 2.25m;

    private readonly IAppDriver _app;
    private readonly TestChain _chain;
    private readonly Action<string> _log;
    private readonly double _timeScale;
    private readonly bool _installWalletRpc;
    private readonly Dictionary<int, string> _seed = new();
    private int _shot;

    /// <param name="installWalletRpc">Starts the app without monero-wallet-rpc, so the scenario begins by installing it with
    /// "Download &amp; install" on the startup screen (signed list, checksum).</param>
    /// <param name="connectBrowsers">Connects the browser in Settings and allows its extension, for a program under test whose
    /// channel answers a browser only after that (the real exe on Windows); the headless run is set up the same way.</param>
    /// <param name="browserLink">Sends a browser link request through the real native messaging host and returns the
    /// reply, both as JSON; without it the browser link steps are skipped.</param>
    public WalletScenario(IAppDriver app, TestChain chain, Action<string> log, double timeScale = 1.0, bool installWalletRpc = false,
        Func<string, Task<string>>? browserLink = null, Func<Task>? connectBrowsers = null)
    {
        _app = app;
        _chain = chain;
        _log = log;
        _timeScale = timeScale;
        _installWalletRpc = installWalletRpc;
        _browserLink = browserLink;
        _connectBrowsers = connectBrowsers;
    }

    /// <summary>The result the install reported, when the scenario installed monero-wallet-rpc.</summary>
    public string InstallResult { get; private set; } = string.Empty;

    public string DecoyAddress { get; private set; } = string.Empty;

    public string MainAddress { get; private set; } = string.Empty;

    public string SentTxId { get; private set; } = string.Empty;

    public string SecondAddress { get; private set; } = string.Empty;

    public async Task RunAsync()
    {
        await StepAsync("Startup splash hands over to vault creation", StartupAsync);
        await StepAsync("Network: the local regtest node is recognized", NetworkAsync);
        await StepAsync("Generate the recovery seed", GenerateSeedAsync);
        await StepAsync("Verify three words of the backup", VerifySeedAsync);
        await StepAsync("Vault password", PasswordAsync);
        await StepAsync("Duress password and decoy seed", DuressAsync);
        await StepAsync("Create the vault", CreateVaultAsync);
        await StepAsync("Unlock with the duress password: decoy wallet", async () => DecoyAddress = await UnlockAsync(DuressPassword, "decoy-wallet"));
        await StepAsync("Lock", LockAsync);
        await StepAsync("Unlock with the main password: main wallet", async () =>
        {
            MainAddress = await UnlockAsync(MainPassword, "main-wallet");
            Check(MainAddress != DecoyAddress, "the two passwords opened the same wallet");
        });
        await StepAsync("Receive: 80 blocks mined to the main wallet", ReceiveAsync);
        await StepAsync($"Send {SendAmount} XMR to the decoy wallet", SendAsync);
        await StepAsync("History shows the confirmed payment", HistoryAsync);
        await StepAsync("Lock", LockAsync);
        await StepAsync("The decoy wallet received the payment", DecoyReceivedAsync);
        await StepAsync("Lock", LockAsync);
        await StepAsync("The main wallet reopens with its funds and history", MainAgainAsync);
        await StepAsync("Coin control: freeze a coin on the Coins tab", FreezeCoinAsync);
        await StepAsync("Settings: keep sync progress between unlocks", SettingsAsync);
        await BrowserLinkStepsAsync();
        await StepAsync("Add a second wallet to the open vault (new seed, backup checked)", AddSecondWalletAsync);
        await StepAsync("Switch back to the first wallet", () => SwitchToAsync(FirstWalletName, MainAddress));
        await StepAsync("Save the decoy wallet as a contact", AddContactAsync);
        await StepAsync($"Pay the contact {ContactAmount} XMR and the second wallet {SecondAmount} XMR in one transaction", PayTwoAsync);
        await StepAsync("The second wallet received its share", SecondReceivedAsync);
        await StepAsync("Lock", LockAsync);
        await StepAsync("The vault reopens on the wallet shown last, with both wallets in it", ReopenBothAsync);
        await StepAsync("The frozen coin is still frozen after the lock", CoinStillFrozenAsync);
        await StepAsync("Lock", LockAsync);
        await StepAsync("The duress password still opens only the decoy, which got paid again", DecoyStillAloneAsync);
        await StepAsync("Lock", LockAsync);
    }

    // Steps.

    private async Task StartupAsync()
    {
        if (_installWalletRpc)
        {
            // With no monero-wallet-rpc anywhere, startup has to stop and offer to set it up. The button fetches it from
            // getmonero.org, verifies the signature of binaryFate and the checksum, and installs it, after which startup
            // continues by itself.
            await _app.WaitForAsync("Startup.BackendSetup", Seconds(60), enabled: false);
            await ShotAsync("backend-setup");

            // A new install starts on the built-in Tor and the download takes that route. This run has no Tor, so it
            // chooses Direct first, as a person without Tor would.
            await _app.WaitForAsync("FirstRun.Tor", Seconds(10), enabled: false);
            await _app.ClickAsync("FirstRun.Direct");
            await _app.ClickAsync("WalletRpc.Install");
            InstallResult = await EventuallyAsync(
                async () => await _app.IsVisibleAsync("WalletRpc.Result") ? await _app.ReadTextAsync("WalletRpc.Result") : string.Empty,
                text => text.Length > 0,
                Seconds(900),
                "the install result");
            Check(InstallResult.StartsWith("monero-wallet-rpc ", StringComparison.Ordinal) && InstallResult.Contains(" is installed.", StringComparison.Ordinal), "the install failed: " + InstallResult);
            await ShotAsync("backend-installed");
        }

        // The splash checks the binary and the default node, then moves on to vault creation. When the default node is
        // down it offers "Continue anyway", which is taken instead of waiting out the retries.
        await EventuallyAsync(async () =>
        {
            if (await _app.IsVisibleAsync("Startup.Continue"))
            {
                await _app.ClickAsync("Startup.Continue");
            }

            return await _app.IsVisibleAsync("Create.Submit");
        }, ok => ok, Seconds(120), "the create-vault screen");
        await ShotAsync("create-vault");
    }

    private async Task NetworkAsync()
    {
        // A new install starts on the built-in Tor and this run has none. Create your vault offers the route, and a person
        // without Tor chooses Direct there, unless the first-run card above already did.
        if (await _app.IsVisibleAsync("FirstRun.Direct"))
        {
            await _app.ClickAsync("FirstRun.Direct");
        }

        await _app.SelectAsync("Create.Network", "Mainnet"); // regtest uses addresses in mainnet format
        await _app.TypeAsync("Create.Daemon", _chain.DaemonUrl);
        await _app.WaitForAsync("Create.TestChainNotice", Seconds(20), enabled: false);
        Check(!await _app.IsVisibleAsync("Create.MainnetWarning"), "a local test chain is presented as real-funds mainnet");
        await ShotAsync("network");
    }

    private async Task GenerateSeedAsync()
    {
        await _app.ClickAsync("Create.GenerateSeed");
        IReadOnlyList<string> texts = await EventuallyAsync(
            () => _app.ReadTextsAsync("Create.SeedWords"),
            t => ParseSeed(t).Count == 25,
            Seconds(150),
            "25 seed words",
            failWhenVisible: "Create.Error");
        foreach ((int n, string word) in ParseSeed(texts))
        {
            _seed[n] = word;
        }

        await ShotAsync("seed");
    }

    private async Task VerifySeedAsync()
    {
        await _app.ClickAsync("Create.OpenVerify");
        await _app.WaitForAsync("Verify.Input1", Seconds(15));
        for (int i = 1; i <= 3; i++)
        {
            string prompt = await _app.ReadTextAsync($"Verify.Prompt{i}"); // such as "Word #7"
            Match m = WordNumber().Match(prompt);
            Check(m.Success, $"unexpected verification prompt \"{prompt}\"");
            await _app.TypeAsync($"Verify.Input{i}", _seed[int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture)]);
        }

        await ShotAsync("verify-backup");
        await _app.ClickAsync("Verify.Submit");
        await _app.WaitForAsync("Create.SeedVerified", Seconds(15), enabled: false);
    }

    private async Task PasswordAsync()
    {
        await _app.TypeAsync("Create.Password", MainPassword);
        await _app.TypeAsync("Create.PasswordConfirm", MainPassword);
        string strength = await EventuallyAsync(() => _app.ReadTextAsync("Create.Strength"), s => s.Length > 0, Seconds(10), "the strength meter");
        Check(!strength.StartsWith("Easy to guess", StringComparison.Ordinal), $"the test password was rated \"{strength}\"");
        await ShotAsync("password");
    }

    private async Task DuressAsync()
    {
        await _app.SetCheckedAsync("Create.EnableDuress", true);
        await _app.TypeAsync("Create.DuressPassword", DuressPassword);
        await _app.TypeAsync("Create.DuressPasswordConfirm", DuressPassword);
        await _app.ClickAsync("Create.GenerateDecoy");
        string decoy = await EventuallyAsync(
            () => _app.ReadTextAsync("Create.DecoySeed"),
            s => s.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length == 25,
            Seconds(150),
            "the decoy seed",
            failWhenVisible: "Create.Error");
        Check(decoy != string.Join(' ', _seed.OrderBy(p => p.Key).Select(p => p.Value)), "the decoy seed equals the main seed");
        await ShotAsync("duress");
    }

    private async Task CreateVaultAsync()
    {
        await _app.ClickAsync("Create.Submit");
        await WaitOrFailAsync("Unlock.Password", "Create.Error", Seconds(120)); // covers two Argon2id derivations
        await ShotAsync("unlock");
    }

    private async Task<string> UnlockAsync(string password, string shot)
    {
        await _app.TypeAsync("Unlock.Password", password);
        await _app.ClickAsync("Unlock.Submit");
        string address = await EventuallyAsync(
            async () => await _app.IsVisibleAsync("Receive.Address") ? await _app.ReadTextAsync("Receive.Address") : string.Empty,
            a => a.Length >= 95,
            Seconds(240),
            "the wallet's address",
            failWhenVisible: "Unlock.Error",
            alsoFailWhenVisible: "Wallet.StartupFailed");

        string badge = await _app.ReadTextAsync("Wallet.NetworkBadge");
        Check(badge.Contains("Regtest", StringComparison.Ordinal), $"network badge reads \"{badge}\"");
        Check(!await _app.IsVisibleAsync("Wallet.MainnetBadge"), "a local test chain is labeled as mainnet");
        await EventuallyAsync(() => _app.ReadTextAsync("Wallet.SyncText"), s => s.StartsWith("Synced", StringComparison.Ordinal),
            Seconds(240), "sync to the chain tip", nudge: RefreshAsync);
        await ShotAsync(shot);
        return address;
    }

    private async Task LockAsync()
    {
        await _app.ClickAsync("Wallet.Lock");
        await _app.WaitForAsync("Unlock.Password", Seconds(60));
    }

    private async Task ReceiveAsync()
    {
        await _chain.MineAsync(MainAddress, 80);
        decimal spendable = await EventuallyAsync(
            SpendableAsync,
            v => v > SendAmount + 1m,
            Seconds(300),
            "a spendable balance",
            nudge: RefreshAsync);
        decimal total = Xmr(await _app.ReadTextAsync("Wallet.Balance"));
        Check(total >= spendable, $"balance {total} is below the spendable {spendable}");
        _log($"  balance {total} XMR, spendable {spendable} XMR");
        await _app.ClickAsync("Wallet.Tab.Receive");
        await ShotAsync("funded");

        // Copying the address shows a confirming toast on whichever tab is open.
        string shown = await _app.ReadTextAsync("Receive.Address");
        await _app.ClickAsync("Receive.Copy");
        string toast = await EventuallyAsync(() => _app.ReadTextAsync("Wallet.Toast"), t => t.Length > 0, Seconds(10), "the copy toast");
        Check(toast.StartsWith("Address copied", StringComparison.Ordinal), $"copy feedback reads \"{toast}\"");

        // Where the driver sees the system clipboard (the real exe on Windows), the address is on it and marked to stay
        // out of clipboard history and the cloud clipboard.
        if (await _app.ReadClipboardAsync() is { } copied)
        {
            Check(copied.Text == shown, $"the clipboard holds \"{copied.Text}\", not the address shown ({shown})");
            Check(copied.KeptOutOfHistory, $"the copied address is not kept out of clipboard history: {copied.Marks}");
            _log($"  clipboard: the address, with {copied.Marks}");
        }

        await ShotAsync("address-copied");
    }

    private async Task SendAsync()
    {
        await _app.ClickAsync("Wallet.Tab.Send");
        await _app.TypeAsync("Send.Address", DecoyAddress);
        await _app.TypeAsync("Send.Amount", SendAmount.ToString(CultureInfo.InvariantCulture));
        await EventuallyAsync(() => _app.ReadTextAsync("Send.AmountPreview"), s => s.StartsWith("= 12.5 XMR", StringComparison.Ordinal),
            Seconds(10), "the amount read-back");
        await ShotAsync("send-form");

        await _app.ClickAsync("Send.Review");
        await WaitOrFailAsync("SendConfirm.Send", "Send.Result", Seconds(180)); // builds and signs without broadcasting
        Check(ValueOf(await _app.ReadTextAsync("SendConfirm.Recipient"), address: true) == DecoyAddress, "the confirmation shows a different recipient");
        Check(ValueOf(await _app.ReadTextAsync("SendConfirm.Amount")) == "12.5 XMR", "the confirmation shows a different amount");
        decimal fee = Xmr(await _app.ReadTextAsync("SendConfirm.Fee"));
        Check(fee > 0m && fee < 0.1m, $"implausible fee {fee}");
        decimal total = Xmr(await _app.ReadTextAsync("SendConfirm.Total"));
        Check(total == SendAmount + fee, $"total {total} is not amount + fee");
        await CheckReviewIsReadableAsync(DecoyAddress, "12.5 XMR");
        await ShotAsync("send-confirm");

        await _app.ClickAsync("SendConfirm.Send");
        string result = await EventuallyAsync(() => _app.ReadTextAsync("Send.Result"), s => s.Length > 0, Seconds(120), "the send result");
        Check(result == "12.5 XMR sent", $"send result: {result}");
        string detail = await _app.ReadTextAsync("Send.ResultDetail");
        Check(detail.StartsWith("Network fee ", StringComparison.Ordinal) && Xmr(detail) == fee, $"send detail: {detail}");
        SentTxId = await _app.ReadTextAsync("Send.LastTxId");
        Check(TxId().IsMatch(SentTxId), $"payment proof shows txid \"{SentTxId}\"");
        Check(TxId().IsMatch(await _app.ReadTextAsync("Send.LastTxKey")), "payment proof has no tx key");
        await ShotAsync("sent");
    }

    private async Task HistoryAsync()
    {
        await _chain.MineAsync(MainAddress, 12); // confirms it, since received outputs unlock after 10
        await _app.ClickAsync("Wallet.Tab.History");
        await EventuallyAsync(
            () => _app.ReadTextsAsync("History.List"),
            t => t.Contains("Sent") && t.Any(x => x.Contains("12.5", StringComparison.Ordinal)) && !t.Contains("pending"),
            Seconds(240),
            "the confirmed payment in History",
            nudge: RefreshAsync);
        await ShotAsync("history");
    }

    private async Task DecoyReceivedAsync()
    {
        string again = await UnlockAsync(DuressPassword, "decoy-wallet-again");
        Check(again == DecoyAddress, "the duress password opened a different wallet this time");
        await EventuallyAsync(async () => Xmr(await _app.ReadTextAsync("Wallet.Balance")), b => b == SendAmount,
            Seconds(240), "the decoy's balance", nudge: RefreshAsync);
        await EventuallyAsync(SpendableAsync, b => b == SendAmount,
            Seconds(240), "the decoy's spendable balance", nudge: RefreshAsync);
        await _app.ClickAsync("Wallet.Tab.History");
        await EventuallyAsync(() => _app.ReadTextsAsync("History.List"),
            t => t.Contains("Received") && t.Any(x => x.Contains("+12.5", StringComparison.Ordinal)),
            Seconds(120), "the payment in the decoy's history", nudge: RefreshAsync);
        await ShotAsync("decoy-received");
    }

    private async Task MainAgainAsync()
    {
        string again = await UnlockAsync(MainPassword, "main-wallet-again");
        Check(again == MainAddress, "the main password opened a different wallet this time");
        await _app.ClickAsync("Wallet.Tab.History");
        await EventuallyAsync(() => _app.ReadTextsAsync("History.List"),
            t => t.Contains("Sent") && t.Any(x => x.Contains("12.5", StringComparison.Ordinal)),
            Seconds(180), "the payment in the main wallet's history after reopening", nudge: RefreshAsync);
        await ShotAsync("main-history-again");
    }

    /// <summary>Freezes the largest coin through the UI, covering the Coins tab, the freeze in the backend and the vault.</summary>
    private async Task FreezeCoinAsync()
    {
        await _app.ClickAsync("Wallet.Tab.Coins");
        await EventuallyAsync(() => _app.ReadTextAsync("Coins.Summary"), t => t.Contains("coins", StringComparison.Ordinal),
            Seconds(120), "the wallet's coins", nudge: RefreshAsync);
        Check(!(await _app.ReadTextAsync("Coins.Summary")).Contains("frozen", StringComparison.Ordinal), "a coin was frozen before any was");
        decimal before = Xmr(await _app.ReadTextAsync("Wallet.Balance"));
        await _app.ClickAsync("Coins.ToggleFreeze"); // the first row holds the largest coin
        await EventuallyAsync(() => _app.ReadTextAsync("Coins.Summary"), t => t.Contains("1 frozen", StringComparison.Ordinal),
            Seconds(60), "the coin to show as frozen", failWhenVisible: "Coins.Notice");
        string frozen = await EventuallyAsync(() => _app.ReadTextAsync("Wallet.Frozen"), t => t.EndsWith(" XMR frozen", StringComparison.Ordinal),
            Seconds(20), "the frozen amount on the balance card");
        Check(Xmr(frozen) > 0m, $"the balance card says \"{frozen}\"");

        // The balance is what wallet-rpc reports, which excludes frozen coins, so it drops by the frozen amount.
        await EventuallyAsync(async () => Xmr(await _app.ReadTextAsync("Wallet.Balance")), b => b < before,
            Seconds(60), $"the balance to drop below {before} once a coin is frozen", nudge: RefreshAsync);
        await ShotAsync("coin-frozen");
        await _app.ClickAsync("Wallet.Tab.Receive");
    }

    /// <summary>Checks that after a lock the frozen list comes back from the vault, since the wallet file was shredded.</summary>
    private async Task CoinStillFrozenAsync()
    {
        await _app.ClickAsync("Wallet.Tab.Coins");
        await EventuallyAsync(() => _app.ReadTextAsync("Coins.Summary"), t => t.Contains("1 frozen", StringComparison.Ordinal),
            Seconds(180), "the frozen coin after reopening the vault", nudge: RefreshAsync);
        await ShotAsync("coin-still-frozen");
        await _app.ClickAsync("Wallet.Tab.Receive");
    }

    /// <summary>Turns Keep sync progress on in Settings. From the next lock the scan of each wallet is kept, so the later
    /// steps run on wallets that continued from their kept files.</summary>
    private async Task SettingsAsync()
    {
        await _app.ClickAsync("Shell.Settings");
        await _app.WaitForAsync("Settings.Close", Seconds(20));
        await ShotAsync("settings");
        await _app.ClickAsync("Settings.Section.Security"); // the switch sits in the Security group
        await _app.SetCheckedAsync("Settings.KeepSyncProgress", true);
        await _app.ClickAsync("Settings.Save");
        await EventuallyAsync(() => _app.ReadTextAsync("Settings.SavedMessage"), t => t.StartsWith("Settings are saved", StringComparison.Ordinal),
            Seconds(20), "Keep sync progress saved");
        await _app.ClickAsync("Settings.Close");
        await _app.WaitForAsync("Wallet.Lock", Seconds(20));
    }

    private async Task AddSecondWalletAsync()
    {
        await _app.ClickAsync("Wallet.Tab.Receive"); // the tab this wallet shows on return (see SwitchToAsync)
        await _app.ClickAsync("Wallet.Add");
        await _app.WaitForAsync("AddWallet.Submit", Seconds(30));
        // A new wallet starts from the network and node of the wallet on screen. The sections of the screen rise in one
        // after another, so the node field can still be hidden when Add is already shown.
        await _app.WaitForAsync("AddWallet.Daemon", Seconds(15));
        string node = await _app.ReadTextAsync("AddWallet.Daemon");
        Check(node == _chain.DaemonUrl, $"the add-wallet screen proposes node \"{node}\"");
        await _app.TypeAsync("AddWallet.Name", SecondWalletName);
        await ShotAsync("add-wallet");

        await _app.ClickAsync("AddWallet.Generate");
        IReadOnlyList<string> texts = await EventuallyAsync(
            () => _app.ReadTextsAsync("AddWallet.SeedWords"),
            t => ParseSeed(t).Count == 25,
            Seconds(150),
            "the second wallet's 25 seed words",
            failWhenVisible: "AddWallet.Error");
        Dictionary<int, string> seed = ParseSeed(texts).ToDictionary(w => w.Item1, w => w.Item2);
        Check(seed.OrderBy(p => p.Key).Select(p => p.Value).SequenceEqual(_seed.OrderBy(p => p.Key).Select(p => p.Value)) == false,
            "the new wallet got the first wallet's seed");

        await _app.ClickAsync("AddWallet.OpenVerify");
        await _app.WaitForAsync("AddWallet.Verify.Input1", Seconds(15));
        for (int i = 1; i <= 3; i++)
        {
            string prompt = await _app.ReadTextAsync($"AddWallet.Verify.Prompt{i}");
            Match m = WordNumber().Match(prompt);
            Check(m.Success, $"unexpected verification prompt \"{prompt}\"");
            await _app.TypeAsync($"AddWallet.Verify.Input{i}", seed[int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture)]);
        }

        await _app.ClickAsync("AddWallet.Verify.Submit");
        await _app.WaitForAsync("AddWallet.SeedVerified", Seconds(15), enabled: false);
        await ShotAsync("add-wallet-seed");

        // Once added, it is saved in the vault and shown as a new wallet with its own address.
        await _app.ClickAsync("AddWallet.Submit");
        SecondAddress = await EventuallyAsync(
            async () => await _app.IsVisibleAsync("Receive.Address") ? await _app.ReadTextAsync("Receive.Address") : string.Empty,
            a => a.Length >= 95,
            Seconds(240),
            "the second wallet's address",
            failWhenVisible: "AddWallet.Error",
            alsoFailWhenVisible: "Wallet.StartupFailed");
        Check(SecondAddress != MainAddress && SecondAddress != DecoyAddress, "the added wallet opened an existing wallet");
        await EventuallyAsync(() => _app.ReadTextAsync("Wallet.SyncText"), s => s.StartsWith("Synced", StringComparison.Ordinal),
            Seconds(240), "the second wallet's sync", nudge: RefreshAsync);
        await ShotAsync("second-wallet");
    }

    /// <summary>Brings another wallet of the open vault on screen with the switcher. The wallet being left returns to its
    /// Receive tab first, so every wallet comes back showing its address.</summary>
    private async Task SwitchToAsync(string name, string address)
    {
        await _app.ClickAsync("Wallet.Tab.Receive");
        await _app.SelectAsync("Wallet.Switcher", name, navigates: true);
        await EventuallyAsync(
            async () => await _app.IsVisibleAsync("Receive.Address") ? await _app.ReadTextAsync("Receive.Address") : string.Empty,
            a => a == address,
            Seconds(120),
            $"\"{name}\" on screen",
            alsoFailWhenVisible: "Wallet.StartupFailed");
        await ShotAsync("switched-" + name.Replace(' ', '-').ToLowerInvariant());
    }

    private async Task AddContactAsync()
    {
        await _app.ClickAsync("Wallet.Tab.Contacts");
        await _app.WaitForAsync("Contacts.Empty", Seconds(20), enabled: false);
        await _app.ClickAsync("Contacts.New");
        await _app.TypeAsync("Contacts.Name", ContactName);
        await _app.TypeAsync("Contacts.Address", DecoyAddress);
        await _app.TypeAsync("Contacts.Note", "the duress wallet");
        await _app.ClickAsync("Contacts.Save");
        await EventuallyAsync(() => _app.ReadTextsAsync("Contacts.List"), t => t.Contains(ContactName), Seconds(30),
            "the saved contact", failWhenVisible: "Contacts.Notice");
        await ShotAsync("contacts");
    }

    private async Task PayTwoAsync()
    {
        // "Pay" on the contact fills the send form with its address and names it.
        await _app.ClickAsync("Contacts.Pay");
        await EventuallyAsync(() => _app.ReadTextAsync("Send.Address"), a => a == DecoyAddress, Seconds(20), "the contact's address in the send form");
        string who = await _app.ReadTextAsync("Send.RecipientName");
        Check(who == "Saved contact: " + ContactName, $"the send form names the recipient \"{who}\"");
        await _app.TypeAsync("Send.Amount", ContactAmount.ToString(CultureInfo.InvariantCulture));
        await _app.ClickAsync("Send.AddRecipient");
        await _app.TypeAsync("Send.RecipientAddress", SecondAddress);
        await _app.TypeAsync("Send.RecipientAmount", SecondAmount.ToString(CultureInfo.InvariantCulture));
        await ShotAsync("send-two");

        await _app.ClickAsync("Send.Review");
        await WaitOrFailAsync("SendConfirm.Send", "Send.Result", Seconds(180));
        IReadOnlyList<string> lines = await _app.ReadTextsAsync("SendConfirm.Recipients");
        bool Lists(string text) => lines.Any(l => ValueOf(l) == text || ValueOf(l, address: true) == text);
        Check(Lists(ContactName) && Lists(DecoyAddress) && Lists("1.5 XMR")
              && Lists(SecondWalletName + " (your wallet)") && Lists(SecondAddress) && Lists("2.25 XMR"),
            "the confirmation lists " + string.Join(" | ", lines));
        Check(ValueOf(await _app.ReadTextAsync("SendConfirm.Amount")) == "3.75 XMR", "the confirmation shows a different amount");
        decimal fee = Xmr(await _app.ReadTextAsync("SendConfirm.Fee"));
        Check(fee > 0m && fee < 0.1m, $"implausible fee {fee}");
        Check(Xmr(await _app.ReadTextAsync("SendConfirm.Total")) == ContactAmount + SecondAmount + fee, "the total is not the amounts + fee");
        await ShotAsync("send-two-confirm");

        await _app.ClickAsync("SendConfirm.Send");
        string result = await EventuallyAsync(() => _app.ReadTextAsync("Send.Result"), s => s.Length > 0, Seconds(120), "the send result");
        Check(result == "3.75 XMR sent to 2 recipients", $"send result: {result}");
        await ShotAsync("sent-two");

        await _chain.MineAsync(MainAddress, 12);
        await _app.ClickAsync("Wallet.Tab.History");
        await EventuallyAsync(
            () => _app.ReadTextsAsync("History.List"),
            t => t.Any(x => x.Contains("3.75", StringComparison.Ordinal)) && !t.Contains("pending"),
            Seconds(240),
            "the two-recipient payment in History",
            nudge: RefreshAsync);
        await ShotAsync("history-two");
    }

    private async Task SecondReceivedAsync()
    {
        await SwitchToAsync(SecondWalletName, SecondAddress);
        await EventuallyAsync(async () => Xmr(await _app.ReadTextAsync("Wallet.Balance")), b => b == SecondAmount,
            Seconds(240), "the second wallet's balance", nudge: RefreshAsync);
        await _app.ClickAsync("Wallet.Tab.History");
        await EventuallyAsync(() => _app.ReadTextsAsync("History.List"),
            t => t.Contains("Received") && t.Any(x => x.Contains("+2.25", StringComparison.Ordinal)),
            Seconds(120), "the payment in the second wallet's history", nudge: RefreshAsync);
        await ShotAsync("second-received");
        await _app.ClickAsync("Wallet.Tab.Receive");
    }

    private async Task ReopenBothAsync()
    {
        string first = await UnlockAsync(MainPassword, "reopened");
        Check(first == SecondAddress, "the vault did not reopen on the wallet shown last");
        await SwitchToAsync(FirstWalletName, MainAddress);
        await EventuallyAsync(() => _app.ReadTextAsync("Wallet.SyncText"), s => s.StartsWith("Synced", StringComparison.Ordinal),
            Seconds(240), "the first wallet's sync after reopening", nudge: RefreshAsync);
        await _app.ClickAsync("Wallet.Tab.Contacts");
        await EventuallyAsync(() => _app.ReadTextsAsync("Contacts.List"), t => t.Contains(ContactName), Seconds(30), "the contact after reopening");
        await _app.ClickAsync("Wallet.Tab.Receive");
    }

    private async Task DecoyStillAloneAsync()
    {
        string decoy = await UnlockAsync(DuressPassword, "decoy-after-payments");
        Check(decoy == DecoyAddress, "the duress password opened a different wallet");
        await EventuallyAsync(async () => Xmr(await _app.ReadTextAsync("Wallet.Balance")), b => b == SendAmount + ContactAmount,
            Seconds(240), "the decoy's balance after the second payment", nudge: RefreshAsync);

        // The contacts and wallets of the other profile are sealed under the other password.
        await _app.ClickAsync("Wallet.Tab.Contacts");
        await _app.WaitForAsync("Contacts.Empty", Seconds(20), enabled: false);
        await ShotAsync("decoy-contacts");
        await _app.ClickAsync("Wallet.Tab.Receive");
    }

    // Helpers.

    private async Task RefreshAsync()
    {
        try
        {
            if (await _app.IsVisibleAsync("Wallet.Refresh"))
            {
                await _app.ClickAsync("Wallet.Refresh");
            }
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException)
        {
            // A refresh already in flight keeps the button disabled, and the next poll tries again.
        }
    }

    private async Task StepAsync(string name, Func<Task> body)
    {
        _log("> " + name);
        var sw = Stopwatch.StartNew();
        try
        {
            await body();
        }
        catch (Exception ex)
        {
            _log($"FAILED: {name} after {sw.Elapsed.TotalSeconds:0.0}s: {ex.Message}");
            try { await _app.ScreenshotAsync($"{++_shot:00}-FAILED"); } catch { /* best effort */ }
            try { _log(await _app.DescribeScreenAsync()); } catch { /* best effort */ }
            throw;
        }

        _log($"  ok ({sw.Elapsed.TotalSeconds:0.0}s)");
    }

    private Task ShotAsync(string name) => _app.ScreenshotAsync($"{++_shot:00}-{name}");

    private TimeSpan Seconds(double s) => TimeSpan.FromSeconds(s * _timeScale);

    private async Task WaitOrFailAsync(string id, string errorId, TimeSpan timeout) =>
        await EventuallyAsync(() => _app.IsVisibleAsync(id), ok => ok, timeout, $"'{id}'", failWhenVisible: errorId);

    /// <summary>Polls until <paramref name="ok"/> holds. It fails at once, with the message of the app, when an error element
    /// appears, and <paramref name="nudge"/> runs every few seconds (Refresh, for example).</summary>
    private async Task<T> EventuallyAsync<T>(Func<Task<T>> read, Func<T, bool> ok, TimeSpan timeout, string what,
        string? failWhenVisible = null, string? alsoFailWhenVisible = null, Func<Task>? nudge = null)
    {
        var sw = Stopwatch.StartNew();
        TimeSpan nextNudge = TimeSpan.FromSeconds(6);
        string last = "(nothing yet)";
        while (true)
        {
            foreach (string? errorId in new[] { failWhenVisible, alsoFailWhenVisible })
            {
                if (errorId is not null && await _app.IsVisibleAsync(errorId))
                {
                    string message = await _app.ReadTextAsync(errorId);
                    if (message.Length > 0)
                    {
                        throw new InvalidOperationException($"waiting for {what}, the app reported: {message}");
                    }
                }
            }

            try
            {
                T value = await read();
                if (ok(value))
                {
                    return value;
                }

                last = value is IEnumerable<string> list ? string.Join(" | ", list) : value?.ToString() ?? "null";
            }
            catch (Exception ex) when (ex is InvalidOperationException or TimeoutException or FormatException)
            {
                last = ex.Message;
            }

            if (sw.Elapsed > timeout)
            {
                throw new TimeoutException($"{what}: not there after {timeout.TotalSeconds:0}s. Last seen: {Trim(last)}");
            }

            if (nudge is not null && sw.Elapsed > nextNudge)
            {
                await nudge();
                nextNudge = sw.Elapsed + TimeSpan.FromSeconds(6);
            }

            await Task.Delay(400);
        }
    }

    private static void Check(bool condition, string failure)
    {
        if (!condition)
        {
            throw new InvalidOperationException(failure);
        }
    }

    /// <summary>Reads the unlocked amount from the Coins tab.</summary>
    private async Task<decimal> SpendableAsync()
    {
        if (!await _app.IsVisibleAsync("Coins.Spendable"))
        {
            await _app.ClickAsync("Wallet.Tab.Coins");
        }

        return Xmr(await _app.ReadTextAsync("Coins.Spendable"));
    }

    /// <summary>Parses "Spendable 351.75 XMR" or "1406.2" into the number. Masked amounts do not parse.</summary>
    /// <summary>Walks the send review as a screen reader does (1.0.8, U3). Every value is named for what it is, and they come in
    /// reading order: the total, the recipient (the address in full, in groups of four), then the amount, the network fee and the
    /// total; Send now is named by the amount and the first and last six characters of the address. On Windows this is read
    /// through UI Automation from the real program, so a screen reader hears the same.</summary>
    private async Task CheckReviewIsReadableAsync(string address, string amount)
    {
        IReadOnlyList<string> texts = await _app.ReadTextsAsync("SendConfirm");
        string[] order = ["Total to pay: ", "RECIPIENT", "Recipient address: ", "Amount: " + amount, "Network fee: ", "Total: "];
        int at = -1;
        foreach (string want in order)
        {
            int found = -1;
            for (int i = at + 1; i < texts.Count && found < 0; i++)
            {
                if (texts[i].StartsWith(want, StringComparison.Ordinal))
                {
                    found = i;
                }
            }

            Check(found >= 0, $"the review does not name \"{want}\" after the item above it: " + string.Join(" | ", texts));
            if (found < 0)
            {
                return;
            }

            at = found;
        }

        string recipient = await _app.ReadTextAsync("SendConfirm.Recipient");
        Check(recipient.StartsWith("Recipient address: ", StringComparison.Ordinal) && ValueOf(recipient, address: true) == address,
            "the recipient is not read in full, in groups: " + recipient);
        string send = await _app.ReadTextAsync("SendConfirm.Send");
        Check(send.StartsWith("Send now", StringComparison.Ordinal) && send.Contains(amount, StringComparison.Ordinal)
              && send.Contains(address[..6], StringComparison.Ordinal) && send.Contains(address[^6..], StringComparison.Ordinal),
            "Send now does not say the amount and the ends of the address: " + send);
    }

    /// <summary>Returns the value of an item of the send review read from its accessible name, which says what it is first
    /// ("Amount: 12.5 XMR" gives "12.5 XMR"). An address is read in groups of four, so with <paramref name="address"/> the
    /// spaces go too.</summary>
    private static string ValueOf(string spoken, bool address = false)
    {
        int at = spoken.IndexOf(": ", StringComparison.Ordinal);
        string value = at < 0 ? spoken : spoken[(at + 2)..];
        return address ? value.Replace(" ", string.Empty, StringComparison.Ordinal) : value;
    }

    private static decimal Xmr(string text)
    {
        Match m = Number().Match(text);
        if (!m.Success)
        {
            throw new FormatException($"no amount in \"{text}\"");
        }

        return decimal.Parse(m.Value, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture);
    }

    /// <summary>Parses the seed grid, which reads "1", "word", "2", "word" and so on.</summary>
    private static List<(int, string)> ParseSeed(IReadOnlyList<string> texts)
    {
        var words = new List<(int, string)>();
        for (int i = 0; i + 1 < texts.Count; i++)
        {
            if (int.TryParse(texts[i], NumberStyles.None, CultureInfo.InvariantCulture, out int n) && texts[i + 1].All(char.IsLetter))
            {
                words.Add((n, texts[i + 1]));
                i++;
            }
        }

        return words;
    }

    private static string Trim(string s) => s.Length > 400 ? s[..400] + "…" : s;

    [GeneratedRegex(@"#(\d+)")]
    private static partial Regex WordNumber();

    [GeneratedRegex(@"\d+(\.\d+)?")]
    private static partial Regex Number();

    [GeneratedRegex("^[0-9a-f]{64}$")]
    private static partial Regex TxId();
}
