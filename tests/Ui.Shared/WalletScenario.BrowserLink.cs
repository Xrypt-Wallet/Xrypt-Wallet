using System.Text.Json;

namespace Xrypt.Ui;

/// <summary>
/// Runs the browser link end to end. Requests a browser extension sends go through the real native messaging host
/// (Xrypt started as Chrome starts it) to the running app, and their effect is checked in the UI of the app. It runs when
/// the program under test provides <see cref="_browserLink"/>.
/// </summary>
public sealed partial class WalletScenario
{
    /// <summary>Sends one request as the browser would, JSON in and JSON out, through the native host.</summary>
    private readonly Func<string, Task<string>>? _browserLink;
    private readonly Func<Task>? _connectBrowsers;

    /// <summary>The subaddress the browser link asked for.</summary>
    public string BrowserLinkAddress { get; private set; } = string.Empty;

    private const string BrowserLinkLabel = "e2e shop";

    private async Task BrowserLinkStepsAsync()
    {
        if (_browserLink is null)
        {
            return;
        }

        if (_connectBrowsers is not null)
        {
            await StepAsync("Browser link: connect the browser in Settings, allow its extension", _connectBrowsers);
        }

        await StepAsync("Browser link: status, as the extension sees it", BrowserLinkStatusAsync);
        await StepAsync("Browser link: a new receive address, after Share address, labeled just Browser, in the Receive list", BrowserLinkReceiveAsync);
        await StepAsync("Browser link: a payment request opens in the Send tab, with its source", BrowserLinkPayAsync);
        await StepAsync("Browser link: a request over the user's own form waits behind Open it", BrowserLinkPayHeldAsync);
        await StepAsync("Browser link: a request while locked waits for the unlock", BrowserLinkPayWhileLockedAsync);
        await StepAsync("Browser link: anything outside the protocol is refused", BrowserLinkRefusesAsync);
    }

    private async Task<JsonElement> AskAsync(string json)
    {
        string reply = await _browserLink!(json);
        using JsonDocument doc = JsonDocument.Parse(reply);
        return doc.RootElement.Clone();
    }

    private static bool Ok(JsonElement reply) => reply.TryGetProperty("ok", out JsonElement ok) && ok.ValueKind == JsonValueKind.True;

    private static string Str(JsonElement reply, string name) =>
        reply.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : string.Empty;

    private static string ErrorCode(JsonElement reply) =>
        reply.TryGetProperty("error", out JsonElement e) && e.TryGetProperty("code", out JsonElement c) ? c.GetString() ?? string.Empty : string.Empty;

    private async Task BrowserLinkStatusAsync()
    {
        JsonElement r = await AskAsync("""{"v":1,"id":"status1","type":"status"}""");
        Check(Ok(r), "status failed: " + r);
        Check(Str(r, "app") == "Xrypt" && Str(r, "state") == "unlocked", "status says unlocked: " + r);
        Check(!r.ToString().Contains(MainAddress, StringComparison.Ordinal) && !r.TryGetProperty("balance", out _) && !r.TryGetProperty("wallet", out _)
              && !r.TryGetProperty("network", out _) && !r.TryGetProperty("watchOnly", out _) && !r.TryGetProperty("version", out _),
            "status gives away more than the state: " + r);
    }

    private async Task BrowserLinkReceiveAsync()
    {
        string ask = $$"""{"v":1,"id":"receive1","type":"receive","label":"{{BrowserLinkLabel}}","origin":"https://shop.example/checkout"}""";
        JsonElement first = await AskAsync(ask);
        Check(!Ok(first) && ErrorCode(first) == "busy", "the first request only asks the user: " + first);
        await _app.WaitForAsync("Shell.ReceiveAsk", Seconds(10), enabled: false);
        string note = await _app.ReadTextAsync("Shell.ReceiveAskText");
        Check(note.Contains("shop.example", StringComparison.Ordinal), "the app says which site asks: " + note);
        await ShotAsync("browser-link-receive-ask");
        await _app.ClickAsync("Shell.AllowReceive");

        JsonElement r = await AskAsync(ask);
        Check(Ok(r), "receive failed: " + r);
        BrowserLinkAddress = Str(r, "address");
        Check(BrowserLinkAddress.Length == 95 && BrowserLinkAddress != MainAddress && BrowserLinkAddress[0] == '8',
            "the browser link got a subaddress of the wallet: " + BrowserLinkAddress);
        Check(Str(r, "network") == "Regtest", "the reply says which network the address is for: " + r);

        await _app.ClickAsync("Wallet.Tab.Receive");
        string shortForm = BrowserLinkAddress[..10] + "…" + BrowserLinkAddress[^10..];
        await EventuallyAsync(
            () => _app.ReadTextsAsync("Receive.Addresses"),
            texts => texts.Contains("Browser") && !texts.Any(t => t.Contains(BrowserLinkLabel, StringComparison.Ordinal)) && texts.Contains(shortForm),
            Seconds(30),
            "the new address, labeled as the browser's, in the Receive list");
        await ShotAsync("browser-link-receive");
    }

    private async Task BrowserLinkPayAsync()
    {
        string uri = $"monero:{BrowserLinkAddress}?tx_amount=0.75&tx_description=E2E%20order";
        JsonElement r = await AskAsync($$"""{"v":1,"id":"pay1","type":"pay","uri":"{{uri}}","origin":"https://shop.example/checkout"}""");
        Check(Ok(r) && Str(r, "result") == "shown", "the payment request was not shown: " + r);
        await CheckRequestInSendAsync();
        await ShotAsync("browser-link-pay");
    }

    private async Task CheckRequestInSendAsync()
    {
        await EventuallyAsync(() => _app.ReadTextAsync("Send.Address"), a => a == BrowserLinkAddress, Seconds(20), "the request's address in the Send tab");
        string amount = await _app.ReadTextAsync("Send.Amount");
        Check(amount == "0.75", "the request's amount: " + amount);
        string note = await _app.ReadTextAsync("Send.PaymentRequest");
        string words = await _app.ReadTextAsync("Send.RequestWords");
        string says = await _app.ReadTextAsync("Send.RequestSays");
        Check(words.Contains("E2E order", StringComparison.Ordinal) && note.Contains("your browser (shop.example)", StringComparison.Ordinal)
              && says == "shop.example says:",
            $"the request says what it is and where it came from: {note} | {says} {words}");
    }

    /// <summary>Changes the amount of the request in the form, which makes the form the user's. The next request does not
    /// replace it but waits behind Open it, and opening it puts it in the form.</summary>
    private async Task BrowserLinkPayHeldAsync()
    {
        await _app.TypeAsync("Send.Amount", "0.5");
        string uri = $"monero:{BrowserLinkAddress}?tx_amount=0.75&tx_description=E2E%20order";
        JsonElement r = await AskAsync($$"""{"v":1,"id":"pay3","type":"pay","uri":"{{uri}}","origin":"https://shop.example/checkout"}""");
        Check(Ok(r) && Str(r, "result") == "held", "a request over the user's own form: " + r);
        string amount = await _app.ReadTextAsync("Send.Amount");
        Check(amount == "0.5", "the user's amount was replaced: " + amount);

        await _app.WaitForAsync("Shell.HeldRequest", Seconds(10), enabled: false);
        string held = await _app.ReadTextAsync("Shell.HeldRequestText");
        Check(held.Contains("your browser (shop.example)", StringComparison.Ordinal), "the held request says where it came from: " + held);
        await ShotAsync("browser-link-held");

        await _app.ClickAsync("Shell.OpenHeldRequest");
        await CheckRequestInSendAsync();
    }

    private async Task BrowserLinkPayWhileLockedAsync()
    {
        await LockAsync();
        string uri = $"monero:{BrowserLinkAddress}?tx_amount=0.75&tx_description=E2E%20order";
        JsonElement r = await AskAsync($$"""{"v":1,"id":"pay2","type":"pay","uri":"{{uri}}","origin":"https://shop.example"}""");
        Check(Ok(r) && Str(r, "result") == "after-unlock", "a request while locked: " + r);

        JsonElement locked = await AskAsync("""{"v":1,"id":"receive2","type":"receive"}""");
        Check(ErrorCode(locked) == "locked", "no address while locked: " + locked);

        await _app.WaitForAsync("Unlock.PendingRequest", Seconds(10), enabled: false);
        string note = await _app.ReadTextAsync("Unlock.PendingRequest");
        Check(note.Contains("payment request is waiting", StringComparison.Ordinal) && !note.Contains("shop.example", StringComparison.Ordinal)
              && !note.Contains("browser", StringComparison.Ordinal),
            "the unlock screen says a request waits, and nothing about it (anyone at the computer can read it): " + note);
        await ShotAsync("browser-link-waiting");

        await _app.TypeAsync("Unlock.Password", MainPassword);
        await _app.ClickAsync("Unlock.Submit");
        await CheckRequestInSendAsync();
        await EventuallyAsync(() => _app.ReadTextAsync("Wallet.SyncText"), s => s.StartsWith("Synced", StringComparison.Ordinal),
            Seconds(240), "sync after the unlock", nudge: RefreshAsync);
    }

    private async Task BrowserLinkRefusesAsync()
    {
        JsonElement sign = await AskAsync("""{"v":1,"id":"bad1","type":"sign","tx":"00"}""");
        Check(ErrorCode(sign) == "unknown-type", "an unknown request kind: " + sign);

        JsonElement version = await AskAsync("""{"v":2,"id":"bad2","type":"status"}""");
        Check(ErrorCode(version) == "unsupported-version", "another protocol version: " + version);

        JsonElement notALink = await AskAsync("""{"v":1,"id":"bad3","type":"pay","uri":"https://evil.example/pay"}""");
        Check(ErrorCode(notALink) == "bad-request", "a payment that is not a monero: link: " + notALink);
    }
}
