using Avalonia.Threading;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Browser;

namespace Xrypt.App.Browser;

/// <summary>
/// Answers the browser link and monero: links on the UI thread, based on what the shell shows. It
/// reveals as little as possible: whether the vault is locked, whether an unlocked wallet is ready, and a
/// new receive address on request. It never returns a balance, wallet name, history, key or seed, and a
/// payment request only opens in the Send tab, where the user reviews and confirms it.
/// </summary>
internal sealed class CompanionHandler
{
    private readonly MainWindowViewModel _shell;
    private readonly Action _bringToFront;

    // A person needs only a few requests a minute, so a program asking for more is refused. Each caller has its
    // own budget, so links (which any program on the computer can send) cannot use up a browser's, and one
    // browser cannot use up the other's.
    private readonly CallerRateLimit _receive = new(5, TimeSpan.FromMinutes(1));
    private readonly CallerRateLimit _pay = new(6, TimeSpan.FromMinutes(1));
    private readonly CallerRateLimit _show = new(10, TimeSpan.FromMinutes(1));
    private readonly CallerRateLimit _status = new(60, TimeSpan.FromMinutes(1));
    private readonly CallerRateLimit _pair = new(3, TimeSpan.FromMinutes(1));
    private readonly CallerRateLimit _copy = new(10, TimeSpan.FromMinutes(1));

    /// <summary>The shortest interval between two raises of the window, whoever asks.</summary>
    private static readonly TimeSpan FrontGap = TimeSpan.FromSeconds(2);

    /// <summary>The one reply to an extension not yet allowed, in every app state.</summary>
    internal const string PairingSentence = "Xrypt is asking whether to allow this extension. Open a wallet in Xrypt if none is open, allow it there, then try again.";

    private long _lastFront = long.MinValue / 2;
    private readonly Func<long> _now;

    /// <param name="now">Milliseconds on a steady clock for the interval between raises (Environment.TickCount64 by default; checks pass their own).</param>
    public CompanionHandler(MainWindowViewModel shell, Action bringToFront, Func<long>? now = null)
    {
        _shell = shell;
        _bringToFront = bringToFront;
        _now = now ?? (() => Environment.TickCount64);
    }

    public Task<byte[]> HandleAsync(CompanionRequest request) =>
        Dispatcher.UIThread.InvokeAsync(() => HandleOnUiThreadAsync(request));

    private async Task<byte[]> HandleOnUiThreadAsync(CompanionRequest r)
    {
        // Browsers are off by default and get answers only after the user connects them in Settings. A link
        // hand-off from a second launch can only open a payment request or the window (CompanionAccess).
        AppSettings settings = AppServices.Instance.Settings;
        switch (CompanionAccess.Decide(r, settings.ConnectedBrowsers, settings.AllowedExtensions, settings.RefusedExtensions))
        {
            case CompanionAccessDecision.NotConnected:
                return Fail(r.Id, CompanionErrors.NotConnected, r.Via == CompanionCaller.Link
                    ? "Xrypt does not answer that request from a link."
                    : "This browser is not connected to Xrypt. Connect it under Browser link in Xrypt's Settings, then try again.");

            case CompanionAccessDecision.Refused:
                return Fail(r.Id, CompanionErrors.NotConnected,
                    "Xrypt is set to refuse this extension. To be asked again, disconnect this browser in Xrypt's Settings and connect it again.");

            case CompanionAccessDecision.NeedsPairing:
                if (!_pair.TryTake(r.Via))
                {
                    return TooMany(r.Id); // a request loop neither raises the window nor restarts the hold on Allow
                }

                if (_shell.AskToPair(r.Via))
                {
                    BringToFront(); // raised only for a new question; repeats while it is shown raise nothing
                }

                // One fixed sentence whether or not the question could show (it needs an open wallet), so an extension
                // not yet allowed learns nothing about the app's state from the reply.
                return Fail(r.Id, CompanionErrors.Busy, PairingSentence);
        }

        switch (r.Type)
        {
            case CompanionRequestType.Status:
                return _status.TryTake(r.Via) ? Status(r.Id) : TooMany(r.Id);

            case CompanionRequestType.Show:
                if (!_show.TryTake(r.Via))
                {
                    return TooMany(r.Id);
                }

                BringToFront();
                return CompanionProtocol.Ok(r.Id);

            case CompanionRequestType.Pay:
                if (!_pay.TryTake(r.Via))
                {
                    return Fail(r.Id, CompanionErrors.TooMany, "Too many payment requests arrived within a minute. Wait a little, then try again.");
                }

                var payment = new OutsidePayment(r.Uri, r.Via, r.Origin);
                PaymentOffer offer = _shell.OfferPayment(payment);
                if (offer is PaymentOffer.Shown or PaymentOffer.AfterUnlock or PaymentOffer.Waiting or PaymentOffer.Held)
                {
                    BringToFront();
                }
                else if (offer is not PaymentOffer.NoVault)
                {
                    _shell.PaymentNotOpened(payment, offer); // the app shows it too, since a link click gets no other answer
                }

                // A link has no browser waiting, so it always gets the same reply and the app shows the rest (a
                // notice, the lock screen). A varying reply would let any program learn the app state (locked,
                // confirming, the kind of wallet open) just by sending a link.
                if (r.Via == CompanionCaller.Link)
                {
                    BringToFront();
                    return CompanionProtocol.Ok(r.Id);
                }

                return offer switch
                {
                    PaymentOffer.Shown => CompanionProtocol.Ok(r.Id, w => w.WriteString("result", "shown")),
                    PaymentOffer.AfterUnlock => CompanionProtocol.Ok(r.Id, w => w.WriteString("result", "after-unlock")),
                    PaymentOffer.Waiting => CompanionProtocol.Ok(r.Id, w => w.WriteString("result", "waiting")),
                    PaymentOffer.Held => CompanionProtocol.Ok(r.Id, w => w.WriteString("result", "held")),
                    // One refusal covers every case the app declines without giving a reason. A watch-only wallet
                    // looks the same as a payment under confirmation, because the status reply hides the wallet kind.
                    // A filled form or a payment to check never reaches here: Deliver holds those (result "held").
                    PaymentOffer.Confirming or PaymentOffer.WatchOnly or PaymentOffer.SecureWallet => Fail(r.Id, CompanionErrors.Busy, "Xrypt did not open the request. Check the app."),
                    _ => Fail(r.Id, CompanionErrors.NoVault, "Xrypt has no wallet yet. Set it up first."),
                };

            case CompanionRequestType.Copy:
                if (!_copy.TryTake(r.Via))
                {
                    return TooMany(r.Id);
                }

                return await _shell.CopyGivenAddressAsync(r.Via, r.Address) is { } refusal
                    ? CompanionProtocol.Fail(r.Id, refusal)
                    : CompanionProtocol.Ok(r.Id);

            default:
                if (!_receive.TryTake(r.Via))
                {
                    return Fail(r.Id, CompanionErrors.TooMany, "Too many new addresses were requested within a minute. Wait a little, then try again.");
                }

                CompanionAddress result = await _shell.AddressForCompanionAsync(r.Via, r.Label, r.Origin);
                if (result.Error?.Code == CompanionErrors.Busy)
                {
                    BringToFront(); // the request waits for the user in the app (Share address, or opening the wallet)
                }

                return result.Address is { } address
                    ? CompanionProtocol.Ok(r.Id, w =>
                    {
                        w.WriteString("address", address);
                        w.WriteString("network", result.Network);
                    })
                    : CompanionProtocol.Fail(r.Id, result.Error!);
        }
    }

    /// <summary>Raises the window, at most once every two seconds, so that a program asking in a loop cannot keep
    /// it jumping in front of everything.</summary>
    private void BringToFront()
    {
        long now = _now();
        if (now - _lastFront < (long)FrontGap.TotalMilliseconds)
        {
            return;
        }

        _lastFront = now;
        _bringToFront();
    }

    private byte[] Status(string id)
    {
        CompanionStatus s = _shell.StatusForCompanion();
        // The reply holds only what the popup acts on: the state (which buttons work) and, when unlocked,
        // whether the wallet is ready. The version, network and watch-only flag are left out, because a decoy
        // that differs from the real wallet in them could be told apart by any caller (RebuildReply drops them
        // as well). A new address still carries its network, after Share address.
        return CompanionProtocol.Ok(id, w =>
        {
            w.WriteString("app", "Xrypt");
            w.WriteString("state", s.State);
            if (s.State == "unlocked")
            {
                w.WriteBoolean("ready", s.Ready);
            }
        });
    }

    private static byte[] TooMany(string id) => Fail(id, CompanionErrors.TooMany, "Too many requests arrived within a minute. Wait a little, then try again.");

    private static byte[] Fail(string id, string code, string message) => CompanionProtocol.Fail(id, new CompanionError(code, message));
}

/// <summary>Keeps one <see cref="RateLimit"/> per caller (Chrome, Firefox, a link), created on its first request.</summary>
internal sealed class CallerRateLimit(int count, TimeSpan window)
{
    private readonly Dictionary<CompanionCaller, RateLimit> _perCaller = new();

    /// <param name="now">Milliseconds on the monotonic clock (tests pass their own).</param>
    public bool TryTake(CompanionCaller via, long? now = null)
    {
        if (!_perCaller.TryGetValue(via, out RateLimit? limit))
        {
            _perCaller[via] = limit = new RateLimit(count, window);
        }

        return limit.TryTake(now);
    }
}

/// <summary>Allows at most <c>count</c> takes per sliding <c>window</c> on the system's monotonic clock, so a
/// change to the computer's date or time neither widens nor narrows it.</summary>
internal sealed class RateLimit(int count, TimeSpan window)
{
    private readonly Queue<long> _taken = new();

    /// <param name="now">Milliseconds on the monotonic clock (tests pass their own).</param>
    public bool TryTake(long? now = null)
    {
        long t = now ?? Environment.TickCount64;
        while (_taken.Count > 0 && t - _taken.Peek() >= (long)window.TotalMilliseconds)
        {
            _taken.Dequeue();
        }

        if (_taken.Count >= count)
        {
            return false;
        }

        _taken.Enqueue(t);
        return true;
    }
}
