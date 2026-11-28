using System.Security.Cryptography;
using Xrypt.Engine.Logging;

namespace Xrypt.Engine.Pricing;

/// <summary>Holds the last valid rates from one service and the monotonic time they were taken.</summary>
public sealed record RateSnapshot(string ProviderId, IReadOnlyDictionary<string, decimal> Rates, long TakenAt);

/// <summary>
/// Keeps the XMR price shown in the wallet header, fetched roughly every five minutes. A fetch happens only when the
/// feature is on, a service and a currency are selected, and the caller reports an open wallet on screen;
/// <see cref="TickAsync"/> is driven by the wallet refresh loop, so a locked program makes no requests. Waits use the
/// monotonic clock with up to a quarter of random jitter either way, so an exact 300-second rhythm cannot link
/// sessions. A failed fetch keeps the last valid rates, and no rate is ever derived from another.
/// </summary>
public sealed class RateFeed : IDisposable
{
    /// <summary>The delay between regular fetches, in milliseconds.</summary>
    public const int IntervalMs = 300_000;

    /// <summary>The delay after a fetch that failed or could not be made, in milliseconds.</summary>
    public const int RetryMs = 60_000;

    /// <summary>The minimum time between two fetches in milliseconds, even when the selection changes in between (a new
    /// currency on a one-currency service, or a different service).</summary>
    public const int MinSpacingMs = 30_000;

    private readonly Func<bool> _enabled;
    private readonly Func<string> _provider;
    private readonly Func<string> _currency;
    private readonly Func<CancellationToken, Task<string?>> _route;
    private readonly RateFetcher _fetcher;
    private readonly Func<long> _clock;
    private readonly Func<int, int> _jitter;
    private readonly object _gate = new();
    private CancellationTokenSource _lifetime = new();
    private RateSnapshot? _latest;
    private long _nextFetchAt;
    private long? _lastFetchAt;
    private string? _lastFetchedChoice;
    private bool _isFetching;

    /// <param name="enabled">Reports whether the setting is on.</param>
    /// <param name="provider">Returns the selected service id.</param>
    /// <param name="currency">Returns the selected currency, or an empty string for XMR alone.</param>
    /// <param name="route">Returns the wallet's route to the public internet as a SOCKS "host:port", or null for a
    /// direct connection. It may throw while the route is not ready.</param>
    /// <param name="fetcher">Performs the single request.</param>
    /// <param name="clock">The monotonic clock (<see cref="SteadyClock.Now"/>).</param>
    /// <param name="jitter">Returns the random offset for a wait of the given length; tests replace it.</param>
    public RateFeed(Func<bool> enabled, Func<string> provider, Func<string> currency, Func<CancellationToken, Task<string?>> route,
        RateFetcher fetcher, Func<long>? clock = null, Func<int, int>? jitter = null)
    {
        _enabled = enabled;
        _provider = provider;
        _currency = currency;
        _route = route;
        _fetcher = fetcher;
        _clock = clock ?? SteadyClock.Now;
        _jitter = jitter ?? RandomOffset;
        _nextFetchAt = _clock();
    }

    /// <summary>Occurs when the rates change or are cleared, on the thread that changed them.</summary>
    public event Action? Changed;

    /// <summary>Gets the last valid rates, or null.</summary>
    public RateSnapshot? Latest
    {
        get { lock (_gate) { return _latest; } }
    }

    private volatile bool _lastFailed;

    /// <summary>Gets whether the most recent fetch failed. The next successful fetch clears it.</summary>
    public bool LastFailed
    {
        get => _lastFailed;
        private set => _lastFailed = value;
    }

    /// <summary>Gets whether a fetch is in progress, for the status line in Settings.</summary>
    public bool IsAsking
    {
        get { lock (_gate) { return _isFetching; } }
    }

    /// <summary>Gets the age of the last valid rates, or null when there are none.</summary>
    public TimeSpan? Age => Latest is { } snapshot ? AgeOf(snapshot) : null;

    /// <summary>Returns the age of <paramref name="snapshot"/>. A caller that reads the snapshot once and passes it here
    /// gets a figure and an age that belong to the same rates.</summary>
    public TimeSpan AgeOf(RateSnapshot snapshot) => SteadyClock.Elapsed(snapshot.TakenAt, _clock());

    /// <summary>Returns <paramref name="ms"/> shifted at random by up to a quarter in either direction.</summary>
    internal static int Jittered(int ms, Func<int, int>? offset = null) => ms - (ms / 4) + (offset ?? RandomOffset)((ms / 2) + 1);

    private string Selection() => _provider() + "/" + _currency();

    private static int RandomOffset(int bound) => RandomNumberGenerator.GetInt32(bound);

    /// <summary>Returns true when a fetch should happen now: the feature is on, a supported service and currency are
    /// selected, and the time has come. It makes no request itself.</summary>
    internal bool IsDue(bool eligible)
    {
        if (!eligible || !_enabled() || RateAdapters.Find(_provider()) is not { } adapter || !adapter.Supports(_currency()))
        {
            return false;
        }

        long now = _clock();
        long nextAt;
        long? lastAt;
        string? lastChoice;
        RateSnapshot? held;
        lock (_gate)
        {
            nextAt = _nextFetchAt;
            lastAt = _lastFetchAt;
            lastChoice = _lastFetchedChoice;
            held = _latest;
        }

        if (lastAt is { } fetchedAt && SteadyClock.Elapsed(fetchedAt, now).TotalMilliseconds < MinSpacingMs)
        {
            return false;
        }

        // A fetch is due on schedule, or early when the selection names a rate that is not held and was not just requested.
        bool isCovered = held is not null && held.ProviderId == adapter.Id && held.Rates.ContainsKey(_currency());
        return SteadyClock.IsDue(nextAt, now) || (!isCovered && Selection() != lastChoice);
    }

    /// <summary>Runs one step and fetches when a fetch is due. <paramref name="eligible"/> is true while a wallet is
    /// open, ready and visible. When the feature is off, the rates are cleared and nothing is requested.</summary>
    public async Task TickAsync(bool eligible, CancellationToken ct)
    {
        if (!_enabled() || RateAdapters.Find(_provider()) is null)
        {
            Drop();
            return;
        }

        RateSnapshot? held = Latest;
        if (held is not null && held.ProviderId != _provider())
        {
            Drop(); // rates from the previous service are never shown under the new one
        }

        if (!IsDue(eligible))
        {
            return;
        }

        // The selection is read once here; a change made after this point applies to the next step.
        string currency = _currency();
        if (RateAdapters.Find(_provider()) is not { } adapter || !adapter.Supports(currency))
        {
            return;
        }

        CancellationToken lifetime;
        lock (_gate)
        {
            if (_isFetching)
            {
                return;
            }

            _isFetching = true;
            lifetime = _lifetime.Token;
            _lastFetchAt = _clock();
            _lastFetchedChoice = adapter.Id + "/" + currency;
        }

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, lifetime);
        try
        {
            string? proxy;
            try
            {
                proxy = await _route(linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (linked.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                throw new RateException("No rate was requested because the route is not ready.");
            }

            IReadOnlyDictionary<string, decimal> rates = await _fetcher.FetchAsync(adapter, currency, proxy, linked.Token).ConfigureAwait(false);
            lock (_gate)
            {
                // The response is discarded if the program locked, the rates were cleared, the feature was turned off
                // or a different service was selected while the request ran.
                if (lifetime.IsCancellationRequested || !_enabled() || !string.Equals(_provider(), adapter.Id, StringComparison.Ordinal))
                {
                    return;
                }

                _latest = new RateSnapshot(adapter.Id, rates, _clock());
                _nextFetchAt = _clock() + SteadyClock.DelayTicks(Jittered(IntervalMs, _jitter));
            }

            LastFailed = false;
            Changed?.Invoke();
        }
        catch (OperationCanceledException) when (linked.IsCancellationRequested)
        {
            // the program locked or the wallet left the screen; nothing is kept and there is no immediate retry
        }
        catch (RateException)
        {
            Log.InfoOnce("rates-failed", "The price rate was not refreshed.");
            LastFailed = true;
            lock (_gate)
            {
                _nextFetchAt = _clock() + SteadyClock.DelayTicks(Jittered(RetryMs, _jitter));
            }

            Changed?.Invoke();
        }
        finally
        {
            lock (_gate)
            {
                _isFetching = false;
            }
        }
    }

    private void Drop()
    {
        bool hadState;
        lock (_gate)
        {
            hadState = _latest is not null || LastFailed;
            _latest = null;
            _lastFetchedChoice = null;
        }

        LastFailed = false;
        if (hadState)
        {
            Changed?.Invoke();
        }
    }

    /// <summary>Handles a program lock. A fetch in progress is canceled and every held rate is cleared, so the next
    /// unlock starts from nothing.</summary>
    public void Reset()
    {
        CancellationTokenSource previous;
        lock (_gate)
        {
            previous = _lifetime;
            _lifetime = new CancellationTokenSource();
            _nextFetchAt = _clock();
            _lastFetchAt = null;
            _lastFetchedChoice = null;
        }

        try { previous.Cancel(); } catch (ObjectDisposedException) { }
        previous.Dispose();
        Drop();
    }

    /// <summary>Signals that the inputs (on or off, service, currency) changed, so whatever displays the rates reads them again.</summary>
    public void Refresh() => Changed?.Invoke();

    public void Dispose()
    {
        lock (_gate)
        {
            try { _lifetime.Cancel(); } catch (ObjectDisposedException) { }
            _lifetime.Dispose();
        }
    }

    /// <summary>Installs rates as if they had just been fetched; used by tests and screen checks.</summary>
    internal void SeedForCheck(string providerId, IReadOnlyDictionary<string, decimal> rates, long? takenAt = null)
    {
        lock (_gate)
        {
            _latest = new RateSnapshot(providerId, rates, takenAt ?? _clock());
        }

        LastFailed = false;
        Changed?.Invoke();
    }
}
