namespace Xrypt.App.Tests;

/// <summary>A bus that is not there: records what the watch asks of it and lets a test raise the signals. Each part can
/// be made to fail, the way a missing bus or a missing logind would.</summary>
internal sealed class FakeLockBus : ILockBus
{
    private readonly object _gate = new();
    private readonly List<string> _calls = [];

    public bool SystemBusWorks = true, SessionBusWorks = true, InhibitWorks = true, SleepWatchWorks = true, LockWatchWorks = true;
    public string? SessionPath = "/org/freedesktop/login1/session/_31";
    public readonly HashSet<string> BrokenScreenSavers = [];

    private Action? _onLock;
    private Action<bool>? _onSleep;
    private readonly Dictionary<string, Action<bool>> _savers = [];
    private int _held;

    /// <summary>Gets what was asked, in order (for example "take", "release").</summary>
    public string[] Calls
    {
        get
        {
            lock (_gate)
            {
                return [.. _calls];
            }
        }
    }

    /// <summary>Gets how many delay locks are held now.</summary>
    public int Held => Volatile.Read(ref _held);

    public bool Disposed { get; private set; }

    public void Record(string call)
    {
        lock (_gate)
        {
            _calls.Add(call);
        }
    }

    public Task ConnectSystemAsync() => SystemBusWorks ? Done("system") : throw new InvalidOperationException("no system bus");

    public Task ConnectSessionAsync() => SessionBusWorks ? Done("session") : throw new InvalidOperationException("no session bus");

    public Task<string?> FindSessionAsync() => Task.FromResult(SessionPath);

    public Task<IDisposable> WatchSessionLockAsync(string sessionPath, Action onLock)
    {
        if (!LockWatchWorks)
        {
            throw new InvalidOperationException("no logind");
        }

        Record("watch-lock " + sessionPath);
        _onLock = onLock;
        return Task.FromResult<IDisposable>(new Release(this, "unwatch-lock", countsAsHeld: false));
    }

    public Task<IDisposable> WatchSleepAsync(Action<bool> onPrepareForSleep)
    {
        if (!SleepWatchWorks)
        {
            throw new InvalidOperationException("no logind");
        }

        Record("watch-sleep");
        _onSleep = onPrepareForSleep;
        return Task.FromResult<IDisposable>(new Release(this, "unwatch-sleep", countsAsHeld: false));
    }

    public Task<IDisposable> TakeSleepDelayAsync()
    {
        if (!InhibitWorks)
        {
            throw new InvalidOperationException("inhibit refused");
        }

        Record("take");
        Interlocked.Increment(ref _held);
        return Task.FromResult<IDisposable>(new Release(this, "release", countsAsHeld: true));
    }

    public Task<IDisposable> WatchScreenSaverAsync(string interfaceName, Action<bool> onActiveChanged)
    {
        if (BrokenScreenSavers.Contains(interfaceName))
        {
            throw new InvalidOperationException("no " + interfaceName);
        }

        Record("watch-saver " + interfaceName);
        _savers[interfaceName] = onActiveChanged;
        return Task.FromResult<IDisposable>(new Release(this, "unwatch-saver", countsAsHeld: false));
    }

    public void Dispose() => Disposed = true;

    /// <summary>Raises <c>Lock</c> of the session.</summary>
    public void RaiseLock() => _onLock!();

    /// <summary>Raises <c>PrepareForSleep</c> with <paramref name="sleeping"/>.</summary>
    public void RaisePrepareForSleep(bool sleeping) => _onSleep!(sleeping);

    /// <summary>Raises <c>ActiveChanged</c> of a screen saver interface.</summary>
    public void RaiseActiveChanged(string interfaceName, bool active) => _savers[interfaceName](active);

    private Task Done(string what)
    {
        Record("connect-" + what);
        return Task.CompletedTask;
    }

    private sealed class Release(FakeLockBus bus, string name, bool countsAsHeld) : IDisposable
    {
        private int _done;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _done, 1) == 0)
            {
                bus.Record(name);
                if (countsAsHeld)
                {
                    Interlocked.Decrement(ref bus._held);
                }
            }
        }
    }
}
