using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;

namespace Xrypt.Engine.Vault;

/// <summary>Selects how long wrong passwords delay the next try (see <see cref="AttemptLimiter.Delay"/>).</summary>
public enum Slowdown
{
    Off,
    Standard,
    Strict,
}

/// <summary>Describes the result of a failed attempt: another try, or destruction of the vault when auto-destroy
/// is on and the count has been reached.</summary>
public enum FailOutcome
{
    Wrong,
    DestroyDue,
}

/// <summary>Describes the answer of <see cref="AttemptLimiter.Begin"/>.</summary>
public enum GuardKind
{
    /// <summary>The attempt came too soon after the last wrong password, so nothing was checked or counted.</summary>
    Wait,

    /// <summary>The same password was already refused by this session guard and is refused again at once without
    /// counting. The guard of the lock screen never answers this (see <see cref="AttemptLimiter.Begin"/>).</summary>
    KnownWrong,

    /// <summary>The attempt was counted and written; the caller checks the password and reports through the attempt.</summary>
    Proceed,
}

public sealed record GuardResult(GuardKind Kind, TimeSpan Wait, UnlockAttempt? Attempt);

/// <summary>Describes a change that lowers protection and waits until <paramref name="EffectiveUtc"/> (see
/// <see cref="AttemptLimiter.Configure"/>), with the slowdown and auto-destroy count it will set.</summary>
public sealed record PendingWeakening(Slowdown Slowdown, int DestroyAfter, DateTimeOffset EffectiveUtc);

/// <summary>Describes the answer of a guarded password check (<see cref="AttemptLimiter.Check"/>).</summary>
public enum CheckVerdict
{
    Right,
    Wrong,
    Waiting,
    DestroyDue,
}

/// <param name="Wait">For <see cref="CheckVerdict.Waiting"/>, the wait that caused the refusal; for
/// <see cref="CheckVerdict.Wrong"/>, the wait before the next try, which is zero while tries are free.</param>
public readonly record struct PasswordCheck(CheckVerdict Verdict, TimeSpan Wait)
{
    public bool IsRight => Verdict == CheckVerdict.Right;
}

/// <summary>
/// Counts wrong passwords entered in the app, slows further tries down and, when the user enables it, destroys
/// the vault after a set number. The count is stored in <c>attempts.json</c> next to the settings and is raised
/// and written before the password is checked, so a process killed during the check has still used the try. A
/// correct password does not reset the count, since a decoy password would otherwise clear it; instead one wrong
/// password is forgotten per <see cref="DecayStep"/>. Lowering protection takes effect only after
/// <see cref="WeakeningDelay"/>. Every attempt, decoy or real, writes the file twice in the same order (in
/// <see cref="Begin"/> and at the outcome). The limiter protects the password prompt, not the file: a copied vault
/// can be guessed elsewhere, and anyone with access to the folder can edit the count. Nothing here is logged.
/// There is one instance per state file, and every member can be called from any thread.
/// </summary>
public sealed class AttemptLimiter
{
    // Keep progress local to this check, including callbacks that switch threads. Never retain the password,
    // the guard or the attempt in a captured execution context.
    private sealed class VerificationProgress
    {
        internal bool Started;
        internal bool Verified;
    }

    private static readonly AsyncLocal<VerificationProgress?> CurrentVerification = new();

    internal static void BeginningDerivation()
    {
        if (CurrentVerification.Value is { } state)
        {
            state.Started = true;
        }
    }

    internal static void VerifiedSlot()
    {
        if (CurrentVerification.Value is { } state)
        {
            state.Verified = true;
        }
    }

    private void FinishInterrupted(UnlockAttempt attempt, VerificationProgress progress, Exception error)
    {
        // A session guard also cancels in-flight changes when the profile locks or its key changes.
        if (_parent is not null || progress.Verified ||
            (!progress.Started && error is IOException or UnauthorizedAccessException or InvalidDataException))
        {
            attempt.Abandoned();
        }
        else
        {
            attempt.Failed();
        }
    }

    /// <summary>The maximum number of refused-password digests kept; the oldest is dropped first.</summary>
    internal const int RefusedCap = 64;

    /// <summary>The message of the <see cref="IOException"/> thrown whenever writing the count fails, whatever the cause.</summary>
    public const string CannotSave = "The wrong-password count could not be saved.";

    /// <summary>The number of tries for a write that has to succeed.</summary>
    internal const int WriteAttempts = 3;

    private const int MaxStateBytes = 4096;

    /// <summary>The interval after which one wrong password is forgotten, counted from the end of the wait the last
    /// one caused.</summary>
    public static readonly TimeSpan DecayStep = TimeSpan.FromMinutes(10);

    /// <summary>The delay before a change that lowers protection takes effect.</summary>
    public static readonly TimeSpan WeakeningDelay = TimeSpan.FromHours(24);

    internal static readonly TimeSpan WriteRetryPause = TimeSpan.FromMilliseconds(75);

    private readonly Lock _sync = new();
    private readonly string? _statePath;
    private readonly AttemptLimiter? _parent;
    private readonly TimeProvider _clock;

    /// <summary>The key for refused-password digests, which only a session guard keeps. It is random per guard and
    /// never written. The guard of the lock screen has none: a digest beside its key is a verifier for the typed
    /// password at the cost of one HMAC, and the lock screen is the state in which memory holds no other secret.</summary>
    private readonly byte[]? _digestKey;
    private readonly List<byte[]> _refusedDigests = [];

    private int _failures;

    /// <summary>The part of <see cref="_failures"/> that auto-destroy compares with its number: the wrong passwords since it
    /// was turned on, fewer when the number was lowered since (see <see cref="Configure"/>). It fades with the count.</summary>
    private int _destroyFailures;
    private DateTimeOffset? _lastFailureUtc;
    private Slowdown _slowdown = Slowdown.Standard;
    private int _destroyAfter;
    private bool _destroyPending;
    private PendingWeakening? _pending;
    private long _pendingStart;
    private TimeSpan _pendingMinimum;

    /// <summary>True after a quiet write failed. The file then lags behind memory, and the next guard call writes it again.</summary>
    private bool _isUnsaved;

    /// <summary>True while attempts.json exists but could not be read (another program holds it, a read error, changed
    /// access rights). Memory then holds defaults that say nothing about the file, so nothing is checked and nothing
    /// is written over the file until it reads again; each guard call tries.</summary>
    private bool _isUnreadable;

    /// <summary>True when attempts.json, unreadable at start, read later with an unfinished destroy in it. The app
    /// completes such a destroy at start, so until the next start nothing is checked.</summary>
    private bool _isDestroyFoundLate;

    /// <summary>Bumped by a destroy, so that an attempt begun before it no longer undoes anything.</summary>
    private long _generation;

    /// <summary>Bumped by every count and failure, so that an attempt taken back with nothing after it restores the
    /// count exactly.</summary>
    private long _sequence;

    /// <summary>The attempts begun and not yet reported, oldest first. An attempt taken back while a younger one is open
    /// removes its count from that one's snapshot as well, or the younger one, restoring its snapshot exactly, would put
    /// the count back.</summary>
    private readonly List<UnlockAttempt> _open = [];

    /// <param name="statePath">The path of <c>attempts.json</c> in the app's data folder.</param>
    /// <param name="clock">The wall clock on which waits are measured, replaced by a fake one in tests.</param>
    public AttemptLimiter(string statePath, TimeProvider? clock = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(statePath);
        _statePath = statePath;
        _clock = clock ?? TimeProvider.System;
        Load();
    }

    /// <summary>Creates an in-memory guard for passwords asked again while a profile is open. It uses the parent's
    /// slowdown and its own count, which disappears with it, and it never destroys, because an open session holds
    /// the key and destroying the file underneath it would be wrong.</summary>
    private AttemptLimiter(AttemptLimiter parent)
    {
        _parent = parent;
        _clock = parent._clock;
        _digestKey = RandomNumberGenerator.GetBytes(32);
    }

    /// <summary>Test hook called with the file text each time the file is written.</summary>
    internal Action<string>? WrittenForTesting { get; set; }

    /// <summary>Test hook called with the try number, starting at 1, before each attempt to write the file.</summary>
    internal Action<int>? BeforeWriteForTesting { get; set; }

    public Slowdown Slowdown
    {
        get
        {
            if (_parent is not null)
            {
                return _parent.Slowdown;
            }

            lock (_sync)
            {
                ApplyDueLocked(_clock.GetUtcNow());
                return _slowdown;
            }
        }
    }

    /// <summary>Gets 0 when auto-destroy is off, otherwise the number of wrong passwords (5 to 100), counted from the moment it
    /// was set, after which the vault is destroyed.</summary>
    public int DestroyAfter
    {
        get
        {
            lock (_sync)
            {
                ApplyDueLocked(_clock.GetUtcNow());
                return _destroyAfter;
            }
        }
    }

    /// <summary>Gets whether a destroy started and did not finish because the program stopped.</summary>
    public bool DestroyPending
    {
        get
        {
            lock (_sync)
            {
                return _destroyPending;
            }
        }
    }

    /// <summary>Gets the counted wrong passwords, minus one per <see cref="DecayStep"/> since the last.</summary>
    public int Failures
    {
        get
        {
            lock (_sync)
            {
                return EffectiveFailuresLocked(_clock.GetUtcNow());
            }
        }
    }

    /// <summary>Gets the waiting change that lowers protection, or null.</summary>
    public PendingWeakening? Pending
    {
        get
        {
            lock (_sync)
            {
                ApplyDueLocked(_clock.GetUtcNow());
                return _pending;
            }
        }
    }

    /// <summary>Returns the wait after <paramref name="failures"/> wrong passwords. Standard allows 3 free tries,
    /// then waits 5 s doubling up to 640 s, then 15 min each. Strict allows 2 free tries, then waits 30 s doubling
    /// up to an hour. Off never waits.</summary>
    public static TimeSpan Delay(Slowdown slowdown, int failures)
    {
        switch (slowdown)
        {
            case Slowdown.Standard when failures >= FreeTries(Slowdown.Standard):
                int step = failures - FreeTries(Slowdown.Standard);
                return step <= 7 ? TimeSpan.FromSeconds(5L << step) : TimeSpan.FromMinutes(15);
            case Slowdown.Strict when failures >= FreeTries(Slowdown.Strict):
                int strictStep = failures - FreeTries(Slowdown.Strict);
                return strictStep < 7 ? TimeSpan.FromSeconds(30L << strictStep) : TimeSpan.FromHours(1);
            default:
                return TimeSpan.Zero;
        }
    }

    /// <summary>Returns the number of wrong passwords allowed before the first wait.</summary>
    public static int FreeTries(Slowdown slowdown) => slowdown switch
    {
        Slowdown.Standard => 3,
        Slowdown.Strict => 2,
        _ => int.MaxValue,
    };

    /// <summary>Creates a guard for the password checks of an open session (showing a seed, confirming a change,
    /// the current password in a password change). It is dropped at lock.</summary>
    public AttemptLimiter CreateSessionGuard() => new(this);

    /// <summary>
    /// Sets the wanted values. Raising protection (a stricter slowdown, auto-destroy on, a lower count) applies at
    /// once and cancels any waiting change. Lowering it (a milder slowdown, auto-destroy off, a higher count) waits
    /// <see cref="WeakeningDelay"/> as <see cref="Pending"/>. A value equal to the one in force asks for no change.
    ///
    /// Wrong passwords from before auto-destroy was turned on slow tries down as they did, but do not count toward it, or the
    /// next typo could destroy the vault. A lower count leaves as many tries as it says, and never more than were left
    /// before: whoever holds the duress password could otherwise buy new guesses by lowering it again and again.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="destroyAfter"/> is neither 0 nor 5 to 100, or the slowdown is unknown.</exception>
    /// <exception cref="InvalidOperationException">The instance is a session guard, which has no settings of its own.</exception>
    /// <exception cref="IOException">The file could not be written, and nothing changed.</exception>
    public void Configure(Slowdown slowdown, int destroyAfter)
    {
        if (!Enum.IsDefined(slowdown))
        {
            throw new ArgumentOutOfRangeException(nameof(slowdown));
        }

        if (!IsValidDestroyAfter(destroyAfter))
        {
            throw new ArgumentOutOfRangeException(nameof(destroyAfter), "Use 0 to turn it off, or a number from 5 to 100.");
        }

        if (_parent is not null)
        {
            throw new InvalidOperationException("A session guard uses the settings of the app and has none of its own.");
        }

        lock (_sync)
        {
            _ = RefreshIfUnreadableLocked(); // a file still unreadable makes the write below refuse
            DateTimeOffset now = _clock.GetUtcNow();
            ApplyDueLocked(now);
            var before = (_slowdown, _destroyAfter, _destroyFailures, _pending);
            bool isSlowdownRaised = slowdown > _slowdown;
            bool isSlowdownLowered = slowdown < _slowdown;
            bool isDestroyRaised = destroyAfter > 0 && (_destroyAfter == 0 || destroyAfter < _destroyAfter);
            bool isDestroyLowered = _destroyAfter > 0 && (destroyAfter == 0 || destroyAfter > _destroyAfter);
            if (isSlowdownRaised)
            {
                _slowdown = slowdown;
            }

            if (isDestroyRaised)
            {
                RaiseDestroyLocked(destroyAfter);
            }

            PendingWeakening? next = null;
            if (isSlowdownLowered || isDestroyLowered)
            {
                Slowdown s = isSlowdownLowered ? slowdown : _slowdown;
                int n = isDestroyLowered ? destroyAfter : _destroyAfter;
                DateTimeOffset at = !isSlowdownRaised && !isDestroyRaised && _pending is { } p && p.Slowdown == s && p.DestroyAfter == n
                    ? p.EffectiveUtc // the same change requested again keeps its time
                    : now + WeakeningDelay;
                next = new PendingWeakening(s, n, at);
            }

            _pending = next;
            try
            {
                Persist();
                if (next is not null && next != before._pending)
                {
                    _pendingStart = _clock.GetTimestamp();
                    _pendingMinimum = WeakeningDelay;
                }
            }
            catch
            {
                (_slowdown, _destroyAfter, _destroyFailures, _pending) = before;
                throw;
            }

            if (isDestroyRaised && _open.Count > 0)
            {
                // The count toward the destroy no longer holds these tries one by one. Taken back, each leaves it as it is.
                _sequence++;
                foreach (UnlockAttempt attempt in _open)
                {
                    attempt.CountsTowardDestroy = false;
                }
            }
        }
    }

    /// <summary>Turns auto-destroy on, or lowers its count, without a try more or less than <see cref="Configure"/> says.</summary>
    private void RaiseDestroyLocked(int destroyAfter)
    {
        _destroyFailures = _destroyAfter == 0 ? 0 : Math.Max(0, _destroyFailures - (_destroyAfter - destroyAfter));
        _destroyAfter = destroyAfter;
    }

    /// <summary>Cancels the waiting change, leaving protection as it is.</summary>
    /// <exception cref="InvalidOperationException">The instance is a session guard.</exception>
    /// <exception cref="IOException">The file could not be written, and nothing changed.</exception>
    public void CancelPending()
    {
        if (_parent is not null)
        {
            throw new InvalidOperationException("A session guard uses the settings of the app and has none of its own.");
        }

        lock (_sync)
        {
            ApplyDueLocked(_clock.GetUtcNow());
            if (_pending is not { } before)
            {
                return;
            }

            _pending = null;
            try
            {
                Persist();
            }
            catch
            {
                _pending = before;
                throw;
            }
        }
    }

    /// <summary>Applies the values at once and drops any waiting change, for the screen checks, which run on the
    /// wall clock.</summary>
    internal void ConfigureNowForTesting(Slowdown slowdown, int destroyAfter)
    {
        lock (_sync)
        {
            if (destroyAfter > 0 && (_destroyAfter == 0 || destroyAfter < _destroyAfter))
            {
                RaiseDestroyLocked(destroyAfter);
            }

            (_slowdown, _destroyAfter, _pending) = (slowdown, destroyAfter, null);
            Persist();
        }
    }

    /// <summary>Returns the time until a password may be tried again, or zero when it may be tried now.</summary>
    public TimeSpan WaitRemaining()
    {
        lock (_sync)
        {
            _ = RefreshIfUnreadableLocked();
            RetryUnsavedLocked();
            return WaitLocked(_clock.GetUtcNow());
        }
    }

    /// <summary>Returns how many wrong passwords may still be entered before the last one destroys the vault (at
    /// least 1), or null while auto-destroy is off.</summary>
    public int? TriesLeft()
    {
        lock (_sync)
        {
            DateTimeOffset now = _clock.GetUtcNow();
            ApplyDueLocked(now);
            return _destroyAfter == 0 ? null : Math.Max(1, _destroyAfter - FadedLocked(_destroyFailures, now));
        }
    }

    /// <summary>
    /// Starts an attempt with <paramref name="password"/>. While a wait is running, or for a password this session
    /// guard already refused, nothing is counted and the password is not to be checked. Otherwise the count is raised
    /// and written first, after which the caller checks the password and reports through
    /// <see cref="GuardResult.Attempt"/>. The guard of the lock screen keeps nothing of a refused password, so the
    /// same wrong password typed there again counts again.
    /// </summary>
    /// <exception cref="IOException">The count could not be written (<see cref="CannotSave"/>). The password is then
    /// not to be checked, so the guard fails closed.</exception>
    public GuardResult Begin(PinnedSecret password)
    {
        ArgumentNullException.ThrowIfNull(password);
        lock (_sync)
        {
            if (RefreshIfUnreadableLocked())
            {
                throw new IOException(CannotSave); // the count on disk is unknown, so the guard fails closed
            }
        }

        // The digest is taken over the bytes a check tries first (the password as typed, when that differs from its
        // composed form), so two typings that test different keys never share a digest.
        byte[]? digest = _digestKey is null ? null : HMACSHA256.HashData(_digestKey, (password.AsTyped ?? password).Span);
        lock (_sync)
        {
            DateTimeOffset now = _clock.GetUtcNow();
            TimeSpan wait = WaitLocked(now);
            if (wait > TimeSpan.Zero)
            {
                ZeroDigest(digest);
                return new GuardResult(GuardKind.Wait, wait, null);
            }

            if (digest is not null && _refusedDigests.Exists(d => CryptographicOperations.FixedTimeEquals(d, digest)))
            {
                ZeroDigest(digest);
                return new GuardResult(GuardKind.KnownWrong, TimeSpan.Zero, null);
            }

            (int previousFailures, int previousDestroyFailures, DateTimeOffset? previous) = (_failures, _destroyFailures, _lastFailureUtc);
            (_failures, _destroyFailures) = (EffectiveFailuresLocked(now) + 1, FadedLocked(_destroyFailures, now) + 1); // the decay so far is written together with the new count
            _lastFailureUtc = now;
            _sequence++;
            try
            {
                Persist();
            }
            catch
            {
                (_failures, _destroyFailures, _lastFailureUtc) = (previousFailures, previousDestroyFailures, previous);
                _sequence--;
                ZeroDigest(digest);
                throw;
            }

            var attempt = new UnlockAttempt(this, digest, previousFailures, previousDestroyFailures, previous, _sequence, _generation);
            _open.Add(attempt);
            return new GuardResult(GuardKind.Proceed, TimeSpan.Zero, attempt);
        }
    }

    /// <summary>
    /// Runs a complete attempt around <paramref name="verify"/>, which returns true for the right password. A wait
    /// or a repeated password is refused without calling it. Unreadable or damaged files detected before
    /// derivation do not count. A failure after verification also cannot make a correct password wrong.
    /// </summary>
    public PasswordCheck Check(PinnedSecret password, Func<PinnedSecret, bool> verify)
    {
        ArgumentNullException.ThrowIfNull(verify);
        GuardResult begun = Begin(password);
        if (begun.Attempt is not { } attempt)
        {
            return RefusedCheck(begun);
        }

        var progress = new VerificationProgress();
        VerificationProgress? previous = CurrentVerification.Value;
        CurrentVerification.Value = progress;
        bool isRight;
        try
        {
            isRight = verify(password);
        }
        catch (Exception ex)
        {
            FinishInterrupted(attempt, progress, ex);
            throw;
        }
        finally
        {
            CurrentVerification.Value = previous;
        }

        return Conclude(attempt, isRight);
    }

    /// <summary>Works like <see cref="Check"/> for a check that runs asynchronously.</summary>
    public async Task<PasswordCheck> CheckAsync(PinnedSecret password, Func<PinnedSecret, Task<bool>> verify)
    {
        ArgumentNullException.ThrowIfNull(verify);
        GuardResult begun = Begin(password);
        if (begun.Attempt is not { } attempt)
        {
            return RefusedCheck(begun);
        }

        var progress = new VerificationProgress();
        VerificationProgress? previous = CurrentVerification.Value;
        CurrentVerification.Value = progress;
        bool isRight;
        try
        {
            isRight = await verify(password).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            FinishInterrupted(attempt, progress, ex);
            throw;
        }
        finally
        {
            CurrentVerification.Value = previous;
        }

        return Conclude(attempt, isRight);
    }

    /// <summary>Records that a destroy has started, before anything is removed, so that a later start completes it.</summary>
    /// <exception cref="IOException">The file could not be written.</exception>
    public void MarkDestroyPending()
    {
        RejectSessionGuard();
        lock (_sync)
        {
            bool before = _destroyPending;
            _destroyPending = true;
            try
            {
                Persist();
            }
            catch
            {
                _destroyPending = before;
                throw;
            }
        }
    }

    /// <summary>Records that the destroy finished. The count starts over, auto-destroy is turned off because a new
    /// vault does not inherit it, and any waiting change is dropped.</summary>
    /// <exception cref="IOException">The file could not be written.</exception>
    public void CompleteDestroy()
    {
        RejectSessionGuard();
        lock (_sync)
        {
            _failures = _destroyFailures = 0;
            _lastFailureUtc = null;
            _destroyAfter = 0;
            _destroyPending = false;
            _pending = null;
            _generation++;
            _open.Clear(); // an attempt begun before has nothing left to take back
            ClearRefusedLocked();
            Persist();
        }
    }

    /// <summary>Forgets the passwords a session guard refused, because the vault was restored or changed or the app
    /// locked, and a password that was wrong before may be right now. The digests are zeroed, so a session guard
    /// is told this at lock as well. On the guard of the lock screen, which keeps none, it only retries a write
    /// that failed.</summary>
    public void ForgetRefused()
    {
        lock (_sync)
        {
            ClearRefusedLocked();
            RetryUnsavedLocked();
        }
    }

    /// <summary>Records that a new vault was created where there was none. Wrong passwords entered for the earlier
    /// vault no longer count and the refused ones are forgotten. The settings stay as chosen, auto-destroy included
    /// when the earlier vault was removed by hand, and so does a waiting change. A failed write is kept in memory and
    /// repeated at the next guard call.</summary>
    public void VaultCreated()
    {
        RejectSessionGuard();
        lock (_sync)
        {
            _failures = _destroyFailures = 0;
            _lastFailureUtc = null;
            _generation++; // an attempt still open from before has nothing left to take back
            _open.Clear();
            ClearRefusedLocked();
            PersistQuietly();
        }
    }

    /// <summary>Handles a right password. Its own try is taken back, so it neither counts nor starts a wait, and the
    /// refused passwords are forgotten. Wrong passwords counted before it stay.</summary>
    internal void Succeeded(UnlockAttempt attempt)
    {
        lock (_sync)
        {
            TakeBackLocked(attempt);
            ClearRefusedLocked();
            PersistQuietly();
        }
    }

    internal FailOutcome Failed(UnlockAttempt attempt, byte[]? digest)
    {
        lock (_sync)
        {
            _open.Remove(attempt); // it stays counted, so the snapshots of younger attempts stay as they are
            _lastFailureUtc = _clock.GetUtcNow();
            _sequence++;
            if (digest is not null)
            {
                if (_refusedDigests.Count >= RefusedCap)
                {
                    CryptographicOperations.ZeroMemory(_refusedDigests[0]);
                    _refusedDigests.RemoveAt(0);
                }

                _refusedDigests.Add((byte[])digest.Clone());
            }

            ApplyDueLocked(_clock.GetUtcNow());
            PersistQuietly();
            return _parent is null && _destroyAfter > 0 && _destroyFailures >= _destroyAfter ? FailOutcome.DestroyDue : FailOutcome.Wrong;
        }
    }

    internal void Abandoned(UnlockAttempt attempt)
    {
        lock (_sync)
        {
            TakeBackLocked(attempt);
            PersistQuietly();
        }
    }

    private static bool IsValidDestroyAfter(int value) => value == 0 || value is >= 5 and <= 100;

    private static void ZeroDigest(byte[]? digest)
    {
        if (digest is not null)
        {
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    private PasswordCheck RefusedCheck(GuardResult begun) => begun.Kind == GuardKind.Wait
        ? new PasswordCheck(CheckVerdict.Waiting, begun.Wait)
        : new PasswordCheck(CheckVerdict.Wrong, WaitRemaining());

    private PasswordCheck Conclude(UnlockAttempt attempt, bool isRight)
    {
        if (isRight)
        {
            attempt.Succeeded();
            return new PasswordCheck(CheckVerdict.Right, TimeSpan.Zero);
        }

        return attempt.Failed() == FailOutcome.DestroyDue
            ? new PasswordCheck(CheckVerdict.DestroyDue, TimeSpan.Zero)
            : new PasswordCheck(CheckVerdict.Wrong, WaitRemaining());
    }

    private void RejectSessionGuard()
    {
        if (_parent is not null)
        {
            throw new InvalidOperationException("A session guard cannot destroy the vault.");
        }
    }

    private TimeSpan WaitLocked(DateTimeOffset now)
    {
        ApplyDueLocked(now);
        if (_failures == 0 || _lastFailureUtc is not { } last)
        {
            return TimeSpan.Zero;
        }

        TimeSpan delay = Delay(_parent?.Slowdown ?? _slowdown, _failures);
        if (delay <= TimeSpan.Zero)
        {
            return TimeSpan.Zero;
        }

        if (now < last)
        {
            // The clock was set back, so the wait restarts from now instead of running from a time still ahead.
            _lastFailureUtc = now;
            PersistQuietly();
            return delay;
        }

        TimeSpan left = last + delay - now;
        return left > TimeSpan.Zero ? left : TimeSpan.Zero;
    }

    /// <summary>Returns the current count, which is the value written at the last failure minus one per
    /// <see cref="DecayStep"/> since the wait it caused ended, and unchanged while the clock reads earlier than that.
    /// The decay starts at the end of the wait rather than at the failure. Counting from the failure would let a
    /// guesser who sits out every wait lose as many failures as the longer waits last, settle below a destroy count
    /// of 10 or more, and so never trigger it.</summary>
    private int EffectiveFailuresLocked(DateTimeOffset now) => FadedLocked(_failures, now);

    /// <summary>Returns <paramref name="count"/>, a count written at the last failure, less what has been forgotten since (see
    /// <see cref="EffectiveFailuresLocked"/>).</summary>
    private int FadedLocked(int count, DateTimeOffset now)
    {
        if (count == 0 || _lastFailureUtc is not { } last)
        {
            return count;
        }

        DateTimeOffset decayStart = last + Delay(_parent?.Slowdown ?? _slowdown, _failures);
        if (now <= decayStart)
        {
            return count;
        }

        long steps = (now - decayStart).Ticks / DecayStep.Ticks;
        return steps >= count ? 0 : count - (int)steps;
    }

    /// <summary>Applies a waiting change whose time has come and writes it quietly; memory holds it for this run.</summary>
    private void ApplyDueLocked(DateTimeOffset now)
    {
        if (_pending is { } p && now >= p.EffectiveUtc && _clock.GetElapsedTime(_pendingStart) >= _pendingMinimum)
        {
            (_slowdown, _destroyAfter, _pending) = (p.Slowdown, p.DestroyAfter, null);
            PersistQuietly();
        }
    }

    /// <summary>Reads attempts.json again when it could not be read before. Returns true while it still cannot, or
    /// when it turned out to hold an unfinished destroy.</summary>
    private bool RefreshIfUnreadableLocked()
    {
        if (_isUnreadable)
        {
            Load();
            _isDestroyFoundLate = !_isUnreadable && _destroyPending;
        }

        return _isUnreadable || _isDestroyFoundLate;
    }

    private void RetryUnsavedLocked()
    {
        if (_isUnsaved)
        {
            PersistQuietly();
        }
    }

    private void ClearRefusedLocked()
    {
        foreach (byte[] d in _refusedDigests)
        {
            CryptographicOperations.ZeroMemory(d);
        }

        _refusedDigests.Clear();
    }

    /// <summary>Undoes what <see cref="Begin"/> counted for <paramref name="attempt"/>. The count and time return to
    /// their earlier values when nothing came after the attempt, and otherwise the count drops by one, in the
    /// snapshots of the attempts begun after it and still open as well.</summary>
    private void TakeBackLocked(UnlockAttempt attempt)
    {
        _open.Remove(attempt);
        if (attempt.Generation != _generation)
        {
            return; // a destroy happened in between, so this attempt has nothing to take back
        }

        if (_sequence == attempt.Sequence)
        {
            (_failures, _destroyFailures, _lastFailureUtc) = (attempt.PreviousFailures, attempt.PreviousDestroyFailures, attempt.PreviousFailureUtc);
            _sequence--; // restores the earlier sequence, so an older attempt still open can be undone exactly as well
        }
        else if (_failures > 0)
        {
            _failures--;
            if (attempt.CountsTowardDestroy && _destroyFailures > 0)
            {
                _destroyFailures--;
            }

            // A younger attempt took its snapshot with this one counted. Restored as it is, it would count this one
            // again, so the count of this one leaves it too.
            foreach (UnlockAttempt younger in _open)
            {
                if (younger.Generation == _generation && younger.Sequence > attempt.Sequence)
                {
                    younger.ForgetOneEarlier(attempt.CountsTowardDestroy);
                }
            }
        }
    }

    private void Load()
    {
        string path = _statePath!;
        if (!File.Exists(path))
        {
            _isUnreadable = false;
            return; // never written, so no failures and the defaults apply
        }

        // A file that exists but cannot be read is tried as often as a write is, since a scanner or a backup may
        // hold it for a moment. If it still cannot be read, it is left as it is: its content is unknown, and
        // writing defaults over it would drop a stricter slowdown, auto-destroy or an unfinished destroy for good.
        string? text = null;
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                if (new FileInfo(path).Length <= MaxStateBytes)
                {
                    text = RestrictedFiles.ReadBoundedText(path, MaxStateBytes);
                }

                break;
            }
            catch (FileNotFoundException)
            {
                _isUnreadable = false;
                return; // removed in the meantime, which is the same as never written
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (attempt >= WriteAttempts)
                {
                    _isUnreadable = true;
                    return;
                }

                Thread.Sleep(WriteRetryPause);
            }
            catch (DecoderFallbackException)
            {
                break; // read, but not text, so damaged
            }
        }

        _isUnreadable = false;
        JsonObject? json = null;
        try
        {
            json = text is null ? null : JsonNode.Parse(text) as JsonObject;
            _ = json?.Count; // reads the names now: one that is there twice, or is no valid text, throws here
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
        {
            json = null;
        }

        if (json is not null && TryRead(json))
        {
            return;
        }

        // A file that was read but is damaged (not JSON, too large, fields missing or out of range) is treated as if
        // the free tries were used up, so the first wait applies, with defaults for the rest. Fields that can still
        // be read are kept where they are the stronger choice (a stricter slowdown, more failures, an auto-destroy
        // setting, an unfinished destroy), so that damaging the file on purpose cannot lower protection beyond what
        // deleting it does. A waiting weakening is dropped.
        Slowdown? readSlowdown = json is null ? null : ReadSlowdown(json);
        _slowdown = readSlowdown is { } s && s > Slowdown.Standard ? s : Slowdown.Standard;
        int readFailures = json is not null && ReadInt(json, "failures") is { } f and >= 0 and <= 1_000_000 ? f : 0;
        _failures = _destroyFailures = Math.Max(FreeTries(_slowdown), readFailures);
        _lastFailureUtc = _clock.GetUtcNow();
        _destroyAfter = json is not null && ReadInt(json, "destroyAfter") is { } n && IsValidDestroyAfter(n) ? n : 0;
        _destroyPending = json is not null && ReadBool(json, "destroyPending") == true;
        _pending = null;
        PersistQuietly();
    }

    private bool TryRead(JsonObject json)
    {
        if (ReadInt(json, "v") != 1
            || ReadInt(json, "failures") is not { } failures || failures is < 0 or > 1_000_000
            || ReadInt(json, "destroyAfter") is not { } destroyAfter || !IsValidDestroyAfter(destroyAfter)
            || ReadBool(json, "destroyPending") is not { } destroyPending
            || ReadSlowdown(json) is not { } slowdown
            || !TryReadTime(json, "lastFailureUtc", out DateTimeOffset? last))
        {
            return false;
        }

        _failures = failures;

        // Not there while every one counts, and in a file of 1.1.1 and before, where every one counted. A value that cannot
        // be is read the same way.
        _destroyFailures = ReadInt(json, "destroyFailures") is { } counted && counted >= 0 && counted <= failures ? counted : failures;
        _lastFailureUtc = last;
        _pending = ReadPending(json); // an unreadable request cannot reduce protection
        // Across a restart only the saved UTC deadline is available. From this point a clock jump cannot
        // shorten the remaining interval, even if a settings screen re-submits the same request.
        _pendingStart = _clock.GetTimestamp();
        _pendingMinimum = _pending is { } requested && requested.EffectiveUtc > _clock.GetUtcNow()
            ? requested.EffectiveUtc - _clock.GetUtcNow()
            : TimeSpan.Zero;
        _slowdown = slowdown;
        _destroyAfter = destroyAfter;
        _destroyPending = destroyPending;
        return true;
    }

    private static PendingWeakening? ReadPending(JsonObject json)
    {
        if (json["pending"] is not JsonObject p || !HasReadableNames(p)
            || ReadSlowdown(p) is not { } slowdown
            || ReadInt(p, "destroyAfter") is not { } destroyAfter || !IsValidDestroyAfter(destroyAfter)
            || !TryReadTime(p, "effectiveUtc", out DateTimeOffset? at) || at is not { } effective)
        {
            return null;
        }

        return new PendingWeakening(slowdown, destroyAfter, effective);
    }

    /// <summary>Returns whether the names in <paramref name="json"/> can be read: none is there twice or holds an escape
    /// that is no valid text. Reading any field of an object that fails this throws.</summary>
    private static bool HasReadableNames(JsonObject json)
    {
        try
        {
            return json.Count >= 0;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>Returns the text of <paramref name="node"/>, or null when it is no text or an escape in it stands for no
    /// valid character.</summary>
    private static string? ReadText(JsonNode? node)
    {
        try
        {
            return node is JsonValue v && v.TryGetValue(out string? s) ? s : null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    private static int? ReadInt(JsonObject json, string name) =>
        json[name] is JsonValue v && v.GetValueKind() == JsonValueKind.Number && v.TryGetValue(out int n) ? n : null;

    private static bool? ReadBool(JsonObject json, string name) =>
        json[name] is JsonValue v && v.GetValueKind() is JsonValueKind.True or JsonValueKind.False ? v.GetValue<bool>() : null;

    private static Slowdown? ReadSlowdown(JsonObject json) =>
        ReadText(json["slowdown"]) switch
        {
            "off" => Slowdown.Off,
            "standard" => Slowdown.Standard,
            "strict" => Slowdown.Strict,
            _ => null,
        };

    private static bool TryReadTime(JsonObject json, string name, out DateTimeOffset? time)
    {
        time = null;
        if (!json.ContainsKey(name))
        {
            return false;
        }

        if (json[name] is null)
        {
            return true;
        }

        if (ReadText(json[name]) is { } s
            && DateTimeOffset.TryParseExact(s, "O", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsed))
        {
            time = parsed.ToUniversalTime();
            return true;
        }

        return false;
    }

    private static string SlowdownName(Slowdown s) => s switch
    {
        Slowdown.Off => "off",
        Slowdown.Strict => "strict",
        _ => "standard",
    };

    private string Serialize()
    {
        using var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteNumber("v", 1);
            w.WriteNumber("failures", _failures);
            if (_lastFailureUtc is { } last)
            {
                w.WriteString("lastFailureUtc", last.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
            }
            else
            {
                w.WriteNull("lastFailureUtc");
            }

            w.WriteString("slowdown", SlowdownName(_slowdown));
            w.WriteNumber("destroyAfter", _destroyAfter);
            if (_destroyAfter > 0 && _destroyFailures != _failures)
            {
                w.WriteNumber("destroyFailures", _destroyFailures);
            }

            w.WriteBoolean("destroyPending", _destroyPending);
            if (_pending is { } p)
            {
                w.WriteStartObject("pending");
                w.WriteString("slowdown", SlowdownName(p.Slowdown));
                w.WriteNumber("destroyAfter", p.DestroyAfter);
                w.WriteString("effectiveUtc", p.EffectiveUtc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
                w.WriteEndObject();
            }
            else
            {
                w.WriteNull("pending");
            }

            w.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    /// <summary>Writes the state as an owner-only file, complete and flushed under a temporary name and then moved
    /// into place in one step, overwriting the version it replaces (see <see cref="AtomicReplace"/>). A session guard
    /// keeps everything in memory.</summary>
    /// <param name="retry">When set, the write is tried <see cref="WriteAttempts"/> times, <see cref="WriteRetryPause"/>
    /// apart, before it fails, so that a file held briefly by a scanner or a backup does not block a password check. A
    /// quiet write tries once and is repeated at the next guard call.</param>
    private void Persist(bool retry = true)
    {
        if (_statePath is not { } path)
        {
            return;
        }

        if (_isUnreadable)
        {
            throw new IOException(CannotSave); // never written over a file whose content is unknown
        }

        string text = Serialize();
        int attempts = retry ? WriteAttempts : 1;
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                BeforeWriteForTesting?.Invoke(attempt);
                WriteOnce(path, text);
                break;
            }
            catch (IOException) when (attempt < attempts)
            {
                Thread.Sleep(WriteRetryPause);
            }
        }

        _isUnsaved = false;
        WrittenForTesting?.Invoke(text);
    }

    private static void WriteOnce(string path, string text)
    {
        string tmp = path + ".tmp";
        try
        {
            RestrictedFiles.WriteAllText(tmp, text);

            // Every attempt writes the file, a correct unlock included, so a bare rename would leave one earlier
            // version per unlock in free space: a timeline of when the vault was used, and the record of a destroy.
            // The version replaced is overwritten in place instead, as for the vault.
            AtomicReplace.Replace(tmp, path);
        }
        catch (Exception ex)
        {
            try
            {
                if (File.Exists(tmp))
                {
                    File.Delete(tmp);
                }
            }
            catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException)
            {
                // The caller is told about the write failure itself.
            }

            if (ex is IOException or UnauthorizedAccessException)
            {
                throw new IOException(CannotSave, ex);
            }

            throw;
        }
    }

    /// <summary>Writes the state where a failure does no harm: memory holds the values for this run, and the count
    /// written by <see cref="Begin"/> already errs toward a used try.</summary>
    private void PersistQuietly()
    {
        try
        {
            Persist(retry: false);
        }
        catch (IOException)
        {
            _isUnsaved = true; // kept in memory and written again at the next guard call
        }
    }
}

/// <summary>Represents one counted attempt (see <see cref="AttemptLimiter.Begin"/>), for which exactly one outcome is
/// reported. An attempt that is never reported stays counted, as it would if the program were killed during the
/// check.</summary>
public sealed class UnlockAttempt
{
    private readonly AttemptLimiter _guard;
    private readonly byte[]? _digest;
    private int _reported;

    internal UnlockAttempt(AttemptLimiter guard, byte[]? digest, int previousFailures, int previousDestroyFailures, DateTimeOffset? previousFailureUtc, long sequence, long generation)
    {
        _guard = guard;
        _digest = digest;
        PreviousFailures = previousFailures;
        PreviousDestroyFailures = previousDestroyFailures;
        PreviousFailureUtc = previousFailureUtc;
        Sequence = sequence;
        Generation = generation;
    }

    /// <summary>Gets the count before this attempt, less any earlier attempt taken back since (under the guard's
    /// lock).</summary>
    internal int PreviousFailures { get; private set; }

    /// <summary>Gets the part of <see cref="PreviousFailures"/> that counted toward auto-destroy.</summary>
    internal int PreviousDestroyFailures { get; private set; }

    /// <summary>Gets or sets whether this attempt is one of those counted toward auto-destroy; not when auto-destroy was
    /// turned on, or its count lowered, while it was open.</summary>
    internal bool CountsTowardDestroy { get; set; } = true;

    internal DateTimeOffset? PreviousFailureUtc { get; }

    /// <summary>Drops from the snapshot one attempt begun earlier and taken back since (called under the guard's
    /// lock).</summary>
    internal void ForgetOneEarlier(bool countedTowardDestroy)
    {
        if (PreviousFailures > 0)
        {
            PreviousFailures--;
        }

        if (countedTowardDestroy && PreviousDestroyFailures > 0)
        {
            PreviousDestroyFailures--;
        }
    }

    internal long Sequence { get; }

    internal long Generation { get; }

    /// <summary>Reports a right password. This try is taken back and the refused passwords are forgotten, while the
    /// wrong ones before it stay counted and fade with time (see <see cref="AttemptLimiter.DecayStep"/>).</summary>
    public void Succeeded()
    {
        MarkReported();
        try
        {
            _guard.Succeeded(this);
        }
        finally
        {
            if (_digest is not null)
            {
                CryptographicOperations.ZeroMemory(_digest);
            }
        }
    }

    /// <summary>Reports a wrong password. It stays counted, and a session guard refuses the same password at once
    /// until its refusals are forgotten. Returns <see cref="FailOutcome.DestroyDue"/> when auto-destroy is on and this attempt reached its
    /// count.</summary>
    public FailOutcome Failed()
    {
        MarkReported();
        try
        {
            return _guard.Failed(this, _digest);
        }
        finally
        {
            if (_digest is not null)
            {
                CryptographicOperations.ZeroMemory(_digest);
            }
        }
    }

    /// <summary>Reports that the check gave no answer (an error other than a wrong password), so the attempt is taken
    /// back uncounted. Only <see cref="AttemptLimiter.Check"/> makes that call.</summary>
    internal void Abandoned()
    {
        MarkReported();
        try
        {
            _guard.Abandoned(this);
        }
        finally
        {
            if (_digest is not null)
            {
                CryptographicOperations.ZeroMemory(_digest);
            }
        }
    }

    private void MarkReported()
    {
        if (Interlocked.Exchange(ref _reported, 1) != 0)
        {
            throw new InvalidOperationException("The outcome of this attempt has already been reported.");
        }
    }
}
