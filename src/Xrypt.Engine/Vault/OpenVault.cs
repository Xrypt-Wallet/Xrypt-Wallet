using System.Security.Cryptography;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;

namespace Xrypt.Engine.Vault;

/// <summary>
/// Keeps an unlocked profile open. The app reads and edits <see cref="Profile"/> (wallets added, renamed or
/// removed, contacts, subaddress labels, notes) and calls <see cref="Save"/>, which seals only this profile's
/// slot again with the key derived at unlock. No password is asked for per change and no Argon2 work is
/// repeated; holding the key while unlocked exposes nothing beyond the decrypted seeds already in memory.
///
/// A save reads the vault from disk again and replaces only this slot, so the other slot, whatever it holds, is
/// written back byte for byte. Disposing at lock zeroes the key and overwrites the secrets of <see cref="Profile"/>.
///
/// The key stays sealed in RAM (<see cref="RamSeal"/>, a new seal per session) and is in the clear only during a
/// save, a password change or a sync-cache read or write, after which it is zeroed.
/// </summary>
public sealed class OpenVault : IDisposable
{
    private readonly VaultStore _vault;
    private readonly int _slotIndex;
    private readonly object _stateLock = new();    // held over each write of the vault, however long that takes
    private readonly object _cacheLock = new();
    private readonly object _snapshotLock = new(); // taken after _stateLock and never held over a file, so a caller on the UI thread waits for no write
    private readonly RamSeal _seal;

    // True when this unlock triggered the duress wipe. The other profile's part of the sync cache is then dropped
    // at this session's next write of wallets.cache (its lock with Remember sync progress on, or a password change),
    // never at unlock: a normal unlock does not write that file, so a write at unlock would mark a duress unlock.
    private readonly bool _hasWipedOther;

    private byte[] _sealedKey;
    private byte[] _salt;
    private bool _disposed;       // set under _stateLock and _snapshotLock, so either is enough to read it
    private long _lastSnapshot;   // number of the most recent snapshot taken (under _snapshotLock)
    private long _lastWritten;    // number of the newest snapshot written (under _stateLock)
    private long _keyEpoch;       // bumped on every slot key rotation (under _stateLock)
    private long _lastCacheEpoch; // newest key epoch stored in wallets.cache (under _cacheLock)
    private Task _wiped = Task.CompletedTask; // ends once the secrets of the profile are overwritten (set at the close, under both locks)
    private Task<FinalSave>? _finalSave;      // the write before sleep, which closes the session as it ends (under _snapshotLock)

    internal OpenVault(VaultStore vault, OpenedSlot opened, WalletProfile profile, bool wipedOther = false)
    {
        _vault = vault;
        _slotIndex = opened.SlotIndex;
        _hasWipedOther = wipedOther;
        Profile = profile;

        // The sealed key and the salt are kept; the opened slot and its decrypted JSON are released here.
        try
        {
            _seal = new RamSeal();
            _sealedKey = _seal.Seal(opened.Key.Span);
            _salt = (byte[])opened.Salt.Clone();
        }
        catch
        {
            _seal?.Dispose(); // a seal made before the failure ends here, its pool zeroed and its pages unlocked
            throw;
        }
        finally
        {
            opened.Dispose();
        }
    }

    /// <summary>Gets the open profile. Edits to it are written by <see cref="Save"/>.</summary>
    public WalletProfile Profile { get; }

    /// <summary>Gets whether this unlock restored the vault from its recovery copy
    /// (<see cref="VaultStore.RecoverSession"/>), whichever password it was and whether or not a file was there to
    /// replace.</summary>
    public bool IsRestoredFromCopy { get; internal init; }

    /// <summary>Test hook run after a password check or change has copied what it needs and released the session
    /// lock, before any key is derived. Null in the app.</summary>
    internal Action? AfterSnapshotForTest { get; set; }

    /// <summary>Test hook run by a password change after the new key is committed and before the sync cache is sealed
    /// again under it. Null in the app.</summary>
    internal Action? BeforeRekeyForTest { get; set; }

    private string CachePath => ScanCache.PathFor(_vault.FilePath);

    /// <summary>Writes <see cref="Profile"/> back to its slot.</summary>
    /// <exception cref="VaultFullException">The profile no longer fits, and nothing was written.</exception>
    /// <exception cref="IOException">The vault could not be written, or was replaced in the meantime.</exception>
    public void Save()
    {
        lock (_stateLock)
        {
            (byte[] payload, long snapshot) = TakeSnapshot();
            try
            {
                WriteSnapshot(payload, snapshot);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
    }

    /// <summary>
    /// Works like <see cref="Save"/> for UI callers. <see cref="Profile"/> is serialized immediately on the calling
    /// thread, the one that edits it, so the snapshot cannot race an edit; encryption and the write happen in the
    /// background. Each call writes the profile as it was at that moment, and a write that would land after a
    /// later snapshot has been written is skipped, since it would replace newer data with older.
    /// </summary>
    public Task SaveAsync()
    {
        (byte[] payload, long snapshot) = TakeSnapshot();
        return Task.Run(() =>
        {
            try
            {
                lock (_stateLock)
                {
                    WriteSnapshot(payload, snapshot);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        });
    }

    /// <summary>Returns how many bytes the slot has left for <see cref="Profile"/> as it stands (negative when it no
    /// longer fits), so that a change leaving too little room for routine ones can be refused beforehand.</summary>
    public int RoomLeft()
    {
        lock (_snapshotLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            byte[] payload = SlotContent.Serialize(Profile);
            try
            {
                return VaultImage.MaxPayloadBytes - payload.Length;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
    }

    /// <summary>Returns true when <paramref name="password"/> belongs to this profile, for confirming a destructive
    /// or revealing action such as removing a wallet or showing its seed. As at unlock, both slots are tried in
    /// both password forms, and the work happens outside the session lock.</summary>
    public bool CheckPassword(PinnedSecret password)
    {
        ArgumentNullException.ThrowIfNull(password);
        (VaultImage copy, _) = CopyForPasswordWork();
        try
        {
            AfterSnapshotForTest?.Invoke();
            using OpenedSlot? opened = copy.TryOpen(password);
            return opened is not null && opened.SlotIndex == _slotIndex;
        }
        finally
        {
            copy.Clear();
        }
    }

    /// <summary>
    /// Changes this profile's password and writes <see cref="Profile"/> as it is now, serialized on the calling
    /// thread (UI callers use <see cref="ChangePasswordAsync"/>). Returns false when
    /// <paramref name="currentPassword"/> is not this profile's password, including when it opens the other slot:
    /// an open session changes only its own slot, under one rule for both profiles so that the rule reveals
    /// nothing, and changing the other slot from here could trigger its duress wipe under an open profile.
    /// The checks and the derivation of the new key run outside the session lock, and only the write takes it. If
    /// the slot's salt or the vault parameters changed in the meantime, the change starts over once. A false
    /// result means a wrong current password and nothing else; the exceptions below say nothing about it.
    /// </summary>
    /// <exception cref="ArgumentException">The new password is empty or would also open the other slot.</exception>
    /// <exception cref="ObjectDisposedException">The session closed meanwhile, and the password is unchanged.</exception>
    /// <exception cref="InvalidOperationException">The slot changed again during the retry, and the password is unchanged.</exception>
    public bool ChangePassword(PinnedSecret currentPassword, PinnedSecret newPassword)
    {
        RequireNewPassword(currentPassword, newPassword);
        (byte[] payload, long snapshot) = TakeSnapshot();
        try
        {
            return ChangePassword(currentPassword, newPassword, payload, snapshot);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Works like <see cref="ChangePassword(PinnedSecret, PinnedSecret)"/> for UI callers: the profile is
    /// serialized now on the calling thread, and the checks, the derivation and the write run in the background.
    /// The caller keeps both passwords alive until the task completes.</summary>
    /// <exception cref="ArgumentException">The new password is empty.</exception>
    public Task<bool> ChangePasswordAsync(PinnedSecret currentPassword, PinnedSecret newPassword)
    {
        RequireNewPassword(currentPassword, newPassword);
        (byte[] payload, long snapshot) = TakeSnapshot();
        return Task.Run(() =>
        {
            try
            {
                return ChangePassword(currentPassword, newPassword, payload, snapshot);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        });
    }

    /// <summary>Returns the files kept for <paramref name="wallet"/> at this profile's last lock (see
    /// <see cref="ScanCache"/>), or null when none were kept, they belong to other secrets, or the cache cannot be
    /// read. The caller disposes the result.</summary>
    public WalletFiles? ReadSync(WalletCredentials wallet)
    {
        ArgumentNullException.ThrowIfNull(wallet);
        lock (_cacheLock)
        {
            (ScanCache.RegionKeys keys, _, _, _) = CacheSnapshot();
            using (keys)
            {
                byte[] fingerprint = ScanCache.Fingerprint(keys, wallet);
                List<ScanCache.Entry> found = ScanCache.Read(CachePath, _slotIndex, keys,
                    (id, stored) => id == wallet.Id && CryptographicOperations.FixedTimeEquals(stored, fingerprint));
                foreach (ScanCache.Entry extra in found.Skip(1))
                {
                    extra.Files.Dispose();
                }

                return found.Count > 0 ? found[0].Files : null;
            }
        }
    }

    /// <summary>
    /// Stores <paramref name="taken"/> (wallet files taken this session, most recently used first) for the next
    /// unlock in this profile's part of the sync cache, together with what was kept earlier for its other
    /// wallets. Wallets no longer in <see cref="Profile"/> are dropped, and wallets that do not fit are left out and
    /// rescan. The cache file is written, and created if needed. Returns the ids that were kept. The caller keeps
    /// ownership of the files.
    /// </summary>
    public IReadOnlyList<string> SaveSync(IReadOnlyList<(WalletCredentials Wallet, WalletFiles Files)> taken)
    {
        ArgumentNullException.ThrowIfNull(taken);
        lock (_cacheLock)
        {
            (ScanCache.RegionKeys keys, WalletCredentials[] wallets, bool discardOther, long epoch) = CacheSnapshot();
            using (keys)
            {
                IReadOnlyList<string> skipped = ScanCache.Merge(
                    CachePath, _slotIndex, keys, keys, wallets, taken, discardOther: discardOther);
                if (epoch > _lastCacheEpoch)
                {
                    _lastCacheEpoch = epoch;
                }

                return skipped;
            }
        }
    }

    /// <summary>
    /// Writes the profile as it is now and then zeroes the key, for a computer about to sleep, waiting at most
    /// <paramref name="budget"/> for the write and any earlier one that is still running (Windows allows about two
    /// seconds after its power message). Returns
    /// <see cref="FinalSave.Saved"/> when the profile was written and the key is zeroed, <see cref="FinalSave.Failed"/>
    /// when the write failed (the key is zeroed regardless and the last good save stands), and
    /// <see cref="FinalSave.NotInTime"/> while the write is still running; in that case the key is zeroed as soon as
    /// it finishes, and the atomic replace leaves the write either complete or absent. Repeated calls write nothing: they
    /// wait for the first one and return its result. A session that <see cref="Dispose"/> closed has written nothing here and
    /// returns <see cref="FinalSave.AlreadyClosed"/>. Every later save is refused with
    /// <see cref="ObjectDisposedException"/>, also while the write still runs. What is left of the budget goes to work on the
    /// sync cache that a lock had begun, which holds the cache's own keys and reads the wallets' secrets until it ends.
    /// </summary>
    public FinalSave SaveThenDispose(TimeSpan budget)
    {
        var waited = System.Diagnostics.Stopwatch.StartNew();
        Task<FinalSave> closed = SaveThenZeroKeyAsync();
        if (!closed.Wait(budget))
        {
            return FinalSave.NotInTime; // the write still holds the key and everything else
        }

        TimeSpan left = budget - waited.Elapsed;
        _wiped.Wait(left > TimeSpan.Zero ? left : TimeSpan.Zero);
        return closed.Result;
    }

    /// <summary>Starts the write before sleep, or returns the one that a call before started. The task never fails.</summary>
    private Task<FinalSave> SaveThenZeroKeyAsync()
    {
        lock (_snapshotLock)
        {
            if (_finalSave is not null)
            {
                return _finalSave;
            }

            if (_disposed)
            {
                return Task.FromResult(FinalSave.AlreadyClosed);
            }

            (byte[] payload, long snapshot) = TakeSnapshot();
            return _finalSave = Task.Run(() =>
            {
                try
                {
                    lock (_stateLock)
                    {
                        if (_disposed)
                        {
                            return FinalSave.AlreadyClosed;
                        }

                        try
                        {
                            WriteSnapshot(payload, snapshot);
                            return FinalSave.Saved;
                        }
                        catch
                        {
                            return FinalSave.Failed;
                        }
                        finally
                        {
                            ZeroKey(); // the moment the write ends, however it ends, with nothing else in between
                        }
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(payload);
                }
            });
        }
    }

    /// <summary>Zeroes the key, and overwrites the secrets of <see cref="Profile"/> (see
    /// <see cref="WalletCredentials.WipeSecrets"/>), which nothing can save any more. It waits for a write that is running,
    /// the one before sleep included, so the UI thread calls it in the background.</summary>
    public void Dispose()
    {
        Task<FinalSave>? last;
        lock (_snapshotLock)
        {
            last = _finalSave;
        }

        last?.Wait(); // it carries the last change, so closing the session never gets ahead of it
        ZeroKey();
    }

    private static void RequireNewPassword(PinnedSecret currentPassword, PinnedSecret newPassword)
    {
        ArgumentNullException.ThrowIfNull(currentPassword);
        ArgumentNullException.ThrowIfNull(newPassword);
        if (newPassword.Length == 0)
        {
            throw new ArgumentException("Enter a new password; it cannot be empty.", nameof(newPassword));
        }

        PinnedSecret.RejectUnstorable(newPassword, nameof(newPassword));
    }

    /// <summary>Returns the slot key in the clear for a single use; the caller disposes it, which zeroes it. Runs
    /// under _stateLock.</summary>
    private PinnedSecret UnsealKey() => _seal.Unseal(_sealedKey);

    /// <summary>Serializes <see cref="Profile"/> now, on the calling thread, and numbers the snapshot. It waits for no write.
    /// Nothing is taken once the write before sleep has started, which closes the session.</summary>
    private (byte[] Payload, long Snapshot) TakeSnapshot()
    {
        lock (_snapshotLock)
        {
            ObjectDisposedException.ThrowIf(_disposed || _finalSave is not null, this);
            return (SlotContent.Serialize(Profile), ++_lastSnapshot);
        }
    }

    /// <summary>Writes a snapshot unless a later one is on disk already. Runs under _stateLock.</summary>
    private void WriteSnapshot(byte[] payload, long snapshot)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (snapshot > _lastWritten)
        {
            using PinnedSecret key = UnsealKey();
            _vault.SaveSlotPayload(_slotIndex, key, _salt, payload);
            _lastWritten = snapshot;
        }
    }

    /// <summary>Copies the current vault and this slot's salt under the lock. Passwords are then tried on the copy
    /// outside it, so a save, the one before sleep in particular, never waits for a key derivation.</summary>
    private (VaultImage Copy, byte[] Salt) CopyForPasswordWork()
    {
        lock (_stateLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return (_vault.CopyOfFile(), (byte[])_salt.Clone());
        }
    }

    /// <summary>Performs the change. It counts as a save of <paramref name="snapshot"/>: an older pending save is then
    /// skipped, and when a newer one was already written the slot is sealed again in the state that save left.</summary>
    private bool ChangePassword(PinnedSecret currentPassword, PinnedSecret newPassword, byte[] payload, long snapshot)
    {
        for (int attempt = 0; attempt < 2; attempt++)
        {
            (VaultImage copy, byte[] salt) = CopyForPasswordWork();
            VaultCipher.Argon2Parameters argon = copy.Argon;
            PinnedSecret newKey;
            byte[] newSalt = VaultCipher.RandomBytes(VaultCipher.SaltSizeBytes);
            try
            {
                VaultImage.ValidateChangeWork(argon); // each pass is held to the unlock total before any derivation
                AfterSnapshotForTest?.Invoke();
                using (OpenedSlot? opened = copy.TryOpen(currentPassword))
                {
                    if (opened is null || opened.SlotIndex != _slotIndex)
                    {
                        return false;
                    }
                }

                if (copy.OpensAnotherSlot(newPassword, _slotIndex))
                {
                    throw new ArgumentException(VaultStore.CollisionMessage, nameof(newPassword));
                }

                newKey = VaultCipher.DeriveKey(newPassword, newSalt, argon);
            }
            finally
            {
                copy.Clear();
            }

            // The cache is held from the new key to the end of its rekey. A SaveSync in between (a lock during the change)
            // would read the cache, still sealed under the old key, with the new one, drop what the other wallets kept
            // and then count as the rekey.
            lock (_cacheLock)
            {
                ScanCache.RegionKeys? oldRegionKeys = null;
                ScanCache.RegionKeys? newRegionKeys = null;
                WalletCredentials[]? rekeyWallets = null;
                long rekeyEpoch = 0;
                bool discardOther = false;
                using (newKey)
                {
                    lock (_stateLock)
                    {
                        ObjectDisposedException.ThrowIf(_disposed, this);

                        if (!_salt.AsSpan().SequenceEqual(salt) || _vault.Argon != argon)
                        {
                            continue; // another change landed in between, so the checks above concern a vault that is gone
                        }

                        // Both keys are prepared before the file changes. A seal failing after the write would leave the
                        // vault on the new password and this session on the old one.
                        using PinnedSecret oldKey = UnsealKey();
                        byte[] sealedNew = _seal.Seal(newKey.Span);
                        bool isNewest = snapshot > _lastWritten;
                        try
                        {
                            _vault.CommitSlotPassword(_slotIndex, _salt, oldKey, newKey, newSalt, isNewest ? payload : null);
                        }
                        catch
                        {
                            CryptographicOperations.ZeroMemory(sealedNew);
                            throw;
                        }

                        CryptographicOperations.ZeroMemory(_sealedKey);
                        _sealedKey = sealedNew;
                        _salt = newSalt;
                        if (isNewest)
                        {
                            _lastWritten = snapshot;
                        }

                        try
                        {
                            oldRegionKeys = new ScanCache.RegionKeys(oldKey.Span);
                            newRegionKeys = new ScanCache.RegionKeys(newKey.Span);
                            rekeyWallets = Profile.Wallets.ToArray();
                            rekeyEpoch = ++_keyEpoch;
                            discardOther = _hasWipedOther;
                        }
                        catch
                        {
                            oldRegionKeys?.Dispose();
                            oldRegionKeys = null;
                            newRegionKeys?.Dispose();
                            newRegionKeys = null;
                        }
                    }
                }

                BeforeRekeyForTest?.Invoke();
                if (oldRegionKeys is not null && newRegionKeys is not null && rekeyWallets is not null)
                {
                    using (oldRegionKeys)
                    using (newRegionKeys)
                    {
                        RekeyCache(oldRegionKeys, newRegionKeys, rekeyWallets, rekeyEpoch, discardOther);
                    }
                }

                return true;
            }
        }

        throw new InvalidOperationException("The vault changed while the password was being changed, so the password stays as it was. Try again.");
    }

    private (ScanCache.RegionKeys Keys, WalletCredentials[] Wallets, bool WipedOther, long KeyEpoch) CacheSnapshot()
    {
        lock (_stateLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            using PinnedSecret key = UnsealKey();
            return (new ScanCache.RegionKeys(key.Span), Profile.Wallets.ToArray(), _hasWipedOther, _keyEpoch);
        }
    }

    /// <summary>Seals what this profile kept in the cache again under the new slot key that a new password brings
    /// (<see cref="ScanCache.Merge"/>). Nothing happens when there is no cache file, as at a change from the lock
    /// screen (<see cref="ScanCache.Rekey"/>): creating one here would leave a file with Remember sync progress off,
    /// whose other part the other password cannot open.</summary>
    private void RekeyCache(ScanCache.RegionKeys oldKeys, ScanCache.RegionKeys newKeys,
        WalletCredentials[] wallets, long epoch, bool discardOther)
    {
        try
        {
            lock (_cacheLock)
            {
                if (_lastCacheEpoch >= epoch || !File.Exists(CachePath))
                {
                    return;
                }

                lock (_stateLock)
                {
                    if (_disposed || _keyEpoch != epoch)
                    {
                        return;
                    }
                }

                ScanCache.Merge(CachePath, _slotIndex, oldKeys, newKeys, wallets, [], discardOther: discardOther);
                if (epoch > _lastCacheEpoch)
                {
                    _lastCacheEpoch = epoch;
                }
            }
        }
        catch
        {
            // The password change is already committed. Stale cache entries simply become unreadable.
        }
    }

    private void ZeroKey()
    {
        lock (_stateLock)
        lock (_snapshotLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _seal.Dispose();
            CryptographicOperations.ZeroMemory(_sealedKey);
            CryptographicOperations.ZeroMemory(_salt);

            _wiped = WipeProfileAsync(); // only now, since a save would write the overwritten seeds into the vault
        }
    }

    /// <summary>Overwrites the secrets of <see cref="Profile"/>: at once, or when work on the sync cache ends, which reads them
    /// for the fingerprint of each wallet. Whoever closes the session is not held up by that.</summary>
    private Task WipeProfileAsync()
    {
        if (!Monitor.TryEnter(_cacheLock))
        {
            return Task.Run(() =>
            {
                lock (_cacheLock)
                {
                    Profile.WipeSecrets();
                }
            });
        }

        try
        {
            Profile.WipeSecrets();
            return Task.CompletedTask;
        }
        finally
        {
            Monitor.Exit(_cacheLock);
        }
    }
}

/// <summary>Describes how <see cref="OpenVault.SaveThenDispose"/> ended.</summary>
public enum FinalSave
{
    /// <summary>The profile is on disk and the key has been zeroed.</summary>
    Saved,

    /// <summary>The write failed because the profile no longer fits or the file could not be written; the key is zeroed.</summary>
    Failed,

    /// <summary>The write did not finish within the given time; the key is zeroed when it does.</summary>
    NotInTime,

    /// <summary>A lock had closed the session before, so the key was zeroed already and nothing was written now.</summary>
    AlreadyClosed,
}
