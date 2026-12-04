using System.Security.Cryptography;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;

namespace Xrypt.Engine.Vault;

/// <summary>Describes a successful unlock. It has no flag for the decoy, because the vault itself cannot tell
/// the profiles apart; that is the purpose of the design.</summary>
/// <param name="Profile">Everything the password opens.</param>
public sealed record UnlockResult(WalletProfile Profile)
{
    /// <summary>Gets the wallet that opens first, which is the one used last.</summary>
    public WalletCredentials Secrets => Profile.ActiveWallet!;
}

/// <summary>
/// Coordinates the vault file, its two slots and the duress policy. Passwords are never compared as plaintext;
/// <see cref="VaultImage"/> is asked to decrypt each slot instead.
///
/// Every operation is symmetric. Unlocking and changing a password behave the same for whichever slot a
/// password opens, and slot payloads carry no real or decoy marker, so nothing the app does, and nothing an
/// examiner can decrypt with the duress password, separates the decoy from the sole profile of a
/// single-profile vault. The one known exception is a decoy whose wipe-on-duress flag has not fired yet (see
/// <see cref="WalletProfile.WipeOtherSlotOnUnlock"/>).
/// </summary>
public sealed class VaultStore
{
    /// <summary>The message for a new password that would also open the other slot (see <see cref="RejectCollision"/>).</summary>
    internal const string CollisionMessage = "This vault cannot use that new password. Choose a different one.";

    /// <summary>Test hook run after a new vault's keys are derived and just before the file is put in place.</summary>
    internal static readonly AsyncLocal<Action<string>?> BeforeCreatePlacedForTesting = new();

    private const string ReplacedSuffix = ".replaced-";

    private readonly string _path;
    private readonly object _sync = new();
    private VaultImage _image;

    /// <summary>The slot that a duress unlock wiped in memory but could not yet write, for example because antivirus
    /// or backup software held the file. Every later write of the vault wipes it again until one succeeds, since a
    /// session saving its own slot from the file on disk would otherwise restore the wiped profile without its
    /// wipe flag.</summary>
    private int? _pendingWipe;

    private VaultStore(string path, VaultImage image)
    {
        _path = path;
        _image = image;
    }

    /// <summary>Gets the path of the vault file, next to which the sync cache lives.</summary>
    internal string FilePath => _path;

    /// <summary>Gets the key derivation settings of the vault as held in memory.</summary>
    internal VaultCipher.Argon2Parameters Argon
    {
        get
        {
            lock (_sync)
            {
                return _image.Argon;
            }
        }
    }

    public static bool Exists(string path) => File.Exists(path);

    /// <summary>Overwrites and deletes <c>&lt;vault&gt;.tmp</c>, which a write cut short (a crash, a power cut, a
    /// failed swap) can leave beside the vault: a complete or partial vault, both slots included. Truncating it for
    /// the next write, or deleting it plainly, would leave those blocks in free space. Call it before writing that
    /// name and when such a write fails. Best effort; it never throws.</summary>
    public static void DiscardTemporary(string vaultPath)
    {
        ArgumentException.ThrowIfNullOrEmpty(vaultPath);
        SecureDelete.Discard(vaultPath + ".tmp");
    }

    /// <summary>
    /// Returns a name under which a restore keeps the vault it is about to replace:
    /// <c>&lt;vault&gt;.replaced-yyyyMMdd-HHmmss</c>, with <c>-2</c>, <c>-3</c> and so on appended until the name is
    /// free. The swap that keeps the old vault overwrites whatever already has its target name, so a second restore
    /// within the same second, or one after an interrupted restore, must never receive the name of a copy already
    /// kept; that copy may be the only one of an earlier vault, or the live vault under a second name. A duress
    /// wipe finds all such names through <c>&lt;vault&gt;.replaced-*</c>.
    /// </summary>
    /// <exception cref="IOException">Every name for this second is taken, and nothing was touched.</exception>
    public static string UnusedReplacedPath(string vaultPath) => UnusedReplacedPath(vaultPath, DateTime.Now);

    /// <inheritdoc cref="UnusedReplacedPath(string)"/>
    /// <param name="vaultPath">The path of the live vault.</param>
    /// <param name="now">The local time used in the name.</param>
    public static string UnusedReplacedPath(string vaultPath, DateTime now)
    {
        ArgumentException.ThrowIfNullOrEmpty(vaultPath);
        string name = vaultPath + ReplacedSuffix + now.ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture);
        if (!IsNameTaken(name))
        {
            return name;
        }

        for (int n = 2; n <= 999; n++)
        {
            string numbered = name + "-" + n.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (!IsNameTaken(numbered))
            {
                return numbered;
            }
        }

        throw new IOException("Too many vault copies were kept within this second, so nothing was changed. Try again in a moment.");
    }

    /// <summary>Creates a vault holding one wallet and, optionally, a one-wallet decoy profile.</summary>
    public static VaultStore Create(
        string path,
        PinnedSecret mainPassword,
        WalletCredentials mainSecrets,
        PinnedSecret? duressPassword = null,
        WalletCredentials? duressSecrets = null,
        VaultCipher.Argon2Parameters? argon = null)
    {
        ArgumentNullException.ThrowIfNull(mainSecrets);
        if (mainSecrets.WipeOtherSlotOnUnlock)
        {
            throw new ArgumentException("Wipe-on-duress can only be set on the decoy wallet.", nameof(mainSecrets));
        }

        return Create(path, mainPassword, WalletProfile.OfOne(mainSecrets), duressPassword,
            duressSecrets is null ? null : WalletProfile.OfOne(duressSecrets), argon);
    }

    /// <summary>
    /// Creates a new vault. When <paramref name="duressPassword"/> and <paramref name="duressProfile"/> are given, a
    /// decoy profile goes into the second slot; otherwise that slot is random filler that cannot be told from an
    /// encrypted slot.
    /// </summary>
    public static VaultStore Create(
        string path,
        PinnedSecret mainPassword,
        WalletProfile mainProfile,
        PinnedSecret? duressPassword,
        WalletProfile? duressProfile,
        VaultCipher.Argon2Parameters? argon = null)
    {
        ArgumentNullException.ThrowIfNull(mainPassword);
        ArgumentNullException.ThrowIfNull(mainProfile);

        if (Exists(path))
        {
            throw new IOException($"Nothing was created because a vault already exists at {path}.");
        }

        if (mainPassword.Length == 0)
        {
            throw new ArgumentException("Enter a main password; it cannot be empty.", nameof(mainPassword));
        }

        PinnedSecret.RejectUnstorable(mainPassword, nameof(mainPassword));

        if (mainProfile.Wallets.Count == 0)
        {
            throw new ArgumentException("A vault has to contain at least one wallet.", nameof(mainProfile));
        }

        // A main profile that wipes the other slot would destroy the decoy at every normal unlock.
        if (mainProfile.WipeOtherSlotOnUnlock)
        {
            throw new ArgumentException("Wipe-on-duress can only be set on the decoy wallet.", nameof(mainProfile));
        }

        // Half a duress setup is a caller error that would quietly create a vault without a decoy while the user
        // believes there is one, so it is rejected outright.
        if (duressPassword is null != duressProfile is null)
        {
            throw new ArgumentException(
                "Give both a duress password and duress secrets, or neither.", nameof(duressProfile));
        }

        if (duressPassword is not null && duressProfile is not null)
        {
            // An empty duress password would open the decoy, and fire its wipe, for anyone who presses Enter.
            if (duressPassword.Length == 0)
            {
                throw new ArgumentException("Enter a duress password; it cannot be empty.", nameof(duressPassword));
            }

            PinnedSecret.RejectUnstorable(duressPassword, nameof(duressPassword));

            if (duressProfile.Wallets.Count == 0)
            {
                throw new ArgumentException("The decoy has to contain at least one wallet.", nameof(duressProfile));
            }

            // With identical passwords every unlock picks either slot by chance, and with wipe-on-duress on, an
            // ordinary unlock could destroy the real wallet for good.
            if (PasswordsEqual(mainPassword, duressPassword))
            {
                throw new ArgumentException(
                    "Choose a duress password that differs from the main password.", nameof(duressPassword));
            }

            // The same seed in both profiles would let the decoy open the real funds and defeat duress entirely.
            if (mainProfile.Wallets.Any(m => duressProfile.Wallets.Any(d => SameWallet(m, d))))
            {
                throw new ArgumentException(
                    "Use a decoy seed that differs from the seed of the real wallet.", nameof(duressProfile));
            }
        }

        var image = VaultImage.CreateEmpty(argon ?? VaultCipher.Argon2Parameters.Default);

        // The real profile goes into a randomly chosen slot so that position reveals nothing.
        int realSlot = RandomNumberGenerator.GetInt32(VaultImage.SlotCount);

        WriteSlotAndZero(image, realSlot, mainPassword, mainProfile);

        if (duressPassword is not null && duressProfile is not null)
        {
            WriteSlotAndZero(image, OtherSlot(realSlot), duressPassword, duressProfile);
        }
        // Without a decoy the other slot keeps the random filler from CreateEmpty.

        var store = new VaultStore(path, image);
        BeforeCreatePlacedForTesting.Value?.Invoke(path);
        store.PersistNew(image);
        return store;
    }

    public static VaultStore Load(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("No vault path was given.", nameof(path));
        }

        if (!File.Exists(path))
        {
            throw new FileNotFoundException("The vault file does not exist.", path);
        }

        return new VaultStore(path, ReadImage(path));
    }

    /// <summary>
    /// Tries to unlock with <paramref name="password"/> and returns null when it is wrong. The opened slot's policy
    /// (wipe-on-duress, the re-seal under a new nonce) is applied before returning. A profile that the app keeps open and edits
    /// uses <see cref="OpenSession"/> instead.
    /// </summary>
    public UnlockResult? Unlock(PinnedSecret password)
    {
        Opened? match = OpenAndApplyPolicy(password);
        if (match is null)
        {
            return null;
        }

        using (match.Slot)
        {
            return new UnlockResult(match.Profile);
        }
    }

    /// <summary>
    /// Unlocks and keeps the profile open. The returned <see cref="OpenVault"/> saves edits (wallets added, renamed
    /// or removed, contacts, labels and notes) without asking for the password again. Returns null for a wrong
    /// password. Disposing the session at lock zeroes its key.
    /// </summary>
    public OpenVault? OpenSession(PinnedSecret password)
    {
        Opened? match = OpenAndApplyPolicy(password);
        if (match is null)
        {
            return null;
        }

        try
        {
            return new OpenVault(this, match.Slot, match.Profile, match.Wiped);
        }
        catch
        {
            match.Slot.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Seals the profile that <paramref name="currentPassword"/> opens under <paramref name="newPassword"/>. It works
    /// the same for either slot, so a password change under coercion says nothing about which profile it belongs
    /// to; a rule that only the real password works here would announce that a real wallet exists. Returns false
    /// for a wrong current password.
    /// </summary>
    /// <exception cref="ArgumentException">The new password is empty or would also open the other slot; the
    /// message is deliberately neutral.</exception>
    public bool ChangePassword(PinnedSecret currentPassword, PinnedSecret newPassword)
    {
        ArgumentNullException.ThrowIfNull(newPassword);
        if (newPassword.Length == 0)
        {
            throw new ArgumentException("Enter a new password; it cannot be empty.", nameof(newPassword));
        }

        PinnedSecret.RejectUnstorable(newPassword, nameof(newPassword));
        lock (_sync)
        {
            Opened? match = OpenWithPolicy(currentPassword, out VaultImage candidate);
            if (match is null)
            {
                return false;
            }

            using (match.Slot)
            {
                // The pending wipe is armed and the sibling copies shredded as soon as the duress password is proven,
                // before validation or the disk write can throw and lose them. The wiped profile's part of
                // wallets.cache goes with the rekey below, which rewrites that file for every password change.
                if (match.Wiped)
                {
                    _pendingWipe = OtherSlot(match.Slot.SlotIndex);
                    ShredSiblingCopies();
                }

                RejectCollision(candidate, newPassword, match.Slot.SlotIndex);
                using PinnedSecret newKey = SealUnderNewPassword(candidate, match.Slot.SlotIndex, newPassword, match.Profile);
                Persist(candidate);
                _image = candidate;
                _pendingWipe = null;

                // The slot now has a new key, so what Keep sync progress stored for this profile is sealed again under
                // it, as an open session's password change does; otherwise every wallet would rescan once without
                // explanation. When a duress wipe just destroyed the other profile, its region goes as well.
                ScanCache.Rekey(ScanCache.PathFor(_path), match.Slot.SlotIndex, match.Slot.Key, newKey, match.Profile.Wallets, discardOther: match.Wiped);
                return true;
            }
        }
    }

    /// <summary>Returns true when <paramref name="password"/> opens either slot, both being tried as at unlock. No
    /// policy runs and nothing is written, so a password checked here never triggers wipe-on-duress or a re-seal.
    /// It confirms a change while no profile is open.</summary>
    public bool CheckPassword(PinnedSecret password)
    {
        ArgumentNullException.ThrowIfNull(password);
        lock (_sync)
        {
            using OpenedSlot? opened = _image.TryOpen(password);
            return opened is not null;
        }
    }

    /// <summary>Seals <paramref name="profile"/> into an open slot with the session key and writes the vault. The
    /// write starts from the file as it is on disk at that moment and replaces only this slot, so whatever the
    /// other slot holds on disk is kept byte for byte.</summary>
    internal void SaveSlot(int slotIndex, PinnedSecret key, byte[] salt, WalletProfile profile)
    {
        byte[] payload = SlotContent.Serialize(profile);
        try
        {
            SaveSlotPayload(slotIndex, key, salt, payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Seals an already serialized profile into its slot. The caller zeroes the payload.</summary>
    internal void SaveSlotPayload(int slotIndex, PinnedSecret key, byte[] salt, byte[] payload)
    {
        lock (_sync)
        {
            VaultImage current = CurrentImageForWrite(slotIndex, salt);
            if (payload.Length > VaultImage.MaxPayloadBytes)
            {
                throw new VaultFullException();
            }

            current.SealSlot(slotIndex, key, salt, payload);
            Persist(current);
            _image = current;
            _pendingWipe = null;
        }
    }

    /// <summary>Returns a copy of the vault as held in memory, on which an open session can try passwords outside
    /// every lock (a key derivation takes a second or more), with a wipe that could not be written yet applied, so
    /// that no password test still answers for the wiped slot. The caller clears it.</summary>
    internal VaultImage CopyOfFile()
    {
        lock (_sync)
        {
            VaultImage copy = _image.Copy();
            if (_pendingWipe is int wipe)
            {
                copy.FillRandom(wipe);
            }

            return copy;
        }
    }

    /// <summary>Performs the last, short step of an open session's password change. <paramref name="payload"/>, a
    /// profile the caller serialized, is sealed into its slot under <paramref name="newKey"/> and
    /// <paramref name="newSalt"/>, which were derived beforehand outside every lock, and the vault is written. As
    /// with a save, the write starts from the file on disk. A null <paramref name="payload"/> seals the slot as last
    /// written, opened with <paramref name="sessionKey"/>, because a newer save came first.</summary>
    /// <exception cref="VaultFullException">The profile no longer fits, and nothing was written.</exception>
    /// <exception cref="IOException">The vault could not be written, or was replaced in the meantime.</exception>
    internal void CommitSlotPassword(int slotIndex, byte[] sessionSalt, PinnedSecret sessionKey, PinnedSecret newKey, byte[] newSalt, byte[]? payload)
    {
        lock (_sync)
        {
            VaultImage current = CurrentImageForWrite(slotIndex, sessionSalt);
            using PinnedSecret? written = payload is null ? WrittenPayload(current, slotIndex, sessionKey) : null;
            ReadOnlySpan<byte> content = payload is not null ? payload : written!.Span;
            if (content.Length > VaultImage.MaxPayloadBytes)
            {
                throw new VaultFullException();
            }

            current.SealSlot(slotIndex, newKey, newSalt, content);
            Persist(current);
            _image = current;
            _pendingWipe = null;
        }
    }

    /// <summary>Returns true when a file, a folder or a link (whatever its target, or none) has this name.</summary>
    private static bool IsNameTaken(string path) =>
        File.Exists(path) || Directory.Exists(path) || new FileInfo(path).LinkTarget is not null;

    private static VaultImage ReadImage(string path)
    {
        byte[] bytes;
        try
        {
            bytes = File.ReadAllBytes(path);
        }
        catch (IOException ex)
        {
            throw new IOException("The vault file could not be read. Another program may have it open.", ex);
        }

        return VaultImage.Deserialize(bytes);
    }

    /// <summary>Seals <paramref name="profile"/> into the slot of <paramref name="image"/> under a key derived from
    /// <paramref name="newPassword"/> with a new salt, and returns that key for the caller to dispose. Nothing is
    /// written to disk here.</summary>
    /// <exception cref="VaultFullException">The profile does not fit, and the slot is unchanged.</exception>
    private static PinnedSecret SealUnderNewPassword(VaultImage image, int slotIndex, PinnedSecret newPassword, WalletProfile profile)
    {
        byte[] payload = SlotContent.Serialize(profile);
        try
        {
            if (payload.Length > VaultImage.MaxPayloadBytes)
            {
                throw new VaultFullException();
            }

            byte[] salt = VaultCipher.RandomBytes(VaultCipher.SaltSizeBytes);
            PinnedSecret key = VaultCipher.DeriveKey(newPassword, salt, image.Argon);
            try
            {
                image.SealSlot(slotIndex, key, salt, payload);
                return key;
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Rejects a new password that also opens the other slot. A password matching both slots makes unlock
    /// ambiguous and could trigger wipe-on-duress on an ordinary unlock.</summary>
    private static void RejectCollision(VaultImage image, PinnedSecret newPassword, int ownSlot)
    {
        if (image.OpensAnotherSlot(newPassword, ownSlot))
        {
            throw new ArgumentException(CollisionMessage, nameof(newPassword));
        }
    }

    /// <summary>Returns what an open session last wrote into its slot of <paramref name="current"/>, opened with its key.</summary>
    private static PinnedSecret WrittenPayload(VaultImage current, int slotIndex, PinnedSecret key) =>
        current.OpenSlotWithKey(slotIndex, key)
        ?? throw new IOException("The vault file was replaced while it was open. Lock the vault and unlock it again.");

    private static int OtherSlot(int slotIndex) => slotIndex == 0 ? 1 : 0;

    /// <summary>
    /// Serializes the profile, hands it to the slot and then zeroes the serialized JSON. The JSON holds the
    /// mnemonics in clear text, and leaving it to the collector would undermine the pinned-buffer handling used
    /// everywhere else. Sealing zeroes its own padded copy.
    /// </summary>
    private static void WriteSlotAndZero(VaultImage image, int slotIndex, PinnedSecret password, WalletProfile profile)
    {
        byte[] payload = SlotContent.Serialize(profile);
        try
        {
            // The first open of a decoy that wipes clears its flag, which turns "true" into "false", one byte longer,
            // and that open has to be able to seal the slot again.
            int limit = profile.WipeOtherSlotOnUnlock ? VaultImage.MaxPayloadBytes - 1 : VaultImage.MaxPayloadBytes;
            if (payload.Length > limit)
            {
                throw new VaultFullException();
            }

            image.WriteSlot(slotIndex, password, payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Compares two passwords in constant time; different lengths compare unequal.</summary>
    private static bool PasswordsEqual(PinnedSecret a, PinnedSecret b) =>
        CryptographicOperations.FixedTimeEquals(a.Span, b.Span);

    /// <summary>Treats one wallet restored in two ways as the same wallet: equal seeds or equal addresses.</summary>
    private static bool SameWallet(WalletCredentials a, WalletCredentials b) =>
        (a.Mnemonic.Length > 0 && MnemonicsEqual(a.Mnemonic, b.Mnemonic))
        || (a.Address.Length > 0 && string.Equals(a.Address.Trim(), b.Address.Trim(), StringComparison.Ordinal));

    /// <summary>Compares mnemonics ignoring whitespace and case.</summary>
    private static bool MnemonicsEqual(string? a, string? b)
    {
        static string Normalize(string? m) => string.Join(' ',
            (m ?? string.Empty).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).ToLowerInvariant();
        return Normalize(a) == Normalize(b);
    }

    /// <summary>
    /// Places a new vault where none exists. The existence check at the start of
    /// <see cref="Create(string, PinnedSecret, WalletProfile, PinnedSecret?, WalletProfile?, VaultCipher.Argon2Parameters?)"/>
    /// is several seconds of key derivation old by now, so a vault that appeared in the meantime (another app
    /// instance, a restore) is protected by a move that refuses to overwrite an existing file.
    /// </summary>
    private void PersistNew(VaultImage image)
    {
        byte[] data = image.Serialize();
        string tmp = _path + ".tmp";
        try
        {
            DiscardTemporary(_path); // an earlier vault left there by a write cut short is overwritten, not truncated
            using (FileStream fs = RestrictedFiles.OpenWrite(tmp)) // owner-only, since the vault can be attacked offline
            {
                fs.Write(data, 0, data.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tmp, _path, overwrite: false);
            AtomicReplace.DiscardPrevious(_path); // clears an earlier vault's leftover from an interrupted write, as a replace would
        }
        catch (IOException) when (IsNameTaken(_path))
        {
            DiscardTemporary(_path);
            throw new IOException($"Nothing was created because a vault already exists at {_path}.");
        }
        catch
        {
            DiscardTemporary(_path);
            throw;
        }
    }

    /// <summary>Opens whichever slot the password decrypts, applies its policy and stores the result quietly (see
    /// the comment inside).</summary>
    private Opened? OpenAndApplyPolicy(PinnedSecret password)
    {
        lock (_sync)
        {
            Opened? match = OpenWithPolicy(password, out VaultImage candidate);
            if (match is null)
            {
                return null;
            }

            if (match.Wiped)
            {
                _pendingWipe = OtherSlot(match.Slot.SlotIndex);
            }

            // Every successful unlock rewrites the vault with the opened slot sealed under a new nonce, so a duress
            // unlock, which has to write, leaves the same modification time and temporary-file trace as a normal one.
            // The write is silent and best effort. When it fails (a file locked by antivirus or backup software,
            // read-only media, a full disk) the wallet still opens as usual, because an error here would make a
            // duress unlock look different from a normal one exactly when that matters most. It is not logged for
            // the same reason: a log line stamped at the duress unlock would tell the same story. A wipe that could
            // not be written stays pending (see _pendingWipe), and _image is left unchanged.
            if (PersistQuietly(candidate))
            {
                _image = candidate;
                _pendingWipe = null;
            }

            if (match.Wiped)
            {
                // The wiped slot's part of wallets.cache is not rewritten here. A normal unlock never writes that
                // file, so a write now would mark the unlock as a duress one in file times and journals. The part
                // is unreadable already (its keys came from the slot just destroyed), and the session drops it at its
                // next write of the cache (see OpenVault).
                ShredSiblingCopies();
            }

            return match;
        }
    }

    /// <summary>
    /// Returns the vault as it is on disk now, for an open session to write its slot into so that the other slot
    /// is kept byte for byte, with any pending wipe applied again. A file whose <paramref name="ownSlot"/> no longer
    /// has the session's salt is refused, since the vault was replaced (by a sync client, a restored copy or
    /// another vault) and writing into it would mix two vaults. A file with changed Argon2 settings is refused as
    /// well: the header is not covered by the slot tags, the session key was derived under the settings it opened
    /// with, and writing the new ones back would leave both slots unopenable, with each password reported wrong.
    /// So is a file whose <paramref name="ownSlot"/> differs in any byte from what this store last read or wrote:
    /// another session on the same slot (a second copy of the program, or another store in this one) re-sealed it
    /// with the same key and salt, and writing this session's profile over it would silently drop that session's
    /// changes, a payment record among them.
    /// </summary>
    private VaultImage CurrentImageForWrite(int ownSlot, ReadOnlySpan<byte> ownSalt)
    {
        VaultImage current = _image; // if the file was deleted under an open session, the copy in memory is written back
        if (File.Exists(_path))
        {
            try
            {
                current = ReadImage(_path);
            }
            catch (InvalidDataException ex)
            {
                throw new IOException("The vault file was changed while it was open. Lock the vault and unlock it again.", ex);
            }

            if (!current.SlotSalt(ownSlot).SequenceEqual(ownSalt) || current.Argon != _image.Argon
                || !current.SameSlotAs(_image, ownSlot))
            {
                throw new IOException("The vault file was replaced while it was open. Lock the vault and unlock it again.");
            }
        }

        if (_pendingWipe is int wipe)
        {
            current.FillRandom(wipe);
        }

        return current;
    }

    private VaultImage LoadCandidate()
    {
        if (File.Exists(_path))
        {
            try
            {
                return ReadImage(_path);
            }
            catch (IOException)
            {
                // The file is briefly unreadable, for instance locked by antivirus or backup software after Load.
                // The copy in memory is used instead, so a duress unlock still succeeds indistinguishably, while
                // ChangePassword still arms _pendingWipe, shreds the copies and then fails at Persist.
            }
        }

        return _image.Copy();
    }

    /// <summary>
    /// Opens whichever slot <paramref name="password"/> decrypts and applies its policy to a candidate copy of the
    /// vault, leaving <see cref="_image"/> untouched until the copy is stored. The policy covers wipe-on-duress
    /// (randomize the other slot and clear the flag, so the vault looks like a single-profile vault) and the
    /// re-seal of the opened slot under a new nonce. Both reuse the key already derived, so no extra Argon2 work
    /// happens. The caller stores and commits
    /// <paramref name="candidate"/>. Every operation that proves knowledge of a slot password passes through here,
    /// so wipe-on-duress fires on any use of the duress password and not only on unlock.
    /// </summary>
    private Opened? OpenWithPolicy(PinnedSecret password, out VaultImage candidate)
    {
        ArgumentNullException.ThrowIfNull(password);
        candidate = LoadCandidate();
        OpenedSlot? slot = candidate.TryOpen(password);
        if (slot is null)
        {
            return null;
        }

        try
        {
            WalletProfile profile = SlotContent.Deserialize(slot.Plaintext.Span, out _);

            bool hasWipeFlag = profile.WipeOtherSlotOnUnlock;
            if (hasWipeFlag)
            {
                profile.WipeOtherSlotOnUnlock = false; // the flag is used up
            }

            bool hasPendingWipe = _pendingWipe is int priorWipe && priorWipe != slot.SlotIndex;
            bool shouldWipe = hasWipeFlag || hasPendingWipe;

            // The slot is sealed again on every open (new nonce, existing key). A duress unlock has to write the
            // vault for the wipe, so a normal unlock writes it too and both look alike on disk.
            byte[] payload = SlotContent.Serialize(profile);
            try
            {
                if (shouldWipe)
                {
                    // The wipe never depends on the re-seal. A profile that fills its slot to the last byte with the
                    // flag set (only an engine caller can make one) no longer fits once the flag is cleared, so its
                    // slot is sealed again as it was, flag included, and the next open finds nothing left to wipe.
                    candidate.FillRandom(hasWipeFlag ? OtherSlot(slot.SlotIndex) : _pendingWipe!.Value);
                    candidate.ResealSlot(slot, payload.Length <= VaultImage.MaxPayloadBytes ? payload : slot.Plaintext.Span);
                }
                else if (payload.Length <= VaultImage.MaxPayloadBytes)
                {
                    candidate.ResealSlot(slot, payload);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }

            return new Opened(slot, profile, shouldWipe);
        }
        catch
        {
            slot.Dispose();
            throw;
        }
    }

    /// <summary>Writes <paramref name="image"/> and retries once, returning false without a trace when both
    /// attempts fail.</summary>
    private bool PersistQuietly(VaultImage image)
    {
        try
        {
            Persist(image);
            return true;
        }
        catch
        {
            try
            {
                Persist(image);
                return true;
            }
            catch
            {
                return false; // both attempts failed, and the failure stays silent
            }
        }
    }

    /// <summary>
    /// Destroys, after a duress wipe, the earlier copies of this vault that the app itself kept next to it
    /// (Settings, Restore keeps the replaced vault as "wallets.dat.replaced-*"). Those copies may still hold the
    /// profile the wipe just destroyed, and wiping the real wallet on this device would be an empty promise
    /// without this step. Exports saved elsewhere are out of reach. A copy that is the live vault under a second
    /// name, as an interrupted restore leaves, is only unlinked (see <see cref="AtomicReplace.ShredReplacedCopy"/>).
    /// </summary>
    private void ShredSiblingCopies()
    {
        try
        {
            string full = Path.GetFullPath(_path);
            string? dir = Path.GetDirectoryName(full);
            if (dir is null)
            {
                return;
            }

            foreach (string copy in Directory.EnumerateFiles(dir, Path.GetFileName(full) + ReplacedSuffix + "*"))
            {
                AtomicReplace.ShredReplacedCopy(copy, full);
            }

            string syncPath = ScanCache.PathFor(full);
            AtomicReplace.DiscardPrevious(full); // a leftover from an interrupted write, never the live vault
            AtomicReplace.DiscardPrevious(syncPath);
            SecureDelete.Discard(full + ".tmp"); // a write cut short may have left a whole earlier vault there
            SecureDelete.Discard(syncPath + ".tmp");
        }
        catch
        {
            // Silent and best effort, like the wipe itself.
        }
    }

    private void Persist(VaultImage image)
    {
        byte[] data = image.Serialize();
        string tmp = _path + ".tmp";

        try
        {
            // An earlier vault that a write cut short left under the temporary name is overwritten first, since
            // truncating it would leave its blocks, the other slot included, in free space. The bytes are then
            // written and flushed so they are durable before the file is swapped in.
            DiscardTemporary(_path);
            using (FileStream fs = RestrictedFiles.OpenWrite(tmp)) // owner-only, since the vault can be attacked offline
            {
                fs.Write(data, 0, data.Length);
                fs.Flush(flushToDisk: true);
            }
        }
        catch
        {
            DiscardTemporary(_path); // a half-written temporary file is not left behind
            throw;
        }

        // The atomic replace keeps a crash during the write from damaging the live vault, and the version it
        // displaces is overwritten in place instead of being left in free space. A failed swap still leaves a
        // complete vault.
        AtomicReplace.Replace(tmp, _path);
    }

    /// <summary>Holds a slot opened by a password after its policy ran in memory.</summary>
    private sealed record Opened(OpenedSlot Slot, WalletProfile Profile, bool Wiped);
}

/// <summary>Signals that the profile no longer fits in its vault slot.</summary>
public sealed class VaultFullException : IOException
{
    public VaultFullException()
        : base("The vault is full and cannot hold more wallets, contacts or notes. Remove some, then try again.")
    {
    }
}
