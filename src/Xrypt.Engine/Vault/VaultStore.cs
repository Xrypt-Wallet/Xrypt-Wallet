using System.Collections.Concurrent;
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
public sealed partial class VaultStore
{
    /// <summary>The message for a new password that would also open the other slot (see <see cref="RejectCollision"/>).</summary>
    internal const string CollisionMessage = "This vault cannot use that new password. Choose a different one.";

    /// <summary>The message for a vault file that is a link (see <see cref="Load"/>).</summary>
    internal const string LinkMessage = "The vault file is a link, which Xrypt does not open. Close Xrypt, put the vault file itself in its place, " +
        "and link the whole data folder instead.";

    private const string MissingMessage = "The vault file does not exist.";

    /// <summary>Test hook run just before the file of a new vault, whose keys are derived by then, or of a restored one is put
    /// in place.</summary>
    internal static readonly AsyncLocal<Action<string>?> BeforeCreatePlacedForTesting = new();

    /// <summary>Test hook called with each profile that a password opened.</summary>
    internal static readonly AsyncLocal<Action<WalletProfile>?> OpenedForTesting = new();

    private const string ReplacedSuffix = ".replaced-";

    /// <summary>
    /// The wipes that a duress unlock made in memory but could not write yet (antivirus or backup software holding
    /// the file, a full disk), per vault file. Every later write of that vault wipes the slot again until one
    /// succeeds, since a session saving its own slot from the file on disk would otherwise restore the wiped profile,
    /// and every password test treats the slot as wiped, so the password of the wiped profile opens nothing.
    ///
    /// They are kept for the life of the process rather than per store, because the app loads a new store for every
    /// unlock attempt and every Settings check: a store loaded after a lock must still refuse the wiped password. Each
    /// names its slot and the salt that slot had, so it never touches a slot already overwritten or a different vault
    /// restored under the same name. Nothing about them is written to disk, since a mark there would tell an examiner
    /// that a duress unlock happened; <see cref="FinishPendingDuressWork"/> writes them as the app exits, and one still
    /// pending when the process is killed is lost.
    /// </summary>
    private static readonly ConcurrentDictionary<string, PendingWipe> PendingWipes = new(PathKeys);

    /// <summary>The earlier versions of a vault file (kept copies, <c>&lt;vault&gt;.replaced-*</c>, and the displaced
    /// version) that a duress wipe could not remove yet, because another program held one open. Only those are tried
    /// again, at every later unlock attempt and write of that vault and as the app exits, so a copy that a later
    /// restore keeps is left alone. The lifetime and the reason are those of <see cref="PendingWipes"/>.</summary>
    private static readonly ConcurrentDictionary<string, LeftCopies> PendingShreds = new(PathKeys);

    /// <summary>
    /// The turns at each vault file, for all stores of it in this process. An unlock, a password change, a save and a restore
    /// each read the file, work on what they read (an unlock for seconds) and write the whole of it back. Only one at a time
    /// does that, from the read to the write: the app can leave an unlock behind that is still at work when the next one
    /// starts, and an older image written last would undo the newer one, the wipe of a duress unlock or a password change.
    /// </summary>
    private static readonly ConcurrentDictionary<string, Turn> Turns = new(PathKeys);

    private readonly string _path;
    private readonly Turn _turn; // taken before _sync
    private readonly object _sync = new();
    private VaultImage _image;
    private int _writesSeen; // Turn.Writes when _image was read or written

    private VaultStore(string path, VaultImage image, int? writesSeen = null)
    {
        _path = path;
        _image = image;
        _turn = TurnAt(path);
        _writesSeen = writesSeen ?? _turn.Writes;
    }

    /// <summary>The lock of one vault file, and how often the file was written or destroyed.</summary>
    private sealed class Turn
    {
        public int Writes;
    }

    /// <summary>Returns the lock under which the vault file at <paramref name="path"/> is read, changed and written.</summary>
    private static Turn TurnAt(string path) => Turns.GetOrAdd(Path.GetFullPath(path), static _ => new Turn());

    /// <summary>Runs <paramref name="destroy"/>, which removes the vault at <paramref name="path"/>, when no store is at work on
    /// it. A store loaded before does not write it back afterwards.</summary>
    internal static void DestroyInTurn(string path, Action destroy)
    {
        Turn turn = TurnAt(path);
        lock (turn)
        {
            turn.Writes++;
            destroy();
        }
    }

    /// <summary>Gets whether another store wrote the vault, or it was destroyed, after this one read it. The image in memory must
    /// not take the place of the file then.</summary>
    private bool IsOutdated => _writesSeen != _turn.Writes;

    /// <summary>Compares vault paths the way the file system does: Linux is case-sensitive, Windows and macOS are not.</summary>
    private static StringComparer PathKeys => OperatingSystem.IsLinux() ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase;

    /// <summary>Gets the key of this vault in the pending-work registries.</summary>
    private string Key => Path.GetFullPath(_path);

    /// <summary>Gets the slot a pending wipe will destroy, or null when none is pending.</summary>
    private int? PendingWipeSlot => PendingWipes.TryGetValue(Key, out PendingWipe? pending) ? pending.Slot : null;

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

    /// <summary>Returns whether a vault file is at <paramref name="path"/>. A link counts even when the file it points to is out
    /// of reach (a drive that is not there), so that <see cref="Load"/> says what is wrong instead of a setup being offered.</summary>
    public static bool Exists(string path) =>
        File.Exists(path) || (!string.IsNullOrWhiteSpace(path) && new FileInfo(path).LinkTarget is not null);

    /// <summary>Returns whether a password belongs to something at <paramref name="path"/>: a vault, or the recovery copy of one
    /// that is missing, which the lock screen restores.</summary>
    public static bool IsLockedHere(string path) => Exists(path) || IsMissingWithRecovery(path);

    /// <summary>Loads what <see cref="IsLockedHere"/> found, for <see cref="CheckPassword"/> only.</summary>
    public static VaultStore LoadForPasswordCheck(string path) =>
        IsMissingWithRecovery(path) ? new VaultStore(path, LoadRecovery(path)) : Load(path);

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
    /// Finishes a swap that was cut short. ReplaceFile on Windows renames the live vault aside before it renames the new
    /// one into place, so a stop in between (a crash, a power cut) leaves nothing at
    /// <paramref name="vaultPath"/>: the new vault waits as <c>&lt;vault&gt;.tmp</c>, complete and flushed, and the
    /// old one as <c>&lt;vault&gt;.prev</c> (or, for a restore, as <c>&lt;vault&gt;.replaced-*</c>). Without this the
    /// program would offer to set up a vault, and setting one up overwrites both. When no vault exists, a displaced
    /// version waits beside it as in that state, and the temporary file reads as a vault, the temporary file is moved
    /// into place, and the displaced version is then cleared as the swap would have cleared it. Beside a whole vault the
    /// displaced version is cleared as well: a stop just after the swap leaves it, and after a duress wipe it holds the
    /// wiped profile, after a password change the old password. Anything else (a temporary file alone, which a destroy or a
    /// first setup cut short can leave) stays as it is. Call it before deciding that no vault exists. Best effort; it never
    /// throws.
    /// </summary>
    public static void RecoverInterruptedSwap(string vaultPath) => RecoverInterruptedSwap(vaultPath, loneTemporary: false);

    /// <summary>
    /// As <see cref="RecoverInterruptedSwap(string)"/>, and with <paramref name="loneTemporary"/> set a whole vault
    /// under the temporary name is put back even with no displaced version beside it. Setting up a vault uses that: a
    /// swap whose fallback kept no second name leaves exactly that state, and the setup would otherwise shred the only
    /// copy. A start does not, because a destroy cut short is resumed only after it.
    /// </summary>
    private static void RecoverInterruptedSwap(string vaultPath, bool loneTemporary)
    {
        ArgumentException.ThrowIfNullOrEmpty(vaultPath);
        string full = Path.GetFullPath(vaultPath);
        string tmp = full + ".tmp";
        lock (TurnAt(full)) // a store at work has a temporary file as well, which is not a leftover
        {
            try
            {
                if (IsNameTaken(full))
                {
                    if (IsNameTaken(AtomicReplace.PreviousPath(full)))
                    {
                        ReadImage(full); // throws for a damaged vault, whose displaced version may be the last good one
                        AtomicReplace.DiscardPrevious(full);
                    }

                    return;
                }

                if (!File.Exists(tmp) || SecureDelete.IsLink(new FileInfo(tmp)))
                {
                    return;
                }

                bool displacedWaits = File.Exists(AtomicReplace.PreviousPath(full))
                    || Directory.EnumerateFiles(Path.GetDirectoryName(full)!, Path.GetFileName(full) + ReplacedSuffix + "*").Any();
                if (!displacedWaits && !loneTemporary)
                {
                    return;
                }

                ReadImage(tmp); // throws unless it is a whole vault
                File.Move(tmp, full, overwrite: false);
                AtomicReplace.DiscardPrevious(full);
            }
            catch
            {
                // Nothing is lost: the files stay as they were, and a later start tries again.
            }
        }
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

    /// <summary>
    /// Returns the copies of earlier vaults that a restore, or a new vault in place of a missing one, kept beside the vault at
    /// <paramref name="vaultPath"/> under a dated name (<see cref="UnusedReplacedPath(string)"/>), by name. The recovery
    /// copy is not one of them. Beside the vault in use, such a copy shows which slots changed since it was made.
    /// </summary>
    public static IReadOnlyList<string> KeptCopies(string vaultPath)
    {
        ArgumentException.ThrowIfNullOrEmpty(vaultPath);
        string full = Path.GetFullPath(vaultPath);
        string prefix = Path.GetFileName(full) + ReplacedSuffix;
        try
        {
            return [.. Directory.EnumerateFiles(Path.GetDirectoryName(full)!, prefix + "*")
                .Where(file => KeptCopyDate().IsMatch(Path.GetFileName(file)[prefix.Length..]))
                .Order(StringComparer.Ordinal)];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    /// <summary>
    /// Overwrites and deletes the <see cref="KeptCopies"/> (see <see cref="AtomicReplace.ShredReplacedCopy"/>). A copy with
    /// another name elsewhere is only unlinked, since that name is a backup of the user's. Call it only when the user asked for
    /// it. The vault and its recovery copy are not touched, and nothing is deleted while the vault itself cannot be read, since
    /// a copy may then be the last one.
    /// </summary>
    /// <exception cref="IOException">The vault cannot be read, and nothing was deleted; or a copy is still there because another
    /// program holds it.</exception>
    /// <exception cref="InvalidDataException">The vault is damaged, and nothing was deleted.</exception>
    public static void DeleteKeptCopies(string vaultPath)
    {
        IReadOnlyList<string> copies = KeptCopies(vaultPath);
        ReadImage(vaultPath);
        foreach (string copy in copies)
        {
            AtomicReplace.ShredReplacedCopy(copy, vaultPath, spareOtherNames: true);
        }

        if (copies.Any(IsNameTaken))
        {
            throw new IOException("Another program holds a copy open. Close that program and try again.");
        }
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"^[0-9]{8}-[0-9]{6}(-[0-9]{1,3})?\z")]
    private static partial System.Text.RegularExpressions.Regex KeptCopyDate();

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

        RecoverInterruptedSwap(path, loneTemporary: true); // a vault a cut-short swap left as the temporary file is never overwritten as a leftover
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
        lock (store._turn)
        {
            store.PersistNew(image);
        }

        return store;
    }

    /// <exception cref="IOException">The file cannot be read, or its name is a link (<see cref="LinkMessage"/>).</exception>
    public static VaultStore Load(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("No vault path was given.", nameof(path));
        }

        // Refused before any password is tried, so the words are the same for each. The first write would put a file in the
        // place of the link, and the one it points to would stay as it is from then on, out of reach of saves and of a wipe.
        // Only a link counts: other reparse points (a file of a cloud folder) are ordinary files here.
        if (new FileInfo(path).LinkTarget is not null)
        {
            throw new IOException(LinkMessage);
        }

        if (!File.Exists(path))
        {
            throw new FileNotFoundException(MissingMessage, path);
        }

        int writes = Volatile.Read(ref TurnAt(path).Writes); // before the file, so that a write in between counts as a later one
        return new VaultStore(path, ReadImage(path), writes);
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
            match.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Seals the profile that <paramref name="currentPassword"/> opens under <paramref name="newPassword"/>. It works
    /// the same for either slot, so a password change under coercion says nothing about which profile it belongs
    /// to. Pass the same persistent limiter used at unlock and handle its verdict, including DestroyDue.
    /// </summary>
    /// <exception cref="ArgumentException">The new password is empty or would also open the other slot; the
    /// message is deliberately neutral.</exception>
    public PasswordCheck ChangePassword(PinnedSecret currentPassword, PinnedSecret newPassword, AttemptLimiter limiter)
    {
        ArgumentNullException.ThrowIfNull(limiter);
        ArgumentNullException.ThrowIfNull(newPassword);
        if (newPassword.Length == 0)
        {
            throw new ArgumentException("Enter a new password; it cannot be empty.", nameof(newPassword));
        }

        PinnedSecret.RejectUnstorable(newPassword, nameof(newPassword));
        VaultImage.ValidateChangeWork(_image.Argon); // before the count and before any derivation
        return limiter.Check(currentPassword, password => ChangePasswordCore(password, newPassword));
    }

    private bool ChangePasswordCore(PinnedSecret currentPassword, PinnedSecret newPassword)
    {
        lock (_turn)
        lock (_sync)
        {
            Opened? match = OpenWithPolicy(currentPassword, out VaultImage candidate);
            if (match is null)
            {
                return false;
            }

            using (match)
            {
                // The pending wipe is armed and the kept copies shredded as soon as the duress password is proven,
                // before validation or the disk write can throw and lose them. The recovery copy goes with the write, at the
                // same step for every password. The wiped profile's part of wallets.cache goes with the rekey below, which
                // rewrites that file for every password change.
                ArmPendingWipe(match);
                ClearSiblingCopies(match.Wiped, keepRecovery: true);
                VaultImage unlocked = candidate.Copy(); // what an unlock with the current password writes
                PinnedSecret? newKey = null;
                try
                {
                    RejectCollision(candidate, newPassword, match.Slot.SlotIndex);
                    newKey = SealUnderNewPassword(candidate, match.Slot.SlotIndex, newPassword, match.Profile);
                    Persist(candidate, wipes: match.Wiped, passwordChange: true);
                }
                catch
                {
                    // The password stays. The one typed was right all the same, so the files are left as an unlock with it
                    // leaves them, in the same steps for every password. A wipe that only waited in memory would be lost
                    // with the process.
                    newKey?.Dispose();
                    StoreOpened(match, unlocked);
                    throw;
                }

                using (newKey)
                {
                    _image = candidate;
                    SettlePendingWipe(candidate);
                    ClearSiblingCopies(match.Wiped); // the version a wipe displaced still holds the profile it destroyed

                    // The slot now has a new key, so what Keep sync progress stored for this profile is sealed again under
                    // it, as an open session's password change does; otherwise every wallet would rescan once without
                    // explanation. When a duress wipe just destroyed the other profile, its region goes as well.
                    ScanCache.Rekey(ScanCache.PathFor(_path), match.Slot.SlotIndex, match.Slot.Key, newKey, match.Profile.Wallets, discardOther: match.Wiped);
                    return true;
                }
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
            // A wipe that could not be written yet still holds here: the wiped profile's password checks as wrong.
            VaultImage image = _image;
            if (PendingWipeSlot is not null)
            {
                image = _image.Copy();
                ApplyPendingWipe(image);
            }

            using OpenedSlot? opened = image.TryOpen(password);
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
        lock (_turn)
        lock (_sync)
        {
            VaultImage current = CurrentImageForWrite(slotIndex, salt, out bool appliedPendingWipe);
            if (payload.Length > VaultImage.MaxPayloadBytes)
            {
                throw new VaultFullException();
            }

            current.SealSlot(slotIndex, key, salt, payload);
            Persist(current, wipes: appliedPendingWipe);
            _image = current;
            SettlePendingWipe(current);
            RefreshCopies(appliedPendingWipe);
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
            ApplyPendingWipe(copy);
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
        lock (_turn)
        lock (_sync)
        {
            VaultImage current = CurrentImageForWrite(slotIndex, sessionSalt, out bool appliedPendingWipe);
            using PinnedSecret? written = payload is null ? WrittenPayload(current, slotIndex, sessionKey) : null;
            ReadOnlySpan<byte> content = payload is not null ? payload : written!.Span;
            if (content.Length > VaultImage.MaxPayloadBytes)
            {
                throw new VaultFullException();
            }

            current.SealSlot(slotIndex, newKey, newSalt, content);
            Persist(current, wipes: appliedPendingWipe, passwordChange: true);
            _image = current;
            SettlePendingWipe(current);
            if (!appliedPendingWipe)
            {
                RetryPendingShreds();
            }

            ClearSiblingCopies(appliedPendingWipe); // the version a wipe displaced still holds the profile it destroyed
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
            bytes = VaultImage.ReadFile(path);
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
        (a.Mnemonic.Length > 0 && WalletCredentials.SameSeedWords(a.Mnemonic, b.Mnemonic))
        || (a.Address.Length > 0 && string.Equals(a.Address.Trim(), b.Address.Trim(), StringComparison.Ordinal));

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

        // Renamed before the temporary file exists: with both there, a start after a stop in between takes the copy for the
        // version the temporary file displaced, and the new vault then replaces it.
        string? keptCopy = KeepRecoveryOfMissingVault(_path);
        try
        {
            DiscardTemporary(_path); // an earlier vault left there by a write cut short is overwritten, not truncated
            using (FileStream fs = RestrictedFiles.OpenWrite(tmp)) // owner-only, since the vault can be attacked offline
            {
                fs.Write(data, 0, data.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tmp, _path, overwrite: false);
            _writesSeen = ++_turn.Writes;
            AtomicReplace.DiscardPrevious(_path, requireDurable: false); // clears an earlier vault's leftover from an interrupted write; nothing newer than it is lost
        }
        catch (IOException) when (IsNameTaken(_path))
        {
            DiscardTemporary(_path);
            PutRecoveryBack(_path, keptCopy);
            throw new IOException($"Nothing was created because a vault already exists at {_path}.");
        }
        catch
        {
            DiscardTemporary(_path);
            PutRecoveryBack(_path, keptCopy);
            throw;
        }
    }

    /// <summary>Opens whichever slot the password decrypts, applies its policy and stores the result quietly (see
    /// the comment inside).</summary>
    private Opened? OpenAndApplyPolicy(PinnedSecret password)
    {
        lock (_turn)
        lock (_sync)
        {
            RetryPendingShreds();
            Opened? match = OpenWithPolicy(password, out VaultImage candidate);
            if (match is null)
            {
                return null;
            }

            StoreOpened(match, candidate);
            return match;
        }
    }

    /// <summary>Writes what an unlock changed, and finishes the wipe when the password caused one. The vault on disk is
    /// still as it was before the unlock.</summary>
    private void StoreOpened(Opened match, VaultImage candidate)
    {
        lock (_sync)
        {
            // The recovery copy is replaced before the vault, in the same steps for every password. The file system keeps the
            // times of these steps, so a copy that only a wipe removed first would show the wipe for as long as the files
            // stay. For the wipe, the earlier copies go before the write below, which uses up the flag that started this. A
            // stop in between (a kill, a power cut) then leaves the flag set, and the next use of the password finishes the
            // wipe; the other way round it would leave copies that nothing would ever remove. For every unlock, a whole vault
            // is on the disk at each moment: the old one while the copy is replaced, and the new copy while the vault is.
            ArmPendingWipe(match);
            bool copied = TrySaveRecovery(candidate);
            ClearSiblingCopies(match.Wiped, keepRecovery: copied);

            // Every successful unlock rewrites the vault with the opened slot sealed under a new nonce, so a duress
            // unlock, which has to write, leaves the same modification time and temporary-file trace as a normal one.
            // The write is silent and best effort. When it fails (a file locked by antivirus or backup software, a disk
            // that fills up) the wallet still opens as usual, because an error here would make a
            // duress unlock look different from a normal one exactly when that matters most. It is not logged for
            // the same reason: a log line stamped at the duress unlock would tell the same story. A wipe that could
            // not be written stays pending (see PendingWipes), and _image is left unchanged.
            bool written = PersistQuietly(candidate, wipes: match.Wiped);
            if (written)
            {
                _image = candidate;
                SettlePendingWipe(candidate);
            }

            // The version a wipe displaced still holds the wiped profile. The wiped slot's part of wallets.cache is not
            // rewritten here. A normal unlock never writes that file, so a write now would mark the unlock as a duress one in
            // file times and journals. The part is unreadable already (its keys came from the slot just destroyed), and the
            // session drops it at its next write of the cache (see OpenVault).
            ClearSiblingCopies(match.Wiped, keepRecovery: copied);
            if (!written)
            {
                TryPutRecoveryBack(match.Wiped, candidate);
            }
            else if (!copied)
            {
                TrySaveRecovery();
            }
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
    private VaultImage CurrentImageForWrite(int ownSlot, ReadOnlySpan<byte> ownSalt, out bool appliedPendingWipe)
    {
        VaultImage current = _image; // if the file was deleted under an open session, the copy in memory is written back
        if (IsOutdated && !File.Exists(_path))
        {
            throw new IOException("The vault file was replaced while it was open. Lock the vault and unlock it again.");
        }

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

        appliedPendingWipe = ApplyPendingWipe(current);
        return current;
    }

    /// <summary>Finishes a write of the vault: the recovery copy is made equal to it. When the write carried a pending wipe, the
    /// version it displaced still holds the profile that was wiped, so the earlier versions are destroyed as after the wipe
    /// itself (also when the folder could not be flushed), after the copy, so that the copy is replaced in the steps of any
    /// other save; otherwise what an earlier wipe left is tried again.</summary>
    private void RefreshCopies(bool appliedPendingWipe)
    {
        if (!appliedPendingWipe)
        {
            RetryPendingShreds();
        }

        bool copied = TrySaveRecovery();
        ClearSiblingCopies(appliedPendingWipe, keepRecovery: copied);
        if (!copied)
        {
            TrySaveRecovery();
        }
    }

    private VaultImage LoadCandidate()
    {
        if (File.Exists(_path))
        {
            try
            {
                return ReadImage(_path);
            }
            catch (IOException) when (!IsOutdated)
            {
                // The file is briefly unreadable, for instance locked by antivirus or backup software after Load.
                // The copy in memory is used instead, so a duress unlock still succeeds indistinguishably, while
                // ChangePassword still arms the pending wipe, shreds the copies and then fails at Persist. A copy that is out
                // of date is not used: no password is tried then, whichever it is.
            }
        }
        else if (IsOutdated)
        {
            throw new FileNotFoundException(MissingMessage, _path); // destroyed since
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
    private Opened? OpenWithPolicy(PinnedSecret password, out VaultImage candidate, VaultImage? recovery = null)
    {
        ArgumentNullException.ThrowIfNull(password);
        candidate = recovery ?? LoadCandidate();

        // A wipe that could not be written yet is applied before any password is tried, so the password of the profile
        // it destroys opens nothing, here or in a store loaded later, just as after a wipe that reached the disk.
        bool pendingApplied = ApplyPendingWipe(candidate);
        OpenedSlot? slot = candidate.TryOpen(password);
        if (slot is null)
        {
            return null;
        }

        // The tag verified, so the password is proven even when the payload turns out unreadable below (a newer
        // payload version): that error must not count as a wrong password.
        AttemptLimiter.VerifiedSlot();
        try
        {
            WalletProfile profile = SlotContent.Deserialize(slot.Plaintext.Span, out _);
            OpenedForTesting.Value?.Invoke(profile);

            bool hasWipeFlag = profile.WipeOtherSlotOnUnlock;
            if (hasWipeFlag)
            {
                profile.WipeOtherSlotOnUnlock = false; // the flag is used up
            }

            // Only a pending wipe that matched this file counts, so a different vault restored under the same name
            // never loses a slot to it.
            int? pendingSlot = pendingApplied ? PendingWipeSlot : null;
            bool hasPendingWipe = pendingSlot is int priorWipe && priorWipe != slot.SlotIndex;
            bool shouldWipe = hasWipeFlag || hasPendingWipe;
            int wipeSlot = hasWipeFlag ? OtherSlot(slot.SlotIndex) : pendingSlot ?? OtherSlot(slot.SlotIndex);

            // The salt the wiped slot had, so that a wipe that cannot be written now stays tied to that slot (see
            // PendingWipes). A pending wipe applied above already changed it and keeps the salt it was armed with.
            byte[]? wipedSalt = hasWipeFlag && !hasPendingWipe ? candidate.SlotSalt(wipeSlot).ToArray() : null;

            // The slot is sealed again on every open (new nonce, existing key). A duress unlock has to write the
            // vault for the wipe, so a normal unlock writes it too and both look alike on disk.
            byte[] asOpened = candidate.GetSlotBytes(slot.SlotIndex);
            byte[] payload = SlotContent.Serialize(profile);
            try
            {
                if (shouldWipe)
                {
                    // The wipe never depends on the re-seal. A profile that fills its slot to the last byte with the
                    // flag set (only an engine caller can make one) no longer fits once the flag is cleared, so its
                    // slot is sealed again as it was, flag included, and the next open finds nothing left to wipe.
                    candidate.FillRandom(wipeSlot);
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

            return new Opened(slot, profile, shouldWipe, wipeSlot, wipedSalt, asOpened, candidate.GetSlotBytes(slot.SlotIndex));
        }
        catch
        {
            slot.Dispose();
            throw;
        }
    }

    /// <summary>Writes <paramref name="image"/> and retries once, returning false without a trace when both
    /// attempts fail. <paramref name="wipes"/> is that of <see cref="Persist"/>.</summary>
    private bool PersistQuietly(VaultImage image, bool wipes)
    {
        try
        {
            Persist(image, wipes);
            return true;
        }
        catch
        {
            try
            {
                Persist(image, wipes);
                return true;
            }
            catch
            {
                return false; // both attempts failed, and the failure stays silent
            }
        }
    }

    /// <summary>Runs <see cref="ShredSiblingCopies"/> when a password <paramref name="wiped"/>. Every other password looks for
    /// the same copies and leaves them, because the folder keeps the time when it was last listed.</summary>
    private void ClearSiblingCopies(bool wiped, bool keepRecovery = false)
    {
        if (wiped)
        {
            ShredSiblingCopies(_path, keepRecovery: keepRecovery);
            return;
        }

        try
        {
            _ = SiblingCopies(Key);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Nothing was to be done.
        }
    }

    /// <summary>Returns every copy of the vault at <paramref name="full"/> beside it, dated ones and the recovery copy.</summary>
    private static string[] SiblingCopies(string full) =>
        Path.GetDirectoryName(full) is { } dir ? Directory.GetFiles(dir, Path.GetFileName(full) + ReplacedSuffix + "*") : [];

    /// <summary>
    /// Destroys, after a duress wipe, the earlier copies of the vault at <paramref name="path"/> that the app itself
    /// kept next to it (Settings, Restore keeps the replaced vault as "wallets.dat.replaced-*"), its displaced version
    /// and leftover temporary files. Those may still hold the profile the wipe just destroyed, and wiping the real
    /// wallet on this device would be an empty promise without this step. Exports saved elsewhere are out of reach. A
    /// copy that is the live vault under a second name, as an interrupted restore leaves, is only unlinked (see
    /// <see cref="AtomicReplace.ShredReplacedCopy"/>). With <paramref name="retry"/>, only what an earlier call left is
    /// tried again. With <paramref name="keepRecovery"/>, the recovery copy stays, because the caller wrote it without the
    /// wiped profile or takes care of it. Whatever is still there afterwards is recorded in <see cref="PendingShreds"/>.
    /// </summary>
    private static void ShredSiblingCopies(string path, LeftCopies? retry = null, bool keepRecovery = false)
    {
        string full = Path.GetFullPath(path);
        LeftCopies? left = retry ?? new LeftCopies(null, IsPreviousLeft: true); // pending if this stops part way
        try
        {
            string[] copies = retry?.Copies ?? [.. SiblingCopies(full).Where(copy => !keepRecovery || !PathKeys.Equals(copy, RecoveryPath(full)))];
            foreach (string copy in copies)
            {
                AtomicReplace.ShredReplacedCopy(copy, full);
            }

            // The displaced versions go even when the folder could not be flushed (see AtomicReplace.Replace): after a
            // wipe, an earlier vault holding the wiped profile weighs more than one that a power cut could need back. A
            // retry takes the vault's displaced version only when the wipe left one there, since a later write may
            // have put a newer version under that name, which waits for a folder flush like any other.
            bool takesPrevious = retry is null || retry.IsPreviousLeft;
            if (takesPrevious)
            {
                AtomicReplace.DiscardPrevious(full, requireDurable: false); // a leftover from an interrupted write, never the live vault
            }

            if (retry is null)
            {
                string syncPath = ScanCache.PathFor(full);
                AtomicReplace.DiscardPrevious(syncPath, requireDurable: false);
                SecureDelete.Discard(full + ".tmp"); // a write cut short may have left a whole earlier vault there
                SecureDelete.Discard(syncPath + ".tmp");
            }

            // A copy that another program holds open (a backup tool reading it) survives the overwrite, and the live
            // vault no longer carries the flag that started this, so what is left is recorded and tried again.
            string[] stillThere = [.. copies.Where(IsNameTaken)];
            bool isPreviousLeft = takesPrevious && File.Exists(AtomicReplace.PreviousPath(full));
            left = stillThere.Length > 0 || isPreviousLeft ? new LeftCopies(stillThere, isPreviousLeft) : null;
        }
        catch
        {
            // Silent and best effort, like the wipe itself.
        }
        finally
        {
            if (left is not null)
            {
                PendingShreds[full] = left;
            }
            else
            {
                PendingShreds.TryRemove(full, out _);
            }
        }
    }

    /// <summary>Writes <paramref name="image"/> in place of the vault file. <paramref name="wipes"/> is set when the
    /// write carries a duress wipe: the version it displaces still holds the wiped profile, so it is overwritten at once
    /// even where the folder flush fails (see <see cref="AtomicReplace.Replace"/>).</summary>
    private void Persist(VaultImage image, bool wipes, bool passwordChange = false)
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
        if (passwordChange)
        {
            try
            {
                DiscardRecovery(_path); // a recovery copy must never preserve a revoked password
            }
            catch
            {
                DiscardTemporary(_path);
                throw;
            }
        }

        AtomicReplace.Replace(tmp, _path, requireDurable: !wipes);
        _writesSeen = ++_turn.Writes; // the caller holds this image from here on
    }

    /// <summary>Holds a slot opened by a password after its policy ran in memory. <paramref name="WipedSalt"/> is the
    /// salt the wiped slot had when this open is the duress unlock that wipes it, and null otherwise.
    /// <paramref name="AsOpened"/> and <paramref name="Resealed"/> are the bytes of the opened slot before and after its
    /// re-seal.</summary>
    private sealed record Opened(OpenedSlot Slot, WalletProfile Profile, bool Wiped, int WipedSlot, byte[]? WipedSalt, byte[] AsOpened, byte[] Resealed) : IDisposable
    {
        /// <summary>Clears the slot, and the secrets of a profile that stays open for nobody.</summary>
        public void Dispose()
        {
            Slot.Dispose();
            Profile.WipeSecrets();
        }
    }

    /// <summary>Holds a wipe that could not be written yet: the slot, and the salt it had when the wipe was made. The slot
    /// of the password that wiped is held too (both as ciphertext): <paramref name="AsOpened"/> still has the wipe flag, and
    /// <paramref name="Resealed"/> takes its place when the wipe is written.</summary>
    private sealed record PendingWipe(int Slot, byte[] Salt, byte[] AsOpened, byte[] Resealed);

    /// <summary>Holds what a duress wipe could not remove yet: the kept copies still there (null when a failure left
    /// that unknown, so every kept copy is tried again) and whether the displaced version is.</summary>
    private sealed record LeftCopies(string[]? Copies, bool IsPreviousLeft);

    /// <summary>Records the wipe of a duress unlock as pending until a write of it succeeds (see
    /// <see cref="PendingWipes"/>). A re-applied pending wipe is already recorded.</summary>
    private void ArmPendingWipe(Opened match)
    {
        if (match.Wiped && match.WipedSalt is { } salt)
        {
            PendingWipes[Key] = new PendingWipe(match.WipedSlot, salt, match.AsOpened, match.Resealed);
        }
    }

    /// <summary>Wipes the pending slot in <paramref name="image"/> when that slot still has the salt the wipe was made
    /// with, and returns whether it did. A slot with another salt was overwritten already or belongs to a different
    /// vault, and is left alone.</summary>
    private bool ApplyPendingWipe(VaultImage image)
    {
        if (PendingWipes.TryGetValue(Key, out PendingWipe? pending) && image.SlotSalt(pending.Slot).SequenceEqual(pending.Salt))
        {
            image.FillRandom(pending.Slot);
            return true;
        }

        return false;
    }

    /// <summary>Clears the pending wipe once <paramref name="written"/>, now on disk, no longer holds its slot.</summary>
    private void SettlePendingWipe(VaultImage written)
    {
        if (PendingWipes.TryGetValue(Key, out PendingWipe? pending) && !written.SlotSalt(pending.Slot).SequenceEqual(pending.Salt))
        {
            PendingWipes.TryRemove(new KeyValuePair<string, PendingWipe>(Key, pending));
        }
    }

    /// <summary>Tries again to remove what a duress wipe of this vault could not remove.</summary>
    private void RetryPendingShreds() => RetryPendingShreds(_path);

    /// <summary>Tries again to remove what a duress wipe of the vault at <paramref name="path"/> could not remove.</summary>
    private static void RetryPendingShreds(string path)
    {
        string full = Path.GetFullPath(path);
        if (PendingShreds.TryGetValue(full, out LeftCopies? left))
        {
            ShredSiblingCopies(full, left);
        }
    }

    /// <summary>
    /// Finishes, as the app exits, the duress work that could not be written yet in this process: each pending wipe
    /// is written into its vault file, and the earlier versions that a wipe could not remove are removed. Call it
    /// after the open sessions are closed. Silent and best effort, like the wipe itself; it never throws.
    /// </summary>
    public static void FinishPendingDuressWork()
    {
        foreach (string path in PendingWipes.Keys.Concat(PendingShreds.Keys).Distinct(PathKeys).ToList())
        {
            FinishPendingDuressWork(path);
        }
    }

    /// <summary>Does what <see cref="FinishPendingDuressWork()"/> does, for the vault at <paramref name="path"/> alone.</summary>
    internal static void FinishPendingDuressWork(string path)
    {
        string full = Path.GetFullPath(path);
        lock (TurnAt(full))
        {
            try
            {
                if (PendingWipes.ContainsKey(full))
                {
                    WritePendingWipe(full);
                }
            }
            catch
            {
                // Silent, like the wipe itself.
            }

            try
            {
                RetryPendingShreds(full);
            }
            catch
            {
                // Silent, like the wipe itself.
            }
        }
    }

    /// <summary>Writes the pending wipe of the vault at <paramref name="path"/> into the file. A file whose slot no
    /// longer has the salt the wipe was made with (overwritten already, or another vault restored under the name) has
    /// nothing left to wipe, and the pending wipe is dropped.</summary>
    private static void WritePendingWipe(string path)
    {
        if (!File.Exists(path))
        {
            PendingWipes.TryRemove(path, out _);
            return;
        }

        VaultStore store = Load(path);
        lock (store._sync)
        {
            VaultImage image = store._image.Copy();
            PendingWipes.TryGetValue(path, out PendingWipe? pending);
            if (!store.ApplyPendingWipe(image))
            {
                PendingWipes.TryRemove(path, out _);
                return;
            }

            // The flag that caused the wipe is used up with it. Left on disk, it would show whoever has the duress password
            // that a wipe happened. A slot written since then no longer has it and stays as it is.
            if (pending is not null && image.GetSlotBytes(OtherSlot(pending.Slot)).AsSpan().SequenceEqual(pending.AsOpened))
            {
                image.SetResealedSlot(OtherSlot(pending.Slot), pending.Resealed);
            }

            if (store.PersistQuietly(image, wipes: true))
            {
                store._image = image;
                store.SettlePendingWipe(image);
                store.RefreshCopies(appliedPendingWipe: true);
            }
        }
    }

    /// <summary>Forgets the duress work still pending for the vault at <paramref name="path"/>, as a new process would
    /// start without it; used by tests.</summary>
    internal static void ForgetPendingDuressWorkForTesting(string path)
    {
        string full = Path.GetFullPath(path);
        PendingWipes.TryRemove(full, out _);
        PendingShreds.TryRemove(full, out _);
    }

    /// <summary>Returns whether a wipe of the vault at <paramref name="path"/> waits to be written, and whether earlier
    /// versions wait to be removed; used by tests.</summary>
    internal static (bool Wipe, bool Shreds) PendingDuressWorkForTesting(string path)
    {
        string full = Path.GetFullPath(path);
        return (PendingWipes.ContainsKey(full), PendingShreds.ContainsKey(full));
    }
}

/// <summary>Signals that the profile no longer fits in its vault slot.</summary>
public sealed class VaultFullException : IOException
{
    public VaultFullException()
        : base("The vault is full and cannot hold more wallets, contacts or notes. Remove some, then try again.")
    {
    }
}
