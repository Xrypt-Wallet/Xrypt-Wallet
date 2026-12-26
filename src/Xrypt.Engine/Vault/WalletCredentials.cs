using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Xrypt.Engine.Vault;

public enum MoneroNetwork
{
    Mainnet = 0,
    Stagenet = 1,
    Testnet = 2,
}

/// <summary>Describes how a wallet is restored, which also determines what it can do.</summary>
public enum WalletKind
{
    /// <summary>Restored from the 25-word mnemonic seed, with full spending ability.</summary>
    Seed = 0,

    /// <summary>Restored from the address, private view key and private spend key, with full spending ability.</summary>
    Keys = 1,

    /// <summary>Restored from the address and private view key alone. It sees incoming payments but cannot spend,
    /// and since it cannot see its own spends either, its balance may read too high.</summary>
    ViewOnly = 2,
}

/// <summary>
/// Holds one wallet's secrets and the small amount of metadata that has to outlive a lock. It is stored inside an
/// encrypted vault slot as part of a <see cref="WalletProfile"/>. Only the keys are kept, not chain data: the
/// Monero wallet files are never persisted, but restored into a temporary folder at unlock and shredded at lock.
/// For that reason state the wallet file would usually hold (subaddress counts, labels, transaction notes)
/// lives here.
///
/// The type has no notion of a real or a decoy wallet. Every slot carries the same kind of data, so a decoy
/// opened with the duress password cannot be told from the sole profile of a single-profile vault.
/// </summary>
public sealed class WalletCredentials
{
    /// <summary>The number of backup nodes a wallet keeps.</summary>
    public const int MaxBackupNodes = 4;

    /// <summary>The maximum length of a node address kept as a backup.</summary>
    public const int MaxNodeAddressLength = 256;

    /// <summary>The number of sent payments a wallet keeps. Beyond it the oldest is dropped, but never one that
    /// still needs checking.</summary>
    public const int MaxPayments = 300;

    /// <summary>The name every new wallet starts with. Both slots use it, so a default name never separates a real
    /// wallet from a decoy.</summary>
    public const string DefaultName = "My wallet";

    /// <summary>Gets or sets a random identifier, stable within its profile, that is never shown and carries no meaning.</summary>
    public string Id { get; set; } = NewId();

    /// <summary>Gets or sets the name the user gave the wallet. It is not logged.</summary>
    public string Name { get; set; } = DefaultName;

    public WalletKind Kind { get; set; } = WalletKind.Seed;

    public MoneroNetwork Network { get; set; } = MoneroNetwork.Stagenet;

    /// <summary>Gets or sets the 25-word Monero mnemonic seed, used by <see cref="WalletKind.Seed"/> only.</summary>
    public string Mnemonic { get; set; } = string.Empty;

    /// <summary>Gets or sets the optional seed offset (passphrase) applied when the seed was generated.</summary>
    public string SeedOffset { get; set; } = string.Empty;

    /// <summary>Gets or sets the primary address, for <see cref="WalletKind.Keys"/> and <see cref="WalletKind.ViewOnly"/>.</summary>
    public string Address { get; set; } = string.Empty;

    /// <summary>Gets or sets the private view key as 64 hex digits, for <see cref="WalletKind.Keys"/> and <see cref="WalletKind.ViewOnly"/>.</summary>
    public string ViewKey { get; set; } = string.Empty;

    /// <summary>Gets or sets the private spend key as 64 hex digits, for <see cref="WalletKind.Keys"/> only.</summary>
    public string SpendKey { get; set; } = string.Empty;

    /// <summary>Gets or sets the block height a restore starts from, which avoids scanning the whole chain.</summary>
    public ulong RestoreHeight { get; set; }

    /// <summary>Gets or sets the lowest restore height the wallet ever had, or null while it was never moved. Payments
    /// between it and <see cref="RestoreHeight"/> are on the chain but not in the wallet. Read it through
    /// <see cref="LowestRestoreHeight"/>.</summary>
    public ulong? FirstRestoreHeight { get; set; }

    /// <summary>Gets the lowest restore height the wallet ever had, the one that finds its whole history. A restore from
    /// a written seed has to start here and not at a raised <see cref="RestoreHeight"/>.</summary>
    public ulong LowestRestoreHeight => Math.Min(FirstRestoreHeight ?? RestoreHeight, RestoreHeight);

    /// <summary>Sets <see cref="RestoreHeight"/> and keeps the lowest height so far, so a raise can be taken back.</summary>
    public void MoveRestoreHeight(ulong height)
    {
        FirstRestoreHeight = Math.Min(LowestRestoreHeight, height);
        RestoreHeight = height;
    }

    /// <summary>Gets or sets the daemon the wallet talks to, for example "http://127.0.0.1:38081".</summary>
    public string DaemonAddress { get; set; } = "http://127.0.0.1:38081";

    /// <summary>Gets or sets the user-approved nodes to fall back on when <see cref="DaemonAddress"/> stops
    /// answering, in the order <see cref="UseBackupNode"/> tries them. The list holds at most
    /// <see cref="MaxBackupNodes"/> entries, excludes the current node and has no duplicates
    /// (<see cref="CleanBackupNodes"/>). An empty list, as in a vault that predates the field, means the current
    /// node alone.</summary>
    public List<string> BackupNodes { get; set; } = new();

    /// <summary>Gets or sets the pinned certificates of this wallet's nodes: a node address mapped to the pin of its
    /// certificate (<see cref="Xrypt.Engine.Rpc.NodePin"/>, 64 lower-case hex digits). A pin is kept only while its node
    /// is <see cref="DaemonAddress"/> or one of the <see cref="BackupNodes"/>, and only for an https:// node that can be
    /// pinned; look-ups go through <see cref="PinFor"/>, which applies both rules.</summary>
    public Dictionary<string, string> NodePins { get; set; } = new(StringComparer.Ordinal);

    /// <summary>Returns the pin of <paramref name="address"/> when it is this wallet's node or one of its backups and
    /// it has one, and null otherwise.</summary>
    public string? PinFor(string? address)
    {
        if (!Xrypt.Engine.Rpc.NodePin.CanPin(address) || !IsOwnNode(address))
        {
            return null;
        }

        foreach ((string node, string pin) in NodePins)
        {
            if (SameNode(node, address) && Xrypt.Engine.Rpc.NodePin.IsPin(pin))
            {
                return pin;
            }
        }

        return null;
    }

    /// <summary>Pins <paramref name="address"/> to <paramref name="pin"/>, replacing any earlier pin of the same node, or
    /// removes its pin when <paramref name="pin"/> is null. Either way the node loses its place in
    /// <see cref="UncheckedNodes"/>, so a node whose pin is removed is not pinned yet and is read again at the next start.
    /// A pin for a node that cannot be pinned, or in any form other than the stored one, throws.</summary>
    public void SetPin(string address, string? pin)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (pin is not null && (!Xrypt.Engine.Rpc.NodePin.IsPin(pin) || !Xrypt.Engine.Rpc.NodePin.CanPin(address)))
        {
            throw new ArgumentException("A certificate pin applies to an https:// node only and has 64 lower-case hex digits.", nameof(pin));
        }

        foreach (string node in NodePins.Keys.Where(n => SameNode(n, address)).ToList())
        {
            NodePins.Remove(node);
        }

        UncheckedNodes.RemoveAll(n => SameNode(n, address));
        if (pin is not null)
        {
            NodePins[address.Trim()] = pin;
        }
    }

    /// <summary>Gets or sets the https:// nodes of this wallet that the user chose to use without checking their
    /// certificate (Use without checking). Such a node starts the backend as an unpinned node did in 1.0.6, with any
    /// certificate. An entry counts only while its node is <see cref="DaemonAddress"/> or one of the
    /// <see cref="BackupNodes"/>, only for a node that can be pinned, and never beside a pin; look-ups go through
    /// <see cref="IsUnchecked"/>.</summary>
    public List<string> UncheckedNodes { get; set; } = new();

    /// <summary>Returns whether <paramref name="address"/> is this wallet's node or one of its backups and the user chose
    /// to use it without checking its certificate.</summary>
    public bool IsUnchecked(string? address) =>
        Xrypt.Engine.Rpc.NodePin.CanPin(address) && IsOwnNode(address) && UncheckedNodes.Any(n => SameNode(n, address));

    /// <summary>Marks <paramref name="address"/> as used without checking its certificate (<paramref name="skip"/> true),
    /// which removes any pin of that node, or removes the mark. Only a node that can be pinned can be marked.</summary>
    public void MarkUnchecked(string address, bool skip)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (skip && !Xrypt.Engine.Rpc.NodePin.CanPin(address))
        {
            throw new ArgumentException("Only the certificate of an https:// node can be left unchecked.", nameof(address));
        }

        SetPin(address, null); // removes the pin and any earlier mark of the same node
        if (skip)
        {
            UncheckedNodes.Add(address.Trim());
        }
    }

    /// <summary>Returns how the certificate of <paramref name="address"/> is checked when this wallet starts on it or
    /// checks it: its pin, the user's choice not to check it, or read first (see <see cref="Xrypt.Engine.Rpc.NodeTrust"/>).</summary>
    public Xrypt.Engine.Rpc.NodeTrust TrustFor(string? address) =>
        Xrypt.Engine.Rpc.NodeTrust.For(address, PinFor(address), IsUnchecked(address));

    /// <summary>Removes the pins and the unchecked marks of nodes that are neither this wallet's node nor one of its
    /// backups, so a node that leaves the wallet takes its pin or its mark with it.</summary>
    public void DropOrphanPins()
    {
        foreach (string node in NodePins.Keys.Where(n => !IsOwnNode(n)).ToList())
        {
            NodePins.Remove(node);
        }

        UncheckedNodes.RemoveAll(n => !IsOwnNode(n));
    }

    private bool IsOwnNode(string? address) => SameNode(address, DaemonAddress) || BackupNodes.Any(n => SameNode(n, address));

    /// <summary>
    /// Switches the wallet to backup <paramref name="index"/>. The list rotates in its own order: the backups after
    /// it come next, then the node it replaces, then the backups before it. A node that stopped answering is
    /// therefore retried only after all the others, and nothing is chosen at random.
    /// </summary>
    public void UseBackupNode(int index)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, BackupNodes.Count);
        var ring = new List<string>(BackupNodes.Count + 1) { DaemonAddress };
        ring.AddRange(BackupNodes);
        int next = index + 1;
        DaemonAddress = ring[next];
        BackupNodes = ring.Skip(next + 1).Concat(ring.Take(next)).ToList();
    }

    /// <summary>Switches the wallet to <paramref name="address"/> chosen by the user. When it is a backup, it trades
    /// places with the current node so that the list keeps all its nodes; any other address simply replaces the
    /// current one, whose pin or unchecked mark goes with it. Pins and marks follow their nodes, since they are kept by
    /// address.</summary>
    public void UseNode(string address)
    {
        int backup = BackupNodes.FindIndex(n => SameNode(n, address));
        if (backup >= 0)
        {
            BackupNodes[backup] = DaemonAddress;
        }

        DaemonAddress = address;
        DropOrphanPins();
    }

    /// <summary>Returns the backup nodes in the form they are stored: trimmed valid addresses of reasonable
    /// length, without <paramref name="current"/> or duplicates, at most <see cref="MaxBackupNodes"/>, in the
    /// given order.</summary>
    public static List<string> CleanBackupNodes(IEnumerable<string?>? nodes, string? current)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { NodeKey(current) };
        var clean = new List<string>();
        foreach (string? node in nodes ?? [])
        {
            string address = (node ?? string.Empty).Trim();
            if (address.Length is 0 or > MaxNodeAddressLength
                || !Xrypt.Engine.Rpc.DaemonAddress.IsValid(address)
                || !seen.Add(NodeKey(address)))
            {
                continue;
            }

            clean.Add(address);
            if (clean.Count == MaxBackupNodes)
            {
                break;
            }
        }

        return clean;
    }

    /// <summary>Returns whether two addresses name the same node, ignoring letter case, a trailing slash, an
    /// explicit default port (http 80, https 443) and "localhost" versus 127.0.0.1.</summary>
    public static bool SameNode(string? a, string? b) => string.Equals(NodeKey(a), NodeKey(b), StringComparison.OrdinalIgnoreCase);

    private static string NodeKey(string? address)
    {
        string text = (address ?? string.Empty).Trim();
        if (!Xrypt.Engine.Rpc.DaemonAddress.TryParse(text, out Uri uri))
        {
            return text.TrimEnd('/');
        }

        string host = uri.IdnHost.Equals("localhost", StringComparison.OrdinalIgnoreCase) ? "127.0.0.1" : uri.IdnHost;
        if (uri.HostNameType == UriHostNameType.IPv6 && !host.StartsWith('['))
        {
            host = "[" + host + "]";
        }

        // Uri reports the scheme's default port when none is given, so an explicit ":80" compares equal to no port.
        return string.Create(System.Globalization.CultureInfo.InvariantCulture,
            $"{uri.Scheme}://{host}:{uri.Port}{uri.AbsolutePath.TrimEnd('/')}");
    }

    /// <summary>
    /// Gets or sets the random password that protects the temporary monero-wallet-rpc files while they exist. It
    /// is generated per wallet and never shown to the user.
    /// </summary>
    public string EphemeralWalletPassword { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the wipe-on-duress choice as an input to <c>VaultStore.Create</c> for the decoy, where it becomes
    /// the decoy profile's <see cref="WalletProfile.WipeOtherSlotOnUnlock"/>. It is not kept per wallet.
    /// </summary>
    public bool WipeOtherSlotOnUnlock { get; set; }

    /// <summary>Gets or sets the subaddresses issued per account (account index to count, index 0 included). They
    /// are restored at every open, so a subaddress given to one payer is not given to the next.</summary>
    public Dictionary<uint, uint> SubaddressCounts { get; set; } = new();

    /// <summary>Returns how many addresses of <paramref name="account"/> every open of this wallet creates again, and 0 for an
    /// account that is not saved here. The wallet backend can know more accounts, which then end with the lock.</summary>
    public uint SavedAddresses(uint account) => Rpc.MoneroWalletService.RestoredAddresses(SubaddressCounts, account);

    /// <summary>Gets or sets subaddress labels keyed "account/index", for example "0/3".</summary>
    public Dictionary<string, string> Labels { get; set; } = new();

    /// <summary>Gets or sets account names by account index.</summary>
    public Dictionary<uint, string> AccountLabels { get; set; } = new();

    /// <summary>Gets or sets the user's transaction notes keyed by transaction id.</summary>
    public Dictionary<string, string> TxNotes { get; set; } = new();

    /// <summary>Gets or sets the frozen outputs by key image (64 hex digits), which the wallet does not spend until
    /// they are thawed. wallet-rpc keeps its own frozen flags in the wallet file, which is shredded at lock, so the
    /// list lives here and is applied again at every open.</summary>
    public List<string> FrozenKeyImages { get; set; } = new();

    /// <summary>Gets or sets the payments this wallet sent, keyed by transaction id (64 lower-case hex digits), with
    /// the key that proves each one and its recipients. wallet-rpc stores both in the wallet file, which is shredded
    /// at lock, and a transaction key cannot be recomputed from the seed. Oldest first, at most
    /// <see cref="MaxPayments"/>.</summary>
    public Dictionary<string, SentPayment> Payments { get; set; } = new();

    /// <summary>
    /// Stores <paramref name="payment"/> for <paramref name="txId"/>, replacing any earlier entry, and then drops
    /// the oldest payments beyond <see cref="MaxPayments"/> that do not need checking. Returns false and stores
    /// nothing when the id or the key is not in the form wallet-rpc produces.
    /// </summary>
    public bool RecordPayment(string txId, SentPayment payment)
    {
        ArgumentNullException.ThrowIfNull(payment);
        if (!SentPayment.IsTxId(txId) || !SentPayment.IsTxKey(payment.TxKey))
        {
            return false;
        }

        payment.TxKey = payment.TxKey.ToLowerInvariant();
        payment.Destinations = SentPayment.CleanDestinations(payment.Destinations);
        payment.Time = SentPayment.CleanTime(payment.Time);
        string id = txId.ToLowerInvariant();
        Payments[id] = payment;

        int excess = Payments.Count - MaxPayments;
        if (excess > 0)
        {
            var dropped = Payments.Where(p => !p.Value.NeedsCheck && p.Key != id).Take(excess).Select(p => p.Key).ToHashSet(StringComparer.Ordinal);

            // A new dictionary instead of Remove, because Remove frees a slot that the next insertion reuses, and
            // the kept order has to stay the order in which payments were sent.
            Payments = Payments.Where(p => !dropped.Contains(p.Key)).ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
        }

        return true;
    }

    public bool CanSpend => Kind != WalletKind.ViewOnly;

    /// <summary>Overwrites the seed, its passphrase, the private keys and the file password of this wallet where they lie, since
    /// the runtime frees a string without clearing it. The texts keep their length and hold only zero characters afterwards, so
    /// call it only once nothing reads or saves this wallet any more. A text that one of <paramref name="kept"/> holds too
    /// stays (a secure wallet being set up shares the seed of the wallet it comes from), and so does one the runtime shares with other
    /// code: the empty string and every literal.</summary>
    public void WipeSecrets(params IEnumerable<WalletCredentials> kept)
    {
        ArgumentNullException.ThrowIfNull(kept);
        string[] shared = kept.Where(w => !ReferenceEquals(w, this)).SelectMany(w => w.SecretTexts).ToArray();
        foreach (string text in SecretTexts)
        {
            if (text.Length > 0 && !Array.Exists(shared, s => ReferenceEquals(s, text)) && !ReferenceEquals(string.IsInterned(text), text))
            {
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(MemoryMarshal.CreateSpan(ref MemoryMarshal.GetReference(text.AsSpan()), text.Length)));
            }
        }
    }

    /// <summary>Returns whether two seeds have the same words, whatever the case and the spaces between them. The comparison
    /// builds no copy of either.</summary>
    public static bool SameSeedWords(ReadOnlySpan<char> a, ReadOnlySpan<char> b)
    {
        while (true)
        {
            ReadOnlySpan<char> word = NextWord(ref a);
            if (!word.Equals(NextWord(ref b), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (word.IsEmpty)
            {
                return true;
            }
        }
    }

    private static ReadOnlySpan<char> NextWord(ref ReadOnlySpan<char> text)
    {
        text = text.TrimStart();
        int length = 0;
        while (length < text.Length && !char.IsWhiteSpace(text[length]))
        {
            length++;
        }

        ReadOnlySpan<char> word = text[..length];
        text = text[length..];
        return word;
    }

    private string[] SecretTexts => [Mnemonic ?? string.Empty, SeedOffset ?? string.Empty, ViewKey ?? string.Empty, SpendKey ?? string.Empty, EphemeralWalletPassword ?? string.Empty];

    public static string NewId() => Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
}

/// <summary>Describes a sent payment as the vault stores it (see <see cref="WalletCredentials.Payments"/>).</summary>
public sealed class SentPayment
{
    /// <summary>The maximum key length kept. One 64-digit key per subaddress output is far shorter.</summary>
    public const int MaxTxKeyLength = 4096;

    /// <summary>The maximum address length kept; an integrated address has 106 characters.</summary>
    public const int MaxAddressLength = 256;

    /// <summary>Gets or sets the transaction key in hex. It proves the payment to whoever receives it and cannot spend.</summary>
    public string TxKey { get; set; } = string.Empty;

    /// <summary>Gets or sets the recipients of the transaction and the amount each received.</summary>
    public List<SentDestination> Destinations { get; set; } = new();

    /// <summary>Gets or sets whether the broadcast was interrupted, so the transaction may or may not have reached
    /// the network and the user has not yet confirmed checking it. It is shown again after a lock until they do.</summary>
    public bool NeedsCheck { get; set; }

    /// <summary>Gets or sets the account it was paid from, whose History lists it, or null when the record does not say
    /// (a payment signed offline, or one recorded by Xrypt 1.1.0 or earlier).</summary>
    public uint? Account { get; set; }

    /// <summary>Gets or sets when it was recorded, in Unix seconds, or null when the record does not say (one written by
    /// Xrypt 1.1.1 or earlier).</summary>
    public long? Time { get; set; }

    /// <summary>The last Unix time with a date (9999-12-31 23:59:59 UTC).</summary>
    private const long MaxTime = 253_402_300_799L;

    internal static long? CleanTime(long? time) => time is > 0 and <= MaxTime ? time : null;

    internal static bool IsTxId(string? s) => s is { Length: 64 } && s.All(Uri.IsHexDigit);

    internal static bool IsTxKey(string? s) => s is { Length: > 0 and <= MaxTxKeyLength } && s.All(Uri.IsHexDigit);

    /// <summary>Keeps at most as many destinations as one transaction can pay, each with an address of reasonable
    /// length. Entries without one are dropped first, so they never displace a real one.</summary>
    internal static List<SentDestination> CleanDestinations(IEnumerable<SentDestination?>? destinations) =>
        (destinations ?? [])
            .Where(d => d is { Address.Length: > 0 and <= MaxAddressLength })
            .Select(d => d!)
            .Take(Xrypt.Engine.Rpc.MoneroWalletService.MaxDestinations)
            .ToList();
}

/// <summary>Describes one recipient of a sent payment.</summary>
public sealed class SentDestination
{
    public string Address { get; set; } = string.Empty;

    /// <summary>Gets or sets the amount in atomic units (piconero).</summary>
    public ulong Amount { get; set; }
}

/// <summary>Describes a saved recipient in the address book, stored per profile in the encrypted vault.</summary>
public sealed class Contact
{
    public string Id { get; set; } = WalletCredentials.NewId();

    public string Name { get; set; } = string.Empty;

    public string Address { get; set; } = string.Empty;

    public string Note { get; set; } = string.Empty;
}

/// <summary>
/// Holds everything one password opens: its wallets, its address book and the wallet that was open last. Every
/// slot of a vault holds one of these with the same shape, the decoy included, so nothing in the plaintext marks
/// which password is the real one.
/// </summary>
public sealed class WalletProfile
{
    public List<WalletCredentials> Wallets { get; set; } = new();

    public List<Contact> Contacts { get; set; } = new();

    /// <summary>Gets or sets the wallet to open first next time (<see cref="WalletCredentials.Id"/>).</summary>
    public string ActiveWalletId { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets wipe-on-duress. When true, the first successful use of this slot's password (an unlock or a
    /// password change) overwrites the other slot with random bytes and then clears the flag, so a vault inspected
    /// afterwards looks like a single-profile vault. It is set on the decoy only; <c>VaultStore.Create</c> rejects
    /// it on the main profile.
    /// </summary>
    public bool WipeOtherSlotOnUnlock { get; set; }

    /// <summary>Gets the wallet to open: the last active one, otherwise the first.</summary>
    public WalletCredentials? ActiveWallet =>
        Wallets.FirstOrDefault(w => w.Id == ActiveWalletId) ?? Wallets.FirstOrDefault();

    /// <summary>Overwrites the secrets of every wallet (<see cref="WalletCredentials.WipeSecrets"/>). A profile must never be
    /// saved after this.</summary>
    public void WipeSecrets()
    {
        foreach (WalletCredentials wallet in Wallets.ToArray())
        {
            wallet.WipeSecrets();
        }
    }

    /// <summary>Returns a profile holding only <paramref name="wallet"/>, with the wallet's wipe flag moved to the profile.</summary>
    public static WalletProfile OfOne(WalletCredentials wallet)
    {
        ArgumentNullException.ThrowIfNull(wallet);
        var profile = new WalletProfile
        {
            Wallets = { wallet },
            ActiveWalletId = wallet.Id,
            WipeOtherSlotOnUnlock = wallet.WipeOtherSlotOnUnlock,
        };
        wallet.WipeOtherSlotOnUnlock = false;
        return profile;
    }
}
