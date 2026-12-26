using System.Text.Json;
using System.Text.Json.Serialization;
using Xrypt.Engine.Memory;

namespace Xrypt.Engine.Vault;

/// <summary>
/// Converts the JSON sealed inside a vault slot.
///
/// The payload holds a whole <see cref="WalletProfile"/> (every wallet the password opens, its address book and
/// the wallet open last):
/// <code>{"v":1,"wipeOther":false,"active":"...","wallets":[{"id":...,"name":...,"type":0,"network":...,"mnemonic":...,...}],"contacts":[...]}</code>
/// It has no real or decoy marker, so every slot has the same shape.
///
/// A slot is sealed again only when its own password opens it, so after an update the other one keeps the form of the version
/// that sealed it last. A name that this version put into every slot would then show, to whoever holds one password, that
/// another one has been used since. A field added later is therefore left out until it says something, and one that a slot
/// has stays in it, so that the names say nothing about the version that sealed it.
/// </summary>
internal static class SlotContent
{
    public const int CurrentVersion = 1;

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary><see cref="Json"/> with every string value escaped and unescaped in memory this class owns (see
    /// <see cref="SensitiveJson"/>), so no pooled buffer ever holds a seed or passphrase.</summary>
    private static readonly JsonSerializerOptions SecretStringJson = new(Json)
    {
        Converters = { new SensitiveJson.StringConverter() },
    };

    /// <summary>Serializes a profile to the current schema. The returned bytes are pinned, so no moved copy is
    /// left, and the caller owns and zeroes them. The JSON is built in memory this class owns and clears, because
    /// the serializer's own buffer is pooled and returned with the seeds still inside.</summary>
    public static byte[] Serialize(WalletProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        using var buffer = new SensitiveWriter(16 * 1024);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            JsonSerializer.Serialize(writer, ToDto(profile), SecretStringJson);
        }

        byte[] json = GC.AllocateUninitializedArray<byte>(buffer.WrittenCount, pinned: true);
        buffer.WrittenSpan.CopyTo(json);
        return json;
    }

    /// <summary>
    /// Parses a slot payload. <paramref name="version"/> receives the version it was written in, which is always
    /// <see cref="CurrentVersion"/>: any other version is refused.
    /// </summary>
    /// <exception cref="InvalidDataException">The payload is unreadable, empty, of an unknown version or from a
    /// newer release.</exception>
    public static WalletProfile Deserialize(ReadOnlySpan<byte> data, out int version)
    {
        ReadDto? dto;
        try
        {
            dto = JsonSerializer.Deserialize<ReadDto>(data, SecretStringJson);
        }
        catch (JsonException ex)
        {
            // The GCM tag verified, so the password was right, yet the payload is not readable.
            throw new InvalidDataException("This vault comes from another version of Xrypt and cannot be read.", ex);
        }

        if (dto is null)
        {
            throw new InvalidDataException("The vault contents are damaged.");
        }

        if (dto.Version is > CurrentVersion)
        {
            throw new InvalidDataException("This vault comes from a newer version of Xrypt. Update the app to open it.");
        }

        if (dto.Version != CurrentVersion)
        {
            throw new InvalidDataException("This vault comes from another version of Xrypt and cannot be read.");
        }

        version = CurrentVersion;
        return FromProfilePayload(dto);
    }

    /// <summary>Returns true for a key image in the form wallet-rpc prints, 64 lower-case hex digits. Any other
    /// entry in the frozen list is dropped instead of being sent to the backend.</summary>
    internal static bool IsKeyImage(string? s) =>
        s is { Length: 64 } && s.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    private static ProfileDto ToDto(WalletProfile profile) =>
        new ProfileDto
        {
            Version = CurrentVersion,
            WipeOther = profile.WipeOtherSlotOnUnlock,
            Active = profile.ActiveWalletId,
            Wallets = profile.Wallets.Select(w => new WalletDto
            {
                Id = w.Id,
                Name = w.Name,
                Kind = w.Kind,
                Network = w.Network,
                Mnemonic = w.Mnemonic,
                SeedOffset = w.SeedOffset,
                Address = w.Address,
                ViewKey = w.ViewKey,
                SpendKey = w.SpendKey,
                RestoreHeight = w.RestoreHeight,
                FirstRestoreHeight = w.FirstRestoreHeight,
                DaemonAddress = w.DaemonAddress,
                BackupNodes = w.BackupNodes,
                Pins = OwnPins(w),
                Unchecked = OwnUnchecked(w),
                EphemeralWalletPassword = w.EphemeralWalletPassword,
                SubaddressCounts = w.SubaddressCounts,
                Labels = w.Labels,
                AccountLabels = w.AccountLabels,
                TxNotes = w.TxNotes,
                Frozen = w.FrozenKeyImages,
                Payments = w.Payments.ToDictionary(p => p.Key, p => new PaymentDto
                {
                    TxKey = p.Value.TxKey,
                    Destinations = p.Value.Destinations.Select(d => new DestinationDto { Address = d.Address, Amount = d.Amount }).ToList(),
                    NeedsCheck = p.Value.NeedsCheck,
                    Account = p.Value.Account,
                    Time = p.Value.Time,
                }, StringComparer.Ordinal),
            }).ToList(),
            Contacts = profile.Contacts.Select(c => new ContactDto { Id = c.Id, Name = c.Name, Address = c.Address, Note = c.Note }).ToList(),
        };

    private static WalletProfile FromProfilePayload(ReadDto dto)
    {
        var profile = new WalletProfile
        {
            ActiveWalletId = dto.Active ?? string.Empty,
            WipeOtherSlotOnUnlock = dto.WipeOther,
        };

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (WalletDto? w in dto.Wallets ?? [])
        {
            if (w is null)
            {
                continue; // a null entry is skipped, as a null payment is
            }

            string id = string.IsNullOrEmpty(w.Id) || !seen.Add(w.Id) ? WalletCredentials.NewId() : w.Id;
            seen.Add(id);
            var wallet = new WalletCredentials
            {
                Id = id,
                Name = string.IsNullOrWhiteSpace(w.Name) ? WalletCredentials.DefaultName : w.Name,
                Kind = w.Kind,
                Network = w.Network,
                Mnemonic = w.Mnemonic ?? string.Empty,
                SeedOffset = w.SeedOffset ?? string.Empty,
                Address = w.Address ?? string.Empty,
                ViewKey = w.ViewKey ?? string.Empty,
                SpendKey = w.SpendKey ?? string.Empty,
                RestoreHeight = w.RestoreHeight,
                FirstRestoreHeight = w.FirstRestoreHeight,
                DaemonAddress = w.DaemonAddress ?? string.Empty,
                BackupNodes = WalletCredentials.CleanBackupNodes(w.BackupNodes, w.DaemonAddress),
                EphemeralWalletPassword = w.EphemeralWalletPassword ?? string.Empty,
                SubaddressCounts = w.SubaddressCounts ?? new(),
                Labels = w.Labels ?? new(),
                AccountLabels = w.AccountLabels ?? new(),
                TxNotes = w.TxNotes ?? new(),
                FrozenKeyImages = (w.Frozen ?? []).Where(IsKeyImage).Distinct(StringComparer.Ordinal).ToList(),
                Payments = ReadPayments(w.Payments),
            };
            wallet.NodePins = OwnPins(wallet, w.Pins);
            wallet.UncheckedNodes = OwnUnchecked(wallet, w.Unchecked);
            profile.Wallets.Add(wallet);
        }

        if (profile.Wallets.Count == 0)
        {
            throw new InvalidDataException("This vault contains no wallet.");
        }

        foreach (ContactDto? c in dto.Contacts ?? [])
        {
            if (c is null)
            {
                continue;
            }

            profile.Contacts.Add(new Contact
            {
                Id = string.IsNullOrEmpty(c.Id) ? WalletCredentials.NewId() : c.Id,
                Name = c.Name ?? string.Empty,
                Address = c.Address ?? string.Empty,
                Note = c.Note ?? string.Empty,
            });
        }

        return profile;
    }

    /// <summary>Returns the pins of <paramref name="wallet"/> as they are stored: one per node, only for its own nodes
    /// (<see cref="WalletCredentials.PinFor"/>), keyed by the address as the wallet holds it. Taken from
    /// <paramref name="stored"/> when given (a slot being read, where an entry of another form is dropped), and from
    /// the wallet itself otherwise.</summary>
    private static Dictionary<string, string> OwnPins(WalletCredentials wallet, Dictionary<string, string>? stored = null)
    {
        WalletCredentials source = wallet;
        if (stored is not null)
        {
            source = new WalletCredentials { DaemonAddress = wallet.DaemonAddress, BackupNodes = wallet.BackupNodes };
            foreach ((string node, string? pin) in stored)
            {
                if (pin is not null && Xrypt.Engine.Rpc.NodePin.IsPin(pin) && Xrypt.Engine.Rpc.NodePin.CanPin(node))
                {
                    source.NodePins.TryAdd(node, pin);
                }
            }
        }

        var pins = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string node in new[] { wallet.DaemonAddress }.Concat(wallet.BackupNodes))
        {
            if (source.PinFor(node) is { } pin)
            {
                pins[node] = pin;
            }
        }

        return pins;
    }

    /// <summary>Returns the nodes <paramref name="wallet"/> uses without checking their certificate, as they are stored:
    /// one entry per node, only for its own nodes that can be pinned and have no pin (a pin wins), keyed by the address as
    /// the wallet holds it, in the order of its nodes. Taken from <paramref name="stored"/> when given (a slot being read,
    /// where an entry that is not a clean address of the wallet's own nodes is dropped, so the node reads as not pinned
    /// yet and never as not checked), and from the wallet itself otherwise. The pins have to be read first.</summary>
    private static List<string> OwnUnchecked(WalletCredentials wallet, IEnumerable<string?>? stored = null)
    {
        WalletCredentials source = wallet;
        if (stored is not null)
        {
            source = new WalletCredentials { DaemonAddress = wallet.DaemonAddress, BackupNodes = wallet.BackupNodes };
            foreach (string? node in stored)
            {
                if (node is { Length: > 0 and <= WalletCredentials.MaxNodeAddressLength } && Xrypt.Engine.Rpc.DaemonAddress.IsValid(node))
                {
                    source.UncheckedNodes.Add(node);
                }
            }
        }

        var marked = new List<string>();
        foreach (string node in new[] { wallet.DaemonAddress }.Concat(wallet.BackupNodes))
        {
            if (wallet.PinFor(node) is null && source.IsUnchecked(node) && !marked.Any(m => WalletCredentials.SameNode(m, node)))
            {
                marked.Add(node);
            }
        }

        return marked;
    }

    /// <summary>Reads the sent payments of a slot in their written order. A payment whose id or key does not have
    /// the wallet-rpc form is dropped, and so is a destination beyond the most one transaction pays or with an
    /// implausible address. A slot without the field has no payments.</summary>
    private static Dictionary<string, SentPayment> ReadPayments(Dictionary<string, PaymentDto>? stored)
    {
        var payments = new Dictionary<string, SentPayment>(StringComparer.Ordinal);
        foreach ((string txId, PaymentDto? p) in stored ?? new Dictionary<string, PaymentDto>())
        {
            if (p is null || !SentPayment.IsTxId(txId) || !SentPayment.IsTxKey(p.TxKey))
            {
                continue;
            }

            payments.TryAdd(txId.ToLowerInvariant(), new SentPayment
            {
                TxKey = p.TxKey!.ToLowerInvariant(),
                Destinations = SentPayment.CleanDestinations(
                    (p.Destinations ?? []).Select(d => d is null ? null : new SentDestination { Address = d.Address ?? string.Empty, Amount = d.Amount })),
                NeedsCheck = p.NeedsCheck,
                Account = p.Account,
                Time = SentPayment.CleanTime(p.Time),
            });
        }

        return payments;
    }

    /// <summary>The shape as written.</summary>
    private sealed class ProfileDto
    {
        [JsonPropertyName("v")] public int Version { get; set; }
        [JsonPropertyName("wipeOther")] public bool WipeOther { get; set; }
        [JsonPropertyName("active")] public string? Active { get; set; }
        [JsonPropertyName("wallets")] public List<WalletDto>? Wallets { get; set; }
        [JsonPropertyName("contacts")] public List<ContactDto>? Contacts { get; set; }
    }

    /// <summary>The shape as read. A missing "v" reads as null and is refused.</summary>
    private sealed class ReadDto
    {
        [JsonPropertyName("v")] public int? Version { get; set; }
        [JsonPropertyName("wipeOther")] public bool WipeOther { get; set; }
        [JsonPropertyName("active")] public string? Active { get; set; }
        [JsonPropertyName("wallets")] public List<WalletDto>? Wallets { get; set; }
        [JsonPropertyName("contacts")] public List<ContactDto>? Contacts { get; set; }
    }

    private sealed class WalletDto
    {
        [JsonPropertyName("id")] public string? Id { get; set; }
        [JsonPropertyName("name")] public string? Name { get; set; }
        // Named "type" rather than "kind", so nothing in the payload reads like a real/decoy marker.
        [JsonPropertyName("type")] public WalletKind Kind { get; set; }
        [JsonPropertyName("network")] public MoneroNetwork Network { get; set; }
        [JsonPropertyName("mnemonic")] public string? Mnemonic { get; set; }
        [JsonPropertyName("seedOffset")] public string? SeedOffset { get; set; }
        [JsonPropertyName("address")] public string? Address { get; set; }
        [JsonPropertyName("viewKey")] public string? ViewKey { get; set; }
        [JsonPropertyName("spendKey")] public string? SpendKey { get; set; }
        [JsonPropertyName("restoreHeight")] public ulong RestoreHeight { get; set; }

        // Left out for a wallet whose height was never moved, as in a slot of 1.0.9 and before, which then counts its
        // restore height as the first. 1.0.10 to 1.1.1 wrote it for every wallet, equal to restoreHeight; there it stays.
        [JsonPropertyName("firstRestoreHeight")] public ulong? FirstRestoreHeight { get; set; }
        [JsonPropertyName("daemonAddress")] public string? DaemonAddress { get; set; }

        // Written in every slot, as [] when empty, in the same way as "frozen". A reader that does not know the
        // field skips it, and a slot without it reads as the current node alone.
        [JsonPropertyName("nodes")] public List<string>? BackupNodes { get; set; }

        // Written in every slot, as {} when empty, like "nodes". Keyed by node address; a slot without it has no pins.
        [JsonPropertyName("pins")] public Dictionary<string, string>? Pins { get; set; }

        // Written in every slot, as [] when empty, right after "pins", so every slot has the same fields whichever nodes
        // were pinned or skipped. A slot without it has no skipped node.
        [JsonPropertyName("unchecked")] public List<string>? Unchecked { get; set; }
        [JsonPropertyName("ephemeralWalletPassword")] public string? EphemeralWalletPassword { get; set; }
        [JsonPropertyName("subaddresses")] public Dictionary<uint, uint>? SubaddressCounts { get; set; }
        [JsonPropertyName("labels")] public Dictionary<string, string>? Labels { get; set; }
        [JsonPropertyName("accountLabels")] public Dictionary<uint, string>? AccountLabels { get; set; }
        [JsonPropertyName("notes")] public Dictionary<string, string>? TxNotes { get; set; }

        // Written in every slot, as [] when empty, whatever its wallets hold.
        [JsonPropertyName("frozen")] public List<string>? Frozen { get; set; }

        // Written in every slot, as {} when empty, for the same reason. Keyed by transaction id.
        [JsonPropertyName("payments")] public Dictionary<string, PaymentDto>? Payments { get; set; }
    }

    private sealed class PaymentDto
    {
        [JsonPropertyName("txKey")] public string? TxKey { get; set; }
        [JsonPropertyName("destinations")] public List<DestinationDto>? Destinations { get; set; }
        [JsonPropertyName("needsCheck")] public bool NeedsCheck { get; set; }

        // Left out when unknown, so the records of an earlier version do not grow and a nearly full vault still saves.
        [JsonPropertyName("account"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public uint? Account { get; set; }

        // Left out when unknown too, for the same reason.
        [JsonPropertyName("time"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public long? Time { get; set; }
    }

    private sealed class DestinationDto
    {
        [JsonPropertyName("address")] public string? Address { get; set; }
        [JsonPropertyName("amount")] public ulong Amount { get; set; }
    }

    private sealed class ContactDto
    {
        [JsonPropertyName("id")] public string? Id { get; set; }
        [JsonPropertyName("name")] public string? Name { get; set; }
        [JsonPropertyName("address")] public string? Address { get; set; }
        [JsonPropertyName("note")] public string? Note { get; set; }
    }
}
