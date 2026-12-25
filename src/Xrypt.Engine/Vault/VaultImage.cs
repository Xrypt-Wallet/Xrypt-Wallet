using System.Buffers.Binary;
using System.Security.Cryptography;
using Xrypt.Engine.Memory;

namespace Xrypt.Engine.Vault;

/// <summary>
/// Represents the vault file on disk.
/// <list type="number">
/// <item>Contents are encrypted with AES-256-GCM under a key derived with Argon2id.</item>
/// <item>The file has a fixed number of equal slots (<see cref="SlotCount"/> = 2). One holds the real profile;
/// the other holds the decoy or, when no duress password was set, random filler that cannot be told from an
/// encrypted slot. Someone who takes the file cannot prove whether a second profile exists.</item>
/// <item>The physical slot of the real profile is chosen at random when the vault is created and never moves
/// afterwards, since each slot's associated data binds it to its position. A single copy of the file reveals
/// nothing by position; copies taken at different times show which position keeps changing.</item>
/// </list>
///
/// Layout, with integers in little-endian order:
/// <code>
///   magic     8F A7 5B 63            4 bytes
///   version   0x02                   1 byte
///   slotCount 0x02                   1 byte
///   check     CRC-16 of the other 18 header bytes  2 bytes
///   argonMem  uint32 (KiB)           4 bytes   (the KDF parameters are public
///   argonIt   uint32                 4 bytes    and needed to derive the key
///   argonPar  uint32                 4 bytes    again)
///   then SlotCount slots of exactly SlotBytes each:
///     salt      16 bytes
///     encBlob   (nonce 12 | tag 16 | ciphertext PaddedPlaintextBytes)
///   checksum  first 16 bytes of SHA-256 over all preceding bytes (v2 only)
/// </code>
/// Each slot's plaintext is [uint32 realLength][JSON bytes][random padding], padded to
/// <see cref="PaddedPlaintextBytes"/> so that all slots are the same size.
/// </summary>
public sealed class VaultImage
{
    public const int SlotCount = 2;

    /// <summary>The format in which vaults are written.</summary>
    public const int CurrentFormat = Version;

    /// <summary>The fixed plaintext size of a slot, with room for many wallets, an address book and notes.</summary>
    public const int PaddedPlaintextBytes = 256 * 1024;

    /// <summary>The largest payload a slot can hold.</summary>
    public const int MaxPayloadBytes = PaddedPlaintextBytes - 4;

    /// <summary>The size of a vault file.</summary>
    public const int FileBytes = LegacyFileBytes + ChecksumBytes;
    internal const int LegacyFileBytes = HeaderBytes + (SlotCount * SlotBytes);
    private const int ChecksumBytes = 16;

    /// <summary>Bounds the read before allocating. Call Deserialize to validate the contents before use.</summary>
    public static byte[] ReadFile(string path)
    {
        using FileStream file = File.OpenRead(path);
        long size = file.Length;
        if (size is not (FileBytes or LegacyFileBytes))
        {
            throw new InvalidDataException("The vault file is damaged. Its size is incorrect.");
        }

        byte[] image = new byte[(int)size];
        try
        {
            file.ReadExactly(image);
        }
        catch (EndOfStreamException ex)
        {
            throw new InvalidDataException("The vault file is damaged. It ended unexpectedly.", ex);
        }

        if (file.ReadByte() != -1)
        {
            throw new InvalidDataException("The vault file changed while it was being read.");
        }

        return image;
    }

    private const byte LegacyVersion = 1;
    private const byte Version = 2;
    private byte _format = Version;
    private const int HeaderBytes = 4 + 1 + 1 + 2 + 4 + 4 + 4;
    private const int EncBlobBytes = VaultCipher.NonceSizeBytes + VaultCipher.TagSizeBytes + PaddedPlaintextBytes;
    private const int SlotBytes = VaultCipher.SaltSizeBytes + EncBlobBytes;

    /// <summary>Random bytes with no meaning, so the header names nothing.</summary>
    private static readonly byte[] Magic = [0x8F, 0xA7, 0x5B, 0x63];

    /// <summary>The first two bytes of every slot's associated data, random like <see cref="Magic"/>.</summary>
    private static readonly byte[] SlotDataPrefix = [0xBD, 0x7B];

    /// <summary>The raw slots, each <see cref="SlotBytes"/> long, laid out as salt followed by encBlob.</summary>
    private readonly byte[][] _slots;

    private VaultImage(VaultCipher.Argon2Parameters argon, byte[][] slots)
    {
        ValidateUnlockWork(argon);
        Argon = argon;
        _slots = slots;
    }

    public VaultCipher.Argon2Parameters Argon { get; }

    // All slots share parameters, but each salt needs its own key. Reserve the worst case at load time,
    // so changing the Unicode spelling cannot change whether an otherwise valid file is accepted.
    internal static void ValidateUnlockWork(VaultCipher.Argon2Parameters parameters)
    {
        parameters.Validate();
        long work = (long)parameters.MemoryKib * parameters.Iterations * UnlockDerivations;
        if (work > VaultCipher.Argon2Parameters.MaxWorkKib)
        {
            throw new ArgumentOutOfRangeException(nameof(parameters), "The total Argon2 work for this vault exceeds the unlock limit.");
        }
    }

    /// <summary>Most derivations of one unlock: both password forms on every slot.</summary>
    internal const int UnlockDerivations = SlotCount * 2;

    /// <summary>Most derivations of one password change: an unlock (<see cref="TryOpen"/>), three password forms on
    /// the other slot (<see cref="OpensAnotherSlot"/>) and the new key.</summary>
    internal const int ChangeDerivations = UnlockDerivations + ((SlotCount - 1) * 3) + 1;

    /// <summary>Holds a password change to the same total as an unlock, before any derivation runs, so a hostile
    /// header with the largest parameters an unlock accepts cannot make a change cost twice as much. The default
    /// parameters (256 MiB, 4 passes) fit exactly.</summary>
    /// <exception cref="InvalidOperationException">The parameters need more work than a change allows.</exception>
    internal static void ValidateChangeWork(VaultCipher.Argon2Parameters parameters)
    {
        long work = (long)parameters.MemoryKib * parameters.Iterations * ChangeDerivations;
        if (work > VaultCipher.Argon2Parameters.MaxWorkKib)
        {
            throw new InvalidOperationException("This vault's key settings need more work than a password change allows.");
        }
    }

    /// <summary>Where slot <paramref name="slotIndex"/> lies in a vault file, in every format.</summary>
    internal static (int Offset, int Length) SlotRange(int slotIndex) => (HeaderBytes + (slotIndex * SlotBytes), SlotBytes);

    /// <summary>True when <paramref name="prefix"/> starts with the vault magic, so its version byte means a version.</summary>
    internal static bool StartsWithMagic(ReadOnlySpan<byte> prefix) => prefix.Length >= Magic.Length && prefix[..Magic.Length].SequenceEqual(Magic);

    /// <summary>Creates a new vault in which every slot is random filler.</summary>
    public static VaultImage CreateEmpty(VaultCipher.Argon2Parameters argon)
    {
        var slots = new byte[SlotCount][];
        for (int i = 0; i < SlotCount; i++)
        {
            slots[i] = VaultCipher.RandomBytes(SlotBytes);
        }

        return new VaultImage(argon, slots);
    }

    /// <summary>
    /// Seals <paramref name="plaintext"/> into slot <paramref name="slotIndex"/> under a key derived from
    /// <paramref name="password"/> with a new salt. The salt is stored with the slot, and the associated data ties
    /// the ciphertext to the file format and slot index so that slots cannot be swapped.
    /// </summary>
    public void WriteSlot(int slotIndex, PinnedSecret password, ReadOnlySpan<byte> plaintext)
    {
        EnsureFits(plaintext);
        byte[] salt = VaultCipher.RandomBytes(VaultCipher.SaltSizeBytes);
        using PinnedSecret key = VaultCipher.DeriveKey(password, salt, Argon);
        _slots[slotIndex] = Seal(key, salt, slotIndex, plaintext);
    }

    /// <summary>
    /// Seals new contents into an opened slot, reusing the key derived during the open (same salt, new random
    /// nonce). Because no Argon2 work is done, a policy re-seal during unlock (the duress wipe, the new nonce every
    /// unlock writes) adds no measurable time, which keeps a duress unlock as fast as a normal one.
    /// </summary>
    public void ResealSlot(OpenedSlot opened, ReadOnlySpan<byte> plaintext)
    {
        ArgumentNullException.ThrowIfNull(opened);
        EnsureFits(plaintext);
        _slots[opened.SlotIndex] = Seal(opened.Key, opened.Salt, opened.SlotIndex, plaintext);
    }

    /// <summary>Seals into a slot with a key and salt the caller already has, either from an open session or
    /// freshly derived for a new password.</summary>
    internal void SealSlot(int slotIndex, PinnedSecret key, byte[] salt, ReadOnlySpan<byte> plaintext)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(salt);
        EnsureFits(plaintext);
        _slots[slotIndex] = Seal(key, salt, slotIndex, plaintext);
    }

    /// <summary>Overwrites a slot with random filler, for the duress wipe or to hide an unused slot.</summary>
    public void FillRandom(int slotIndex) => _slots[slotIndex] = VaultCipher.RandomBytes(SlotBytes);

    /// <summary>
    /// Tries <paramref name="password"/> on every slot and returns the plaintext of the first slot whose GCM tag
    /// verifies together with its index, or null for a wrong password. All slots are tried every time, so the work
    /// is constant and timing does not reveal how many slots are in use.
    /// </summary>
    public (PinnedSecret plaintext, int slotIndex)? TryUnlock(PinnedSecret password)
    {
        using OpenedSlot? opened = TryOpen(password);
        return opened is null ? null : (new PinnedSecret(opened.Plaintext.Span), opened.SlotIndex);
    }

    /// <summary>
    /// Works like <see cref="TryUnlock"/> but keeps the matching slot's derived key, so the caller can call
    /// <see cref="ResealSlot"/> without deriving again. The caller disposes the result.
    ///
    /// When a password was typed in a Unicode form other than its composed one (see
    /// <see cref="PinnedSecret.FromPassword"/>), the typed form is tried first, because a slot may have been keyed
    /// from it, and the composed form, which new passwords use, second. Both slots are tried each time.
    /// </summary>
    public OpenedSlot? TryOpen(PinnedSecret password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (password.AsTyped is { } typed && TryOpenAs(typed) is { } typedMatch)
        {
            return typedMatch;
        }

        return TryOpenAs(password);
    }

    /// <summary>Returns true when either form of <paramref name="password"/> (see <see cref="TryOpen"/>), or its
    /// decomposed form, opens a slot other than <paramref name="ownSlot"/>. A slot may have been keyed from the
    /// bytes as typed, so a password set in composed form now could later open that other slot when typed
    /// decomposed (see <see cref="PinnedSecret.DecomposedForm"/>).</summary>
    internal bool OpensAnotherSlot(PinnedSecret password, int ownSlot)
    {
        ArgumentNullException.ThrowIfNull(password);
        using PinnedSecret? decomposed = password.DecomposedForm();
        var forms = new List<PinnedSecret>(3);
        if (password.AsTyped is { } typed)
        {
            forms.Add(typed);
        }

        forms.Add(password);
        if (decomposed is not null)
        {
            forms.Add(decomposed);
        }

        // Only the other slots are tried: one derivation per form and slot, the same whichever slot is the caller's,
        // which keeps a password change inside ChangeDerivations.
        foreach (PinnedSecret form in forms)
        {
            for (int i = 0; i < SlotCount; i++)
            {
                if (i != ownSlot && OpensSlot(form, i))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private bool OpensSlot(PinnedSecret password, int slotIndex)
    {
        byte[] salt = _slots[slotIndex].AsSpan(0, VaultCipher.SaltSizeBytes).ToArray();
        using PinnedSecret key = VaultCipher.DeriveKey(password, salt, Argon);
        using PinnedSecret? decrypted = OpenPayload(slotIndex, key);
        return decrypted is not null && BinaryPrimitives.ReadUInt32LittleEndian(decrypted.Span) <= decrypted.Length - 4;
    }

    /// <summary>Opens slot <paramref name="slotIndex"/> with a key the caller already holds (an open session's).
    /// Returns null when the key does not open it; the caller disposes the result.</summary>
    internal PinnedSecret? OpenSlotWithKey(int slotIndex, PinnedSecret key)
    {
        ArgumentNullException.ThrowIfNull(key);
        using PinnedSecret? decrypted = OpenPayload(slotIndex, key);
        if (decrypted is null)
        {
            return null;
        }

        uint len = BinaryPrimitives.ReadUInt32LittleEndian(decrypted.Span);
        return len <= decrypted.Length - 4 ? new PinnedSecret(decrypted.Span.Slice(4, (int)len)) : null;
    }

    /// <summary>Returns a full copy of this file, slots included, for trying passwords without blocking whoever
    /// guards the original.</summary>
    internal VaultImage Copy() => new(Argon, _slots.Select(s => (byte[])s.Clone()).ToArray()) { _format = _format };

    /// <summary>Zeroes every slot of a copy that is no longer needed.</summary>
    internal void Clear()
    {
        foreach (byte[] slot in _slots)
        {
            CryptographicOperations.ZeroMemory(slot);
        }
    }

    /// <summary>Returns a copy of one slot's raw bytes, for carrying it into another copy of the file.</summary>
    internal byte[] GetSlotBytes(int slotIndex) => (byte[])_slots[slotIndex].Clone();

    /// <summary>Replaces a slot with one that was sealed again by this version, which only the current format opens: an
    /// image read in the old format moves to it, and its other slot still opens as before.</summary>
    internal void SetResealedSlot(int slotIndex, byte[] slot)
    {
        SetSlotBytes(slotIndex, slot);
        _format = Version;
    }

    /// <summary>Replaces one slot's raw bytes with bytes taken from another copy of this vault.</summary>
    internal void SetSlotBytes(int slotIndex, byte[] slot)
    {
        if (slot.Length != SlotBytes)
        {
            throw new ArgumentException("The slot size does not match this vault format.", nameof(slot));
        }

        _slots[slotIndex] = (byte[])slot.Clone();
    }

    /// <summary>The CRC-16 (polynomial 0x1021, start value 0xFFFF) of the header bytes other than the two that hold it.
    /// It is not a secret or a MAC: it only tells a damaged header from a good one.</summary>
    internal static ushort HeaderCheck(ReadOnlySpan<byte> header)
    {
        ushort crc = 0xFFFF;
        for (int i = 0; i < HeaderBytes; i++)
        {
            if (i is 6 or 7)
            {
                continue;
            }

            crc ^= (ushort)(header[i] << 8);
            for (int bit = 0; bit < 8; bit++)
            {
                crc = (crc & 0x8000) != 0 ? (ushort)((crc << 1) ^ 0x1021) : (ushort)(crc << 1);
            }
        }

        return crc;
    }

    /// <summary>Returns true when slot <paramref name="slotIndex"/> holds the same bytes in this file and in
    /// <paramref name="other"/>. Slots are ciphertext, so the comparison needs no constant time.</summary>
    internal bool SameSlotAs(VaultImage other, int slotIndex) => _slots[slotIndex].AsSpan().SequenceEqual(other._slots[slotIndex]);

    /// <summary>Returns the salt a slot's key is derived with, which is its first bytes.</summary>
    internal ReadOnlySpan<byte> SlotSalt(int slotIndex) => _slots[slotIndex].AsSpan(0, VaultCipher.SaltSizeBytes);

    public byte[] Serialize()
    {
        byte[] buf = new byte[_format == Version ? FileBytes : LegacyFileBytes];
        int o = 0;
        Magic.CopyTo(buf, o); o += 4;
        buf[o++] = _format;
        buf[o++] = SlotCount;
        o += 2; // the header check goes here once the rest of the header is written
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(o), (uint)Argon.MemoryKib); o += 4;
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(o), (uint)Argon.Iterations); o += 4;
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(o), (uint)Argon.Parallelism); o += 4;
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(6), HeaderCheck(buf));
        for (int i = 0; i < SlotCount; i++)
        {
            _slots[i].CopyTo(buf, o);
            o += SlotBytes;
        }

        if (_format == Version)
        {
            SHA256.HashData(buf.AsSpan(0, o)).AsSpan(0, ChecksumBytes).CopyTo(buf.AsSpan(o));
        }

        return buf;
    }

    /// <summary>Reads a vault file. A file with another magic, format, size or header is refused.</summary>
    public static VaultImage Deserialize(byte[] buf)
    {
        ArgumentNullException.ThrowIfNull(buf);
        if (buf.Length < HeaderBytes || !buf.AsSpan(0, 4).SequenceEqual(Magic))
        {
            throw new InvalidDataException("This is not a Xrypt file (its magic bytes do not match).");
        }

        byte version = buf[4];
        if (version is not (LegacyVersion or Version))
        {
            throw new InvalidDataException(version > Version
                ? "This vault comes from a newer version of Xrypt. Update the app to open it."
                : $"The vault format {version} is not supported.");
        }

        if (buf.Length != (version == Version ? FileBytes : LegacyFileBytes))
        {
            throw new InvalidDataException("The vault file is damaged. Its size is incorrect.");
        }

        // This is an accidental-damage check. Anyone able to edit the file can recompute it.
        if (version == Version && !SHA256.HashData(buf.AsSpan(0, LegacyFileBytes)).AsSpan(0, ChecksumBytes)
                .SequenceEqual(buf.AsSpan(LegacyFileBytes)))
        {
            throw new InvalidDataException("The vault file is damaged. The checksum does not match.");
        }

        if (buf[5] != SlotCount)
        {
            throw new InvalidDataException("The vault header gives an unexpected slot count.");
        }

        // Keep checking the original header CRC, including when loading a legacy file.
        if (BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(6)) != HeaderCheck(buf))
        {
            throw new InvalidDataException("The vault header is damaged (its check value does not match). Restore the vault from a backup.");
        }

        int o = 8;
        int mem = (int)BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(o)); o += 4;
        int it = (int)BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(o)); o += 4;
        int par = (int)BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(o)); o += 4;

        var argon = new VaultCipher.Argon2Parameters(mem, it, par);
        try
        {
            // Out-of-range KDF settings from a damaged or hostile file are rejected before they can force a huge
            // allocation at unlock.
            ValidateUnlockWork(argon);
        }
        catch (ArgumentOutOfRangeException ex)
        {
            throw new InvalidDataException("The key derivation settings in the vault header are out of range.", ex);
        }

        var slots = new byte[SlotCount][];
        for (int i = 0; i < SlotCount; i++)
        {
            slots[i] = buf.AsSpan(o, SlotBytes).ToArray();
            o += SlotBytes;
        }

        return new VaultImage(argon, slots) { _format = version };
    }

    private byte[] AssociatedData(int slotIndex, ReadOnlySpan<byte> salt)
    {
        byte[] data = new byte[4 + VaultCipher.SaltSizeBytes + 12];
        SlotDataPrefix.CopyTo(data, 0);
        data[2] = Version;
        data[3] = (byte)slotIndex;
        salt.CopyTo(data.AsSpan(4, VaultCipher.SaltSizeBytes));
        Span<byte> parameters = data.AsSpan(4 + VaultCipher.SaltSizeBytes);
        BinaryPrimitives.WriteInt32LittleEndian(parameters, Argon.MemoryKib);
        BinaryPrimitives.WriteInt32LittleEndian(parameters[4..], Argon.Iterations);
        BinaryPrimitives.WriteInt32LittleEndian(parameters[8..], Argon.Parallelism);
        return data;
    }

    // On migration we know only the key for the open slot. Keep its sibling opaque, with no flag
    // revealing whether it is used. A legacy slot upgrades on its own next successful re-seal.
    private PinnedSecret? OpenPayload(int slotIndex, PinnedSecret key)
    {
        ReadOnlySpan<byte> blob = _slots[slotIndex].AsSpan(VaultCipher.SaltSizeBytes, EncBlobBytes);
        if (_format == Version)
        {
            PinnedSecret? result = VaultCipher.TryDecrypt(key, blob, AssociatedData(slotIndex, SlotSalt(slotIndex)));
            if (result is not null)
            {
                return result;
            }
        }

        return VaultCipher.TryDecrypt(key, blob, [SlotDataPrefix[0], SlotDataPrefix[1], LegacyVersion, (byte)slotIndex]);
    }

    private static void EnsureFits(ReadOnlySpan<byte> plaintext)
    {
        if (plaintext.Length > MaxPayloadBytes)
        {
            throw new ArgumentException("The payload is larger than a slot can hold.", nameof(plaintext));
        }
    }

    private byte[] Seal(PinnedSecret key, byte[] salt, int slotIndex, ReadOnlySpan<byte> plaintext)
    {
        // The padded plaintext ([len][data][random pad]) is pinned because it holds the profile's secrets until
        // it is zeroed below, and a moved copy would escape that.
        byte[] padded = GC.AllocateUninitializedArray<byte>(PaddedPlaintextBytes, pinned: true);
        RandomNumberGenerator.Fill(padded);
        try
        {
            BinaryPrimitives.WriteUInt32LittleEndian(padded, (uint)plaintext.Length);
            plaintext.CopyTo(padded.AsSpan(4));
            byte[] sealedBlob = VaultCipher.Encrypt(key, padded, AssociatedData(slotIndex, salt));

            byte[] slot = new byte[SlotBytes];
            salt.CopyTo(slot, 0);
            sealedBlob.CopyTo(slot, VaultCipher.SaltSizeBytes);
            _format = Version;
            return slot;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    private OpenedSlot? TryOpenAs(PinnedSecret password)
    {
        OpenedSlot? result = null;
        try
        {
            // Every slot is tried (two full Argon2 derivations, two decryption attempts), so timing reveals neither
            // the matching slot nor whether the other slot is in use.
            for (int i = 0; i < SlotCount; i++)
            {
                byte[] salt = _slots[i].AsSpan(0, VaultCipher.SaltSizeBytes).ToArray();
                PinnedSecret key = VaultCipher.DeriveKey(password, salt, Argon);
                PinnedSecret? decrypted = null;
                bool isKeyHandedOver = false;
                try
                {
                    decrypted = OpenPayload(i, key);
                    if (decrypted is not null && result is null)
                    {
                        // The first four bytes give the payload length before the padding.
                        uint len = BinaryPrimitives.ReadUInt32LittleEndian(decrypted.Span);
                        if (len <= decrypted.Length - 4)
                        {
                            result = new OpenedSlot(i, new PinnedSecret(decrypted.Span.Slice(4, (int)len)), key, salt);
                            isKeyHandedOver = true;
                        }
                    }
                }
                finally
                {
                    decrypted?.Dispose();
                    if (!isKeyHandedOver)
                    {
                        key.Dispose();
                    }
                }
            }
        }
        catch
        {
            // A failure on a later slot (Argon2 running out of memory, for instance) must not leave an already
            // decrypted payload and its key outside any using block.
            result?.Dispose();
            throw;
        }

        return result;
    }
}

/// <summary>
/// Holds a slot that a password opened: its decrypted payload and the derived key, which is kept only so the slot
/// can be sealed again without another derivation. Disposal zeroes both and should happen promptly.
/// </summary>
public sealed class OpenedSlot : IDisposable
{
    internal OpenedSlot(int slotIndex, PinnedSecret plaintext, PinnedSecret key, byte[] salt)
    {
        SlotIndex = slotIndex;
        Plaintext = plaintext;
        Key = key;
        Salt = salt;
    }

    /// <summary>Gets the physical slot position, 0 or 1. It carries no meaning because it is chosen at random on creation.</summary>
    public int SlotIndex { get; }

    /// <summary>Gets the slot payload without padding.</summary>
    public PinnedSecret Plaintext { get; }

    internal PinnedSecret Key { get; }

    internal byte[] Salt { get; }

    public void Dispose()
    {
        Plaintext.Dispose();
        Key.Dispose();
    }
}
