using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;

namespace Xrypt.Engine.Vault;

/// <summary>
/// Implements the sync cache, which keeps each wallet's monero-wallet-rpc files between unlocks when the user
/// turns on Keep sync progress in Settings (off by default). A wallet then resumes its scan where it stopped
/// instead of starting again from its restore height.
///
/// The cache sits next to the vault (<see cref="PathFor"/>) and follows the same design: always two regions of a
/// fixed size (<see cref="RegionBytes"/>), one per vault slot, regardless of content. Each profile's region is
/// sealed with AES-256-GCM under keys derived from its slot key, so only that profile's password can read it,
/// and wiping a slot under duress destroys its region's key as well. An unwritten region is random bytes and
/// looks the same as a sealed one. Every save rewrites the whole file, sealing this profile's region anew and
/// copying the other byte for byte, so the file reveals neither the number of profiles nor how many wallets
/// they hold.
///
/// Layout, with integers in little-endian order:
/// <code>
///   magic 6D 3B 97 C6 (4) | version 1 (1) | regions 2 (1) | reserved (2) | region size uint32 (4)
///   region 0, region 1, each RegionBytes long:
///     [nonce 12 | tag 16 | body length uint64, encrypted] [nonce 12 | tag 16 | body, encrypted] [random]
///   body: version 1 (1) | wallet count uint16 | wallets, most recently used first:
///     id length (1) | id | fingerprint (32) | address length uint16 | address
///     | keys file length uint32 | keys file | wallet file length uint32 | wallet file
/// </code>
/// Each encrypted part is bound through its associated data to the format, its region and its position. The
/// fingerprint, an HMAC under the region's second key, ties a wallet's files to its secrets.
/// </summary>
public static class ScanCache
{
    /// <summary>The size of each region, enough for roughly two to five mainnet wallets (a synced mainnet wallet
    /// file is about 15 to 30 MB depending on the wallet-rpc build).</summary>
    public const int RegionBytes = 64 * 1024 * 1024;

    /// <summary>The total size of the file.</summary>
    public const long FileBytes = HeaderBytes + ((long)RegionCount * RegionBytes);

    /// <summary>The largest body a region can hold.</summary>
    internal const int MaxBodyBytes = RegionBytes - LengthPartBytes - Overhead;

    private const byte Version = 1;
    private const byte BodyVersion = 1;
    private const int RegionCount = 2;
    private const int HeaderBytes = 12;
    private const int Overhead = VaultCipher.NonceSizeBytes + VaultCipher.TagSizeBytes;
    private const int LengthPartBytes = Overhead + sizeof(ulong);

    /// <summary>Random bytes with no meaning, so the header names nothing.</summary>
    private static readonly byte[] Magic = [0x6D, 0x3B, 0x97, 0xC6];

    /// <summary>Returns the path of the sync cache that belongs to the vault at <paramref name="vaultPath"/> ("wallets.cache").
    /// The ".dat" ending is replaced; any other path gets ".cache" appended, so the cache never names the vault itself.</summary>
    public static string PathFor(string vaultPath)
    {
        ArgumentException.ThrowIfNullOrEmpty(vaultPath);
        return vaultPath.EndsWith(".dat", StringComparison.OrdinalIgnoreCase)
            ? string.Concat(vaultPath.AsSpan(0, vaultPath.Length - 4), ".cache")
            : vaultPath + ".cache";
    }

    /// <summary>Overwrites and deletes the cache when the feature is turned off. Failures are swallowed.</summary>
    public static void Delete(string vaultPath)
    {
        string path = PathFor(vaultPath);
        AtomicReplace.DiscardPrevious(path, requireDurable: false); // clears a version an interrupted write left beside it; the cache is going away, so no flush is waited for
        if (File.Exists(path))
        {
            SecureDelete.File(path);
        }

        SecureDelete.Discard(path + ".tmp");
    }

    /// <summary>
    /// Overwrites <paramref name="regionToWipe"/> with random bytes and keeps the remaining region byte for byte.
    /// The wipe is silent and best effort. A missing file is not created, and an invalid cache is shredded together
    /// with any stray temporary file.
    /// </summary>
    public static void WipeRegion(string path, int regionToWipe)
    {
        if (string.IsNullOrEmpty(path) || regionToWipe is < 0 or >= RegionCount)
        {
            return;
        }

        try
        {
            AtomicReplace.DiscardPrevious(path);
            string tmp = path + ".tmp";
            SecureDelete.Discard(tmp);

            FileStream? existing = OpenValid(path);
            if (existing is null)
            {
                if (File.Exists(path))
                {
                    SecureDelete.File(path);
                }

                return;
            }

            try
            {
                using (existing)
                using (FileStream output = RestrictedFiles.OpenWrite(tmp))
                {
                    output.Write(Header());
                    for (int i = 0; i < RegionCount; i++)
                    {
                        if (i == regionToWipe)
                        {
                            WriteRandom(output, RegionBytes);
                        }
                        else
                        {
                            existing.Position = RegionOffset(i);
                            CopyExactly(existing, output, RegionBytes);
                        }
                    }

                    output.Flush(flushToDisk: true);
                }
            }
            catch
            {
                SecureDelete.Discard(tmp);
                throw;
            }

            AtomicReplace.Replace(tmp, path);
        }
        catch
        {
            // Silent and best effort, like the duress wipe that triggers it.
        }
    }

    /// <summary>Describes one wallet's files inside a region.</summary>
    internal sealed record Entry(string Id, byte[] Fingerprint, WalletFiles Files);

    /// <summary>Holds the two keys of a region, both derived from its slot key: one seals the region and one
    /// fingerprints the wallets inside it.</summary>
    internal sealed class RegionKeys : IDisposable
    {
        public RegionKeys(ReadOnlySpan<byte> slotKey)
        {
            Seal = new PinnedSecret(VaultCipher.KeySizeBytes);
            Fingerprint = new PinnedSecret(VaultCipher.KeySizeBytes);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, slotKey, Seal.Span, ReadOnlySpan<byte>.Empty, "cache/seal/1"u8);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, slotKey, Fingerprint.Span, ReadOnlySpan<byte>.Empty, "cache/fingerprint/1"u8);
        }

        public PinnedSecret Seal { get; }

        public PinnedSecret Fingerprint { get; }

        public void Dispose()
        {
            Seal.Dispose();
            Fingerprint.Dispose();
        }
    }

    /// <summary>
    /// Computes the value that ties a wallet's files to its secrets. The files only open with the same kind,
    /// network, seed and offset (or keys) and ephemeral wallet password. The address of a seed wallet is left out
    /// because it is only known once the wallet opens.
    ///
    /// The input is the lines "seed / network / words / offset / wallet password" (or "kind / network / address /
    /// view key / spend key / wallet password") joined with a newline in UTF-8. Each part goes to the HMAC from a
    /// pinned buffer that is zeroed afterwards, since building one string would route the seed through the
    /// interpolation's pooled buffer, which is returned uncleared.
    /// </summary>
    internal static byte[] Fingerprint(RegionKeys keys, WalletCredentials wallet)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(wallet);
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, keys.Fingerprint.Span);
        if (wallet.Kind == WalletKind.Seed)
        {
            AppendLines(hmac, "seed", wallet.Network.ToString(), wallet.Mnemonic.AsSpan().Trim(), wallet.SeedOffset, wallet.EphemeralWalletPassword);
        }
        else
        {
            AppendLines(hmac, wallet.Kind.ToString(), wallet.Network.ToString(), wallet.Address.AsSpan().Trim(), wallet.ViewKey.AsSpan().Trim(),
                wallet.SpendKey.AsSpan().Trim(), wallet.EphemeralWalletPassword);
        }

        return hmac.GetHashAndReset();
    }

    /// <summary>Returns the wallets in <paramref name="region"/>, most recently used first. The list is empty when
    /// the file is missing, has another size or format, or the region was sealed by another password or is
    /// random. <paramref name="want"/> (id, fingerprint) selects the entries to read; the rest are skipped without
    /// being copied. With <paramref name="refuseUnreadable"/> set, a file that is there and cannot be read throws. The
    /// caller disposes the returned files.</summary>
    internal static List<Entry> Read(string path, int region, RegionKeys keys, Func<string, byte[], bool>? want = null, bool refuseUnreadable = false)
    {
        EnsureRegion(region);
        var entries = new List<Entry>();
        using PinnedSecret? body = OpenRegion(path, region, keys, refuseUnreadable);
        if (body is null)
        {
            return entries;
        }

        try
        {
            Parse(body.Span, entries, want);
        }
        catch (InvalidDataException)
        {
            foreach (Entry e in entries)
            {
                e.Files.Dispose();
            }

            entries.Clear();
        }

        return entries;
    }

    /// <summary>
    /// Merges and writes one region: first the files just <paramref name="taken"/> (most recently used first), then
    /// what the region held for <paramref name="wallets"/> whose fingerprint still matches.
    /// <paramref name="readWith"/> opens the existing content and <paramref name="writeWith"/> seals the result;
    /// they are the same keys except during a password change. Wallets missing from <paramref name="wallets"/> are
    /// dropped. Returns the ids that were kept.
    /// </summary>
    /// <exception cref="IOException">The file is there and cannot be read (another program holds it), or cannot be
    /// written. It stays as it was: written without what it holds, it would lose the progress of both profiles.</exception>
    internal static IReadOnlyList<string> Merge(string path, int region, RegionKeys readWith, RegionKeys writeWith,
        IReadOnlyList<WalletCredentials> wallets, IReadOnlyList<(WalletCredentials Wallet, WalletFiles Files)> taken, bool discardOther)
    {
        List<Entry> previous = Read(path, region, readWith, refuseUnreadable: true);
        try
        {
            Dictionary<string, WalletCredentials> byId = wallets.ToDictionary(w => w.Id, StringComparer.Ordinal);
            var entries = new List<Entry>();
            foreach ((WalletCredentials wallet, WalletFiles files) in taken)
            {
                if (byId.ContainsKey(wallet.Id) && entries.TrueForAll(e => e.Id != wallet.Id))
                {
                    entries.Add(new Entry(wallet.Id, Fingerprint(writeWith, wallet), files));
                }
            }

            foreach (Entry e in previous)
            {
                if (byId.TryGetValue(e.Id, out WalletCredentials? wallet) && entries.TrueForAll(x => x.Id != e.Id)
                    && CryptographicOperations.FixedTimeEquals(e.Fingerprint, Fingerprint(readWith, wallet)))
                {
                    entries.Add(e with { Fingerprint = Fingerprint(writeWith, wallet) });
                }
            }

            return Write(path, region, writeWith, entries, discardOther);
        }
        finally
        {
            foreach (Entry e in previous)
            {
                e.Files.Dispose();
            }
        }
    }

    /// <summary>
    /// Seals what <paramref name="region"/> held for <paramref name="wallets"/> again under the new slot key that a
    /// new password brings, without which it could no longer be read. The other region is copied byte for byte, or
    /// replaced with random bytes when <paramref name="discardOther"/> is set because a duress wipe just destroyed
    /// that profile. Nothing happens when there is no cache file. Failures are swallowed, since the password has
    /// already changed and a failure costs a single rescan.
    /// </summary>
    internal static void Rekey(string path, int region, PinnedSecret oldKey, PinnedSecret newKey, IReadOnlyList<WalletCredentials> wallets, bool discardOther)
    {
        try
        {
            if (!File.Exists(path))
            {
                return;
            }

            using var oldKeys = new RegionKeys(oldKey.Span);
            using var newKeys = new RegionKeys(newKey.Span);
            Merge(path, region, oldKeys, newKeys, wallets, [], discardOther);
        }
        catch (Exception)
        {
            // The old region stays, unreadable under the new key, and those wallets rescan once.
        }
    }

    /// <summary>
    /// Seals <paramref name="entries"/> (most recently used first) into <paramref name="region"/>, taking as many as
    /// fit in order; a wallet that does not fit is left out and rescans next time. The file is then written with
    /// the other region copied byte for byte from the existing file, or random when there is no file. Returns the
    /// ids that were kept. The caller keeps ownership of the entries' files.
    /// </summary>
    /// <param name="discardOther">Set when the other region belonged to a profile destroyed by a duress wipe. It is
    /// then written as new random bytes instead of being copied, which looks the same from outside.</param>
    internal static IReadOnlyList<string> Write(string path, int region, RegionKeys keys, IReadOnlyList<Entry> entries, bool discardOther = false)
    {
        EnsureRegion(region);
        var kept = new List<Entry>();
        long size = 1 + sizeof(ushort);
        foreach (Entry e in entries)
        {
            long need = EntryBytes(e);
            if (kept.Count < ushort.MaxValue && size + need <= MaxBodyBytes)
            {
                kept.Add(e);
                size += need;
            }
        }

        // Pinned like the buffer in OpenRegion, so the collector cannot leave a moved copy of the wallet files.
        using (PinnedSecret body = NewBody(size))
        {
            byte[] sealedRegion = VaultCipher.RandomBytes(RegionBytes);
            Serialize(kept, body.Span);
            Seal(region, keys, body.Span, sealedRegion);
            WriteFile(path, region, sealedRegion, discardOther);
        }

        return kept.Select(e => e.Id).ToList();
    }

    /// <summary>Returns the pinned buffer a region body is built in before sealing; disposal zeroes it.</summary>
    internal static PinnedSecret NewBody(long size) => new(checked((int)size));

    private static void AppendLines(IncrementalHash hmac, string first, string second, ReadOnlySpan<char> third, string fourth, string fifth)
    {
        AppendLine(hmac, first, last: false);
        AppendLine(hmac, second, last: false);
        AppendLine(hmac, third, last: false);
        AppendLine(hmac, fourth, last: false);
        AppendLine(hmac, fifth, last: true);
    }

    private static void AppendLines(IncrementalHash hmac, string first, string second, ReadOnlySpan<char> third, ReadOnlySpan<char> fourth,
        ReadOnlySpan<char> fifth, string sixth)
    {
        AppendLine(hmac, first, last: false);
        AppendLine(hmac, second, last: false);
        AppendLine(hmac, third, last: false);
        AppendLine(hmac, fourth, last: false);
        AppendLine(hmac, fifth, last: false);
        AppendLine(hmac, sixth, last: true);
    }

    private static void AppendLine(IncrementalHash hmac, ReadOnlySpan<char> text, bool last)
    {
        using var utf8 = new PinnedSecret(Encoding.UTF8.GetByteCount(text) + (last ? 0 : 1));
        int written = Encoding.UTF8.GetBytes(text, utf8.Span);
        if (!last)
        {
            utf8.Span[written] = (byte)'\n';
        }

        hmac.AppendData(utf8.Span);
    }

    private static void EnsureRegion(int region)
    {
        if (region is < 0 or >= RegionCount)
        {
            throw new ArgumentOutOfRangeException(nameof(region));
        }
    }

    private static long RegionOffset(int region) => HeaderBytes + ((long)region * RegionBytes);

    private static byte[] AssociatedData(int region, byte part) =>
        [.. Magic, Version, (byte)region, part];

    private static byte[] Header()
    {
        byte[] header = new byte[HeaderBytes];
        Magic.CopyTo(header, 0);
        header[4] = Version;
        header[5] = RegionCount;
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(8), RegionBytes);
        return header;
    }

    /// <summary>Opens the file at <paramref name="path"/> for reading when it is a sync cache of this format and
    /// size, and returns null otherwise. With <paramref name="refuseUnreadable"/> set, a file that is there and cannot be
    /// opened throws, because its content is unknown.</summary>
    private static FileStream? OpenValid(string path, bool refuseUnreadable = false)
    {
        FileStream? fs = null;
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] header = new byte[HeaderBytes];
            if (fs.Length != FileBytes || fs.ReadAtLeast(header, HeaderBytes, throwOnEndOfStream: false) != HeaderBytes
                || !header.AsSpan().SequenceEqual(Header()))
            {
                fs.Dispose();
                return null;
            }

            return fs;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            fs?.Dispose();
            if (refuseUnreadable && ex is not (FileNotFoundException or DirectoryNotFoundException))
            {
                throw;
            }

            return null;
        }
    }

    private static PinnedSecret? OpenRegion(string path, int region, RegionKeys keys, bool refuseUnreadable)
    {
        try
        {
            using FileStream? fs = OpenValid(path, refuseUnreadable);
            if (fs is null)
            {
                return null;
            }

            fs.Position = RegionOffset(region);
            byte[] lengthPart = new byte[LengthPartBytes];
            fs.ReadExactly(lengthPart);
            ulong length;
            using (PinnedSecret? plain = VaultCipher.TryDecrypt(keys.Seal, lengthPart, AssociatedData(region, 0)))
            {
                if (plain is null)
                {
                    return null; // sealed by another password, or random bytes
                }

                length = BinaryPrimitives.ReadUInt64LittleEndian(plain.Span);
            }

            if (length > MaxBodyBytes)
            {
                return null;
            }

            byte[] bodyPart = new byte[Overhead + (int)length];
            fs.ReadExactly(bodyPart);
            return VaultCipher.TryDecrypt(keys.Seal, bodyPart, AssociatedData(region, 1));
        }
        catch (Exception ex) when (!refuseUnreadable && ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static void Seal(int region, RegionKeys keys, ReadOnlySpan<byte> body, Span<byte> target)
    {
        using var aes = new AesGcm(keys.Seal.Span, VaultCipher.TagSizeBytes);
        Span<byte> length = stackalloc byte[sizeof(ulong)];
        BinaryPrimitives.WriteUInt64LittleEndian(length, (ulong)body.Length);
        SealPart(aes, length, target[..LengthPartBytes], AssociatedData(region, 0));
        SealPart(aes, body, target.Slice(LengthPartBytes, Overhead + body.Length), AssociatedData(region, 1));
    }

    /// <summary>Writes [nonce | tag | ciphertext] in the layout <see cref="VaultCipher.Encrypt"/> uses.</summary>
    private static void SealPart(AesGcm aes, ReadOnlySpan<byte> plain, Span<byte> target, ReadOnlySpan<byte> associatedData)
    {
        Span<byte> nonce = target[..VaultCipher.NonceSizeBytes];
        RandomNumberGenerator.Fill(nonce);
        aes.Encrypt(nonce, plain, target.Slice(Overhead, plain.Length),
            target.Slice(VaultCipher.NonceSizeBytes, VaultCipher.TagSizeBytes), associatedData);
    }

    /// <summary>Writes the file through a temporary file swapped in at the end, as the vault is written, so a crash
    /// never leaves half a file. The other region is taken from the file being replaced.</summary>
    private static void WriteFile(string path, int region, byte[] ownRegion, bool discardOther)
    {
        string tmp = path + ".tmp";
        try
        {
            SecureDelete.Discard(tmp); // a write cut short leaves both regions there, which truncating would free untouched
            using (FileStream output = RestrictedFiles.OpenWrite(tmp))
            using (FileStream? existing = OpenValid(path, refuseUnreadable: true))
            {
                output.Write(Header());
                for (int i = 0; i < RegionCount; i++)
                {
                    if (i == region)
                    {
                        output.Write(ownRegion);
                    }
                    else if (existing is not null && !discardOther)
                    {
                        existing.Position = RegionOffset(i);
                        CopyExactly(existing, output, RegionBytes);
                    }
                    else
                    {
                        WriteRandom(output, RegionBytes);
                    }
                }

                output.Flush(flushToDisk: true);
            }
        }
        catch
        {
            SecureDelete.Discard(tmp);
            throw;
        }

        // The displaced version is overwritten in place, as for the vault (see AtomicReplace).
        AtomicReplace.Replace(tmp, path);
    }

    private static void CopyExactly(Stream from, Stream to, int count)
    {
        byte[] buffer = new byte[1 << 20];
        while (count > 0)
        {
            int read = from.Read(buffer, 0, Math.Min(buffer.Length, count));
            if (read == 0)
            {
                throw new EndOfStreamException("The sync cache file is shorter than expected.");
            }

            to.Write(buffer, 0, read);
            count -= read;
        }
    }

    private static void WriteRandom(Stream to, int count)
    {
        byte[] buffer = new byte[1 << 20];
        while (count > 0)
        {
            int chunk = Math.Min(buffer.Length, count);
            RandomNumberGenerator.Fill(buffer.AsSpan(0, chunk));
            to.Write(buffer, 0, chunk);
            count -= chunk;
        }
    }

    private static long EntryBytes(Entry e) =>
        1 + Encoding.UTF8.GetByteCount(e.Id) + e.Fingerprint.Length
        + sizeof(ushort) + Encoding.UTF8.GetByteCount(e.Files.Address)
        + sizeof(uint) + e.Files.Keys.Length + sizeof(uint) + e.Files.Cache.Length;

    private static void Serialize(List<Entry> entries, Span<byte> body)
    {
        body[0] = BodyVersion;
        BinaryPrimitives.WriteUInt16LittleEndian(body[1..], (ushort)entries.Count);
        int at = 1 + sizeof(ushort);
        foreach (Entry e in entries)
        {
            byte[] id = Encoding.UTF8.GetBytes(e.Id);
            byte[] address = Encoding.UTF8.GetBytes(e.Files.Address);
            if (id.Length > byte.MaxValue || address.Length > ushort.MaxValue || e.Fingerprint.Length != 32)
            {
                throw new ArgumentException("The wallet id, address or fingerprint is too long for the sync cache.");
            }

            body[at++] = (byte)id.Length;
            id.CopyTo(body[at..]);
            at += id.Length;
            e.Fingerprint.CopyTo(body[at..]);
            at += e.Fingerprint.Length;
            BinaryPrimitives.WriteUInt16LittleEndian(body[at..], (ushort)address.Length);
            at += sizeof(ushort);
            address.CopyTo(body[at..]);
            at += address.Length;
            at = WriteBlob(body, at, e.Files.Keys);
            at = WriteBlob(body, at, e.Files.Cache);
        }
    }

    private static int WriteBlob(Span<byte> body, int at, byte[] blob)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(body[at..], (uint)blob.Length);
        at += sizeof(uint);
        blob.CopyTo(body[at..]);
        return at + blob.Length;
    }

    private static void Parse(ReadOnlySpan<byte> body, List<Entry> entries, Func<string, byte[], bool>? want)
    {
        if (body.Length < 1 + sizeof(ushort) || body[0] != BodyVersion)
        {
            throw new InvalidDataException("The sync cache body has an unknown format.");
        }

        int count = BinaryPrimitives.ReadUInt16LittleEndian(body[1..]);
        int at = 1 + sizeof(ushort);
        int initialCount = entries.Count;
        try
        {
            for (int i = 0; i < count; i++)
            {
                int idLength = Take(body, ref at, 1)[0];
                string id = Encoding.UTF8.GetString(Take(body, ref at, idLength));
                byte[] fingerprint = Take(body, ref at, 32).ToArray();
                int addressLength = BinaryPrimitives.ReadUInt16LittleEndian(Take(body, ref at, sizeof(ushort)));
                string address = Encoding.UTF8.GetString(Take(body, ref at, addressLength));
                bool isWanted = want is null || want(id, fingerprint);
                byte[]? keys = TakeBlob(body, ref at, isWanted);
                byte[]? cache;
                try
                {
                    cache = TakeBlob(body, ref at, isWanted);
                }
                catch
                {
                    if (keys is not null)
                    {
                        CryptographicOperations.ZeroMemory(keys);
                    }

                    throw;
                }

                if (isWanted)
                {
                    entries.Add(new Entry(id, fingerprint, new WalletFiles(keys!, cache!, address)));
                }
            }
        }
        catch
        {
            for (int j = entries.Count - 1; j >= initialCount; j--)
            {
                entries[j].Files.Dispose();
                entries.RemoveAt(j);
            }

            throw;
        }
    }

    /// <summary>Reads a length-prefixed blob, copying it to the pinned heap when <paramref name="copy"/> is set and
    /// otherwise only skipping over it.</summary>
    private static byte[]? TakeBlob(ReadOnlySpan<byte> body, ref int at, bool copy)
    {
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(Take(body, ref at, sizeof(uint)));
        if (length > (uint)(body.Length - at))
        {
            throw new InvalidDataException("A sync cache entry extends beyond the body.");
        }

        ReadOnlySpan<byte> blob = Take(body, ref at, (int)length);
        if (!copy)
        {
            return null;
        }

        byte[] result = GC.AllocateUninitializedArray<byte>((int)length, pinned: true);
        blob.CopyTo(result);
        return result;
    }

    private static ReadOnlySpan<byte> Take(ReadOnlySpan<byte> body, ref int at, int count)
    {
        if (count < 0 || count > body.Length - at)
        {
            throw new InvalidDataException("A sync cache entry extends beyond the body.");
        }

        ReadOnlySpan<byte> part = body.Slice(at, count);
        at += count;
        return part;
    }
}
