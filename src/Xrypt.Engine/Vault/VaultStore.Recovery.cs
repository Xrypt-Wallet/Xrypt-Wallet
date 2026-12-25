using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;

namespace Xrypt.Engine.Vault;

public sealed partial class VaultStore
{
    // Keep both names in the set already covered by duress, auto-destroy and their retries.
    internal static string RecoveryPath(string path) => path + ReplacedSuffix + "recovery";

    /// <summary>Retires the previous generation before a password change or an explicit backup restore.</summary>
    public static void DiscardRecovery(string path)
    {
        string recovery = RecoveryPath(path);
        foreach (string name in new[] { recovery + ".tmp", recovery })
        {
            if (IsNameTaken(name))
            {
                AtomicReplace.ShredReplacedCopy(name, path);
                if (IsNameTaken(name))
                {
                    throw new IOException("Close other programs using the recovery copy and try again.");
                }
            }
        }
    }

    /// <summary>
    /// Copies the vault just written to the recovery copy, so that the two files are equal at rest. A copy one save
    /// older would differ from the vault in exactly the slot used last, and one image of the folder would then show
    /// anyone who holds the other password that a second profile is in use. After a duress wipe the copy is made in the
    /// same way, so the folder looks as after a normal unlock, and neither file holds the wiped profile.
    ///
    /// It runs after the swap: until then the older copy stays, so a whole vault exists at every moment. The copy is a
    /// convenience, so one that cannot be refreshed (another program holds it, the disk is full) must not stop a save.
    /// What stays then is an older version until the next save; it never holds a revoked password, because a password
    /// change retires the copy or fails, and never a wiped profile (see <see cref="WriteRecoveryCopy"/>).
    /// </summary>
    private void TrySaveRecovery()
    {
        try
        {
            WriteRecoveryCopy(VaultImage.ReadFile(_path), keepTimeUtc: null);
        }
        catch
        {
            // Silent, whatever failed: an error here would tell a duress unlock from a normal one. WriteRecoveryCopy
            // leaves no temporary copy behind.
        }
    }

    /// <summary>Returns whether no vault exists at <paramref name="path"/> while a whole recovery copy of one waits beside
    /// it, as when a sync client, an antivirus quarantine or a slip in the file manager removed the vault.</summary>
    public static bool IsMissingWithRecovery(string path) => !IsNameTaken(path) && CanRecover(path);

    /// <summary>Gives the recovery copy of a vault that is gone a dated name, before another vault takes its place: the
    /// first save of that one would otherwise overwrite what may be the last copy of the wallets. That includes a damaged copy
    /// and one of a newer version, which may still be of use, but not one that a duress wipe could not shred yet. Returns the
    /// new name, or null when there is nothing to keep. Call it before the new vault is written, also as a temporary
    /// file.</summary>
    /// <exception cref="IOException">The copy could not be renamed, and nothing was changed.</exception>
    public static string? KeepRecoveryOfMissingVault(string path)
    {
        if (IsNameTaken(path) || !IsNameTaken(RecoveryPath(path)) || HoldsWipedProfile(path))
        {
            return null;
        }

        try
        {
            string kept = UnusedReplacedPath(path);
            File.Move(RecoveryPath(path), kept, overwrite: false);
            return kept;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new IOException("The copy of the missing vault could not be kept, so nothing was changed. Close other programs using it and try again.", ex);
        }
    }

    /// <summary>Gives the copy its name back when the new vault could not be written, so that the lock screen still offers it.
    /// Best effort: under its dated name it is not lost either.</summary>
    public static void PutRecoveryBack(string path, string? kept)
    {
        try
        {
            if (kept is not null && !IsNameTaken(path) && !IsNameTaken(RecoveryPath(path)))
            {
                File.Move(kept, RecoveryPath(path), overwrite: false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // it keeps the dated name
        }
    }

    /// <summary>Returns whether a duress wipe could not shred the recovery copy yet, which then still holds the wiped
    /// profile.</summary>
    private static bool HoldsWipedProfile(string path)
    {
        string full = Path.GetFullPath(path);
        return PendingShreds.TryGetValue(full, out LeftCopies? left)
            && (left.Copies is null || left.Copies.Contains(RecoveryPath(full), PathKeys));
    }

    /// <summary>
    /// Puts back, after a duress wipe shredded it, a recovery copy where a restore with the duress password would
    /// leave one: <paramref name="copy"/> (what the restore read, with random bytes in the wiped slot) under the copy's old
    /// modification time. A restore with the other password keeps the copy as it was, so the folder shows the same files,
    /// sizes and times. Best effort.
    /// </summary>
    private void KeepWipedRecovery(byte[] copy, DateTime? keepTimeUtc)
    {
        try
        {
            WriteRecoveryCopy(copy, keepTimeUtc);
        }
        catch
        {
            // Silent, like the wipe itself.
        }
    }

    /// <summary>
    /// Overwrites slot <paramref name="slotIndex"/> and the checksum of the damaged file at <paramref name="path"/> in place,
    /// keeping its size and modification time, so the folder looks as after a failed normal restore (the file was damaged before
    /// and stays damaged). Where the file had the byte of the recovery copy (<paramref name="before"/>) it gets the one the copy
    /// has now (<paramref name="after"/>), so the two files differ in the same places as before the wipe: random bytes of its
    /// own would show in one look at the folder that a slot was destroyed. Where the damage is, a zero stays, since damaged
    /// blocks are often zeros, and anything else becomes another random byte, since it may be an older version of the slot.
    /// A link is left alone. Silent and best effort, like the wipe.
    /// </summary>
    private static void InvalidateSlotInPlace(string path, int slotIndex, byte[] before, byte[] after)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || SecureDelete.IsLink(info))
            {
                return;
            }

            DateTime time = info.LastWriteTimeUtc;
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                (int Offset, int Length)[] ranges = [VaultImage.SlotRange(slotIndex), (VaultImage.LegacyFileBytes, after.Length - VaultImage.LegacyFileBytes)];
                foreach ((int offset, int length) in ranges)
                {
                    if (stream.Length <= offset || length == 0)
                    {
                        continue;
                    }

                    byte[] bytes = new byte[(int)Math.Min(length, stream.Length - offset)];
                    stream.Position = offset;
                    stream.ReadExactly(bytes);
                    byte[] random = VaultCipher.RandomBytes(bytes.Length);
                    for (int i = 0; i < bytes.Length; i++)
                    {
                        byte copy = after[offset + i];
                        bytes[i] = bytes[i] == before[offset + i] ? copy
                            : bytes[i] == 0 ? (byte)0
                            : random[i] == copy ? (byte)(copy ^ 1) : random[i];
                    }

                    stream.Position = offset;
                    stream.Write(bytes);
                }

                stream.Flush(flushToDisk: true);
            }

            File.SetLastWriteTimeUtc(path, time);
        }
        catch
        {
            // Silent, like the wipe itself.
        }
    }

    private static DateTime? RecoveryTimeUtc(string path)
    {
        try
        {
            string copy = RecoveryPath(path);
            return File.Exists(copy) ? File.GetLastWriteTimeUtc(copy) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Writes <paramref name="data"/>, a whole vault, as the recovery copy, verified by reading it back. A
    /// file that still holds a slot a pending duress wipe destroys is refused, so the copy never keeps a wiped
    /// profile. <paramref name="keepTimeUtc"/>, when given, becomes the copy's modification time.</summary>
    private void WriteRecoveryCopy(byte[] data, DateTime? keepTimeUtc)
    {
        string recovery = RecoveryPath(_path);
        string tmp = recovery + ".tmp";
        byte[] previous = data;
        VaultImage image = VaultImage.Deserialize(previous);
        if (PendingWipes.TryGetValue(Key, out PendingWipe? pending) && image.SlotSalt(pending.Slot).SequenceEqual(pending.Salt))
        {
            throw new IOException("The recovery copy would keep a wiped profile.");
        }

        if (IsNameTaken(tmp))
        {
            AtomicReplace.ShredReplacedCopy(tmp, _path);
        }

        try
        {
            using (FileStream stream = RestrictedFiles.OpenWrite(tmp, FileMode.CreateNew))
            {
                stream.Write(previous);
                stream.Flush(flushToDisk: true);
            }

            if (!VaultImage.ReadFile(tmp).AsSpan().SequenceEqual(previous))
            {
                throw new IOException("The recovery copy could not be verified.");
            }

            if (IsNameTaken(recovery))
            {
                AtomicReplace.ShredReplacedCopy(recovery, _path);
            }

            File.Move(tmp, recovery, overwrite: false);
            if (keepTimeUtc is { } time)
            {
                File.SetLastWriteTimeUtc(recovery, time);
            }
        }
        finally
        {
            if (IsNameTaken(tmp))
            {
                AtomicReplace.ShredReplacedCopy(tmp, _path);
            }
        }
    }

    /// <summary>Throws unless the vault at <paramref name="path"/> is missing, or is a file that cannot be read as one, so
    /// that a restore never replaces a vault that still opens or belongs to a newer version.</summary>
    private static void RequireLostVault(string path)
    {
        if (!IsNameTaken(path))
        {
            return;
        }

        if (!File.Exists(path) || SecureDelete.IsLink(new FileInfo(path)))
        {
            throw new IOException("The vault cannot be replaced.");
        }

        // Never replace a newer format or an intact file, even if the prompt is stale. Byte 4 is a version only after
        // the magic: any other file is damaged, whatever that byte holds.
        using (FileStream stream = File.OpenRead(path))
        {
            Span<byte> prefix = stackalloc byte[5];
            if (stream.ReadAtLeast(prefix, 5, throwOnEndOfStream: false) == 5 && VaultImage.StartsWithMagic(prefix)
                && prefix[4] > VaultImage.CurrentFormat)
            {
                throw new IOException("Update Xrypt to open this vault.");
            }
        }

        try
        {
            ReadImage(path);
        }
        catch (InvalidDataException)
        {
            return;
        }

        throw new IOException("The vault is readable again. Unlock it normally.");
    }

    private static VaultImage LoadRecovery(string path)
    {
        RequireLostVault(path);
        string copy = RecoveryPath(path);

        // A copy that a duress wipe could not shred yet still holds the wiped profile, so it is not offered. A wipe that
        // could not be written yet does not count: it is applied to the copy before any password is tried, and refusing
        // here would let the screen show that a wipe happened.
        if (HoldsWipedProfile(path) || !File.Exists(copy) || SecureDelete.IsLink(new FileInfo(copy)))
        {
            throw new IOException("No recovery copy is available.");
        }

        return ReadImage(copy);
    }

    public static bool CanRecover(string path)
    {
        try
        {
            LoadRecovery(path);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return false;
        }
    }

    /// <summary>Restores only after explicit selection and a successful, counted unlock of the previous generation.
    /// The normal slot policy runs before any data becomes live. The damaged file is retained for manual recovery
    /// unless the password triggers a wipe.</summary>
    public static (PasswordCheck Check, OpenVault? Session) RecoverSession(string path, PinnedSecret password, AttemptLimiter limiter)
    {
        ArgumentNullException.ThrowIfNull(limiter);
        VaultImage source = LoadRecovery(path);
        var store = new VaultStore(path, source);
        OpenVault? session = null;
        PasswordCheck check = limiter.Check(password, pw =>
        {
            VaultImage restored = source.Copy();
            store.ApplyPendingWipe(restored); // a profile wiped earlier in this run never reaches the disk again
            Opened? match = store.OpenWithPolicy(pw, out VaultImage candidate, source.Copy());
            if (match is null)
            {
                return false;
            }

            string tmp = path + ".tmp";
            DateTime? copyTime = RecoveryTimeUtc(path);
            bool replaced = false;
            try
            {
                RequireLostVault(path);
                DiscardTemporary(path);
                using (FileStream output = RestrictedFiles.OpenWrite(tmp, FileMode.CreateNew))
                {
                    output.Write(restored.Serialize());
                    output.Flush(flushToDisk: true);
                }

                ReadImage(tmp);
                RequireLostVault(path);
                if (IsNameTaken(path))
                {
                    File.Replace(tmp, path, UnusedReplacedPath(path));
                }
                else
                {
                    File.Move(tmp, path, overwrite: false);
                }

                // The copy is back as it was, and the rest is an ordinary unlock of it. A duress password still has its flag on
                // disk until the earlier copies are gone, so a stop at any moment leaves a wipe that its next use finishes.
                replaced = true;
                store._image = restored;
                store.StoreOpened(match, candidate);
                session = new OpenVault(store, match.Slot, match.Profile, match.Wiped) { IsRestoredFromCopy = true };
                return true;
            }
            catch
            {
                // The duress password is proven, so the wipe holds and the copy that still has the wiped profile goes
                // even when the restore cannot be written; otherwise the next attempt could restore that profile.
                // The pending wipe lives in memory only, so the wiped slot in the damaged live file is overwritten
                // too: that file still holds it, and a restart would otherwise leave it on disk.
                if (match.Wiped)
                {
                    store.ArmPendingWipe(match);
                    ShredSiblingCopies(path);
                    byte[] before = source.Serialize();
                    VaultImage wiped = source.Copy();
                    wiped.SetSlotBytes(match.WipedSlot, candidate.GetSlotBytes(match.WipedSlot));
                    byte[] after = wiped.Serialize();
                    if (!replaced)
                    {
                        InvalidateSlotInPlace(path, match.WipedSlot, before, after);
                    }

                    store.KeepWipedRecovery(after, copyTime);
                }

                match.Slot.Dispose();
                throw;
            }
        });
        return (check, session);
    }
}
