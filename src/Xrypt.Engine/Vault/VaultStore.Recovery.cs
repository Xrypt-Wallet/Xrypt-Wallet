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

    // The copy is a convenience: one that cannot be refreshed (another program holds it) must not stop the vault
    // write. What stays is an older generation, which never holds a revoked password, because a password change
    // retires the copy or fails.
    private void TrySaveRecovery()
    {
        try
        {
            SaveRecovery();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            // SaveRecovery leaves no temporary copy behind.
        }
    }

    /// <summary>
    /// Makes the folder after a duress wipe look as it does after a normal unlock or save. The wipe's write and the
    /// shredding of the earlier copies leave no recovery copy, while every normal write keeps the previous generation.
    /// So the opened slot is sealed once more (new nonce, same key) and written as a normal write, which keeps the
    /// wiped vault now on disk as the recovery copy: one slot differs between the two files, as after any unlock, and
    /// neither holds the wiped profile. Runs only after the wipe reached the disk. Silent and best effort.
    /// </summary>
    private void RefreshTraceAfterWipe(int slotIndex, PinnedSecret key, byte[] salt)
    {
        try
        {
            if (PendingWipeSlot is not null)
            {
                return; // the wipe is not on disk yet, so the file there must not become a copy
            }

            // Where the folder cannot be flushed (Linux and macOS), a normal write keeps the version it displaces
            // beside the vault, and right after a wipe no earlier version is to stay there; the wipe's own trace stays.
            if (!OperatingSystem.IsWindows() && !AtomicReplace.SyncFolder(_path))
            {
                return;
            }

            VaultImage next = _image.Copy();
            using PinnedSecret? payload = next.OpenSlotWithKey(slotIndex, key);
            if (payload is null)
            {
                return;
            }

            next.SealSlot(slotIndex, key, salt, payload.Span);
            if (PersistQuietly(next, wipes: false))
            {
                _image = next;
            }
        }
        catch
        {
            // Silent, like the wipe itself.
        }
    }

    /// <summary>
    /// Puts back, after a duress wipe shredded it, a recovery copy where a restore with the duress password would
    /// leave one: <paramref name="source"/> (the copy the restore read) with the wiped slot replaced by the random
    /// bytes <paramref name="wiped"/> holds there, under the copy's old modification time. A restore with the other
    /// password keeps the copy as it was, so the folder shows the same files, sizes and times. Best effort.
    /// </summary>
    private void KeepWipedRecovery(VaultImage source, VaultImage wiped, int wipedSlot, DateTime? keepTimeUtc)
    {
        try
        {
            VaultImage copy = source.Copy();
            copy.SetSlotBytes(wipedSlot, wiped.GetSlotBytes(wipedSlot));
            WriteRecoveryCopy(copy.Serialize(), keepTimeUtc);
        }
        catch
        {
            // Silent, like the wipe itself.
        }
    }

    /// <summary>Overwrites slot <paramref name="slotIndex"/> of the damaged file at <paramref name="path"/> with random
    /// bytes in place, keeping its size and modification time, so the folder looks as after a failed normal restore
    /// (the file was damaged before and stays damaged). A link is left alone. Silent and best effort, like the wipe.</summary>
    private static void InvalidateSlotInPlace(string path, int slotIndex)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || SecureDelete.IsLink(info))
            {
                return;
            }

            DateTime time = info.LastWriteTimeUtc;
            (int offset, int length) = VaultImage.SlotRange(slotIndex);
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
            {
                if (stream.Length <= offset)
                {
                    return;
                }

                stream.Position = offset;
                stream.Write(VaultCipher.RandomBytes((int)Math.Min(length, stream.Length - offset)));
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

    private void SaveRecovery() => WriteRecoveryCopy(VaultImage.ReadFile(_path), keepTimeUtc: null);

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

        using (FileStream stream = RestrictedFiles.OpenWrite(tmp, FileMode.CreateNew))
        {
            stream.Write(previous);
            stream.Flush(flushToDisk: true);
        }

        try
        {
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

    private static void RequireDamagedFile(string path)
    {
        if (PendingWipes.ContainsKey(Path.GetFullPath(path)) || PendingShreds.ContainsKey(Path.GetFullPath(path))
            || !File.Exists(path) || SecureDelete.IsLink(new FileInfo(path)))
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
        RequireDamagedFile(path);
        string copy = RecoveryPath(path);
        if (!File.Exists(copy) || SecureDelete.IsLink(new FileInfo(copy)))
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
                RequireDamagedFile(path);
                DiscardTemporary(path);
                using (FileStream output = RestrictedFiles.OpenWrite(tmp, FileMode.CreateNew))
                {
                    output.Write(candidate.Serialize());
                    output.Flush(flushToDisk: true);
                }

                ReadImage(tmp);
                RequireDamagedFile(path);
                File.Replace(tmp, path, UnusedReplacedPath(path));
                replaced = true;
                store._image = candidate;
                if (match.Wiped)
                {
                    ShredSiblingCopies(path);
                    store.KeepWipedRecovery(source, candidate, match.WipedSlot, copyTime);
                }

                session = new OpenVault(store, match.Slot, match.Profile, match.Wiped);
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
                    if (!replaced)
                    {
                        InvalidateSlotInPlace(path, match.WipedSlot);
                    }

                    store.KeepWipedRecovery(source, candidate, match.WipedSlot, copyTime);
                }

                match.Slot.Dispose();
                throw;
            }
        });
        return (check, session);
    }
}
