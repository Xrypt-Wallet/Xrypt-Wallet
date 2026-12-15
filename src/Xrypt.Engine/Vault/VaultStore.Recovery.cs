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

    private void SaveRecovery()
    {
        string recovery = RecoveryPath(_path);
        string tmp = recovery + ".tmp";
        byte[] previous = VaultImage.ReadFile(_path);
        VaultImage.Deserialize(previous);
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

        // Never replace a newer format or an intact file, even if the prompt is stale.
        using (FileStream stream = File.OpenRead(path))
        {
            Span<byte> prefix = stackalloc byte[5];
            if (stream.ReadAtLeast(prefix, 5, throwOnEndOfStream: false) == 5 && prefix[4] > VaultImage.CurrentFormat)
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
                store._image = candidate;
                if (match.Wiped)
                {
                    ShredSiblingCopies(path);
                }

                session = new OpenVault(store, match.Slot, match.Profile, match.Wiped);
                return true;
            }
            catch
            {
                match.Slot.Dispose();
                throw;
            }
        });
        return (check, session);
    }
}
