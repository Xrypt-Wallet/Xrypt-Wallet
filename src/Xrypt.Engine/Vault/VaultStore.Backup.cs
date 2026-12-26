namespace Xrypt.Engine.Vault;

public sealed partial class VaultStore
{
    /// <summary>
    /// Returns the bytes an exported backup of the vault at <paramref name="path"/> holds: the file as it is. A duress wipe
    /// that could not be written yet (see <see cref="PendingWipes"/>) is applied to them, and its flag used up, since the
    /// copy would otherwise carry the wiped profile to a place no later write reaches. The vault itself is not written: an
    /// open session goes by the file as it last left it.
    /// </summary>
    /// <exception cref="InvalidDataException">The vault is damaged, which is never exported as a backup.</exception>
    public static byte[] ReadForBackup(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        lock (TurnAt(path)) // a save that writes the wipe between the two steps would leave nothing to apply to the older file
        {
            byte[] bytes = VaultImage.ReadFile(path);
            VaultImage image = VaultImage.Deserialize(bytes);
            var store = new VaultStore(path, image);
            PendingWipes.TryGetValue(store.Key, out PendingWipe? pending);
            if (!store.ApplyPendingWipe(image))
            {
                return bytes;
            }

            if (pending is not null && image.GetSlotBytes(OtherSlot(pending.Slot)).AsSpan().SequenceEqual(pending.AsOpened))
            {
                image.SetResealedSlot(OtherSlot(pending.Slot), pending.Resealed);
            }

            return image.Serialize();
        }
    }

    /// <summary>
    /// Does what <see cref="FinishPendingDuressWork()"/> does for the vault at <paramref name="path"/>, before a restore
    /// puts another one in its place. The replaced vault is kept, and a wipe still waiting then would never reach it: it
    /// belongs to that vault alone and is dropped once another one is there. Call it while no session is open.
    /// </summary>
    /// <exception cref="IOException">The vault still cannot be written, so it must not be replaced now.</exception>
    public static void FinishPendingDuressWorkBeforeRestore(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        FinishPendingDuressWork(path);
        if (PendingWipes.ContainsKey(Path.GetFullPath(path)))
        {
            throw new IOException("The vault file could not be written. Another program may have it open.");
        }
    }
}
