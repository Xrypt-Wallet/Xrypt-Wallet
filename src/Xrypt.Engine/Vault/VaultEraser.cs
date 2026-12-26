using Xrypt.Engine.Files;

namespace Xrypt.Engine.Vault;

/// <summary>
/// Destroys the vault after too many wrong passwords. Both slots go, because the app cannot tell the real one
/// from the decoy and cannot open the decoy. The temporary and replaced versions left by a write or a restore
/// (<c>wallets.dat.replaced-*</c>) go too, as does the sync cache with its own leftovers. Each name is overwritten in
/// place and deleted when it is the file's only name; a name shared with another is only unlinked, so a
/// hard-linked copy keeps its bytes and the last remaining name in the folder is the one overwritten. Nothing
/// else is touched, inside the folder (settings, the attempt state, logs) or outside it. The usual limits of
/// overwriting apply on SSDs, copy-on-write file systems and snapshots. Nothing is logged.
/// </summary>
public static class VaultEraser
{
    /// <summary>Test hook called with each name before it is destroyed; throwing simulates an interrupted process.</summary>
    internal static readonly AsyncLocal<Action<string>?> BeforeEachForTesting = new();

    /// <summary>
    /// Destroys the vault at <paramref name="vaultPath"/> and every copy the program keeps next to it.
    /// <paramref name="markPending"/> runs first (a start that finds the mark set repeats this before building any
    /// screen) and <paramref name="complete"/> runs once every name is gone. The method can be rerun at any point,
    /// since names that are already gone are skipped. Failing to write the mark does not stop the destruction.
    /// </summary>
    /// <exception cref="IOException">A name survived two passes, typically a file held open by another program.
    /// <paramref name="complete"/> is not called, so the mark remains and the next start retries.</exception>
    public static void Destroy(string vaultPath, Action markPending, Action complete)
    {
        ArgumentException.ThrowIfNullOrEmpty(vaultPath);
        ArgumentNullException.ThrowIfNull(markPending);
        ArgumentNullException.ThrowIfNull(complete);
        string full = Path.GetFullPath(vaultPath);

        try
        {
            markPending();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Only the resume after a crash is lost; the vault is still destroyed.
        }

        VaultStore.DestroyInTurn(full, () => Erase(full));
        complete();
    }

    private static void Erase(string full)
    {
        for (int pass = 0; pass < 2; pass++)
        {
            foreach (string name in NamesOf(full))
            {
                BeforeEachForTesting.Value?.Invoke(name);
                AtomicReplace.ShredPrevious(name);
            }

            if (!NamesOf(full).Any(Exists))
            {
                return;
            }
        }

        throw new IOException("Part of the vault is in use by another program and could not be destroyed. The next start tries again.");
    }

    /// <summary>Runs <see cref="Destroy"/> on a worker thread, since the sync cache alone is 128 MiB to overwrite.</summary>
    public static Task DestroyAsync(string vaultPath, Action markPending, Action complete) =>
        Task.Run(() => Destroy(vaultPath, markPending, complete));

    /// <summary>Lists every name the program writes for a vault, in destruction order with the vault first.</summary>
    internal static List<string> NamesOf(string vaultPath)
    {
        string sync = ScanCache.PathFor(vaultPath);
        var names = new List<string> { vaultPath, vaultPath + ".tmp", AtomicReplace.PreviousPath(vaultPath) };
        names.AddRange(ReplacedCopies(vaultPath));
        names.AddRange([sync, sync + ".tmp", AtomicReplace.PreviousPath(sync)]);
        return names;
    }

    private static List<string> ReplacedCopies(string vaultPath)
    {
        string? dir = Path.GetDirectoryName(vaultPath);
        if (dir is null || !Directory.Exists(dir))
        {
            return [];
        }

        return Directory.EnumerateFiles(dir, Path.GetFileName(vaultPath) + ".replaced-*").Order(StringComparer.Ordinal).ToList();
    }

    /// <summary>Returns true when a file, or a link to anything or nothing, holds this name.</summary>
    private static bool Exists(string path) => File.Exists(path) || new FileInfo(path).LinkTarget is not null;
}
