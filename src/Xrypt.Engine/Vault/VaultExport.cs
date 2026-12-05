using Xrypt.Engine.Files;

namespace Xrypt.Engine.Vault;

/// <summary>
/// Writes an exported copy of the vault where the user chose. The copy is written in full and flushed under a
/// temporary name beside the destination, and only then takes the destination's name (see
/// <see cref="AtomicReplace.Replace"/>), so an earlier backup there is replaced only by a complete one, after which
/// it is overwritten like the vault's own earlier versions. The vault file under any of its names, and every place in
/// the folder that holds it, are refused: an export onto the vault would report one copy as two, and a write that
/// failed there could damage the only one.
/// </summary>
public static class VaultExport
{
    /// <summary>Said when the destination is the vault itself or lies in the folder that holds it.</summary>
    public const string InVaultFolderText = "A backup cannot be saved over the vault or in the folder that holds it. Choose another place.";

    /// <summary>Said when an existing file at the destination could not be told apart from the vault.</summary>
    public const string UncheckedText = "Whether that file is the vault itself could not be checked, so it was left as it is. Choose a new file name.";

    /// <summary>Returns the text said when a file already has the name that a swap keeps the replaced backup under.</summary>
    public static string PreviousInTheWayText(string previous) =>
        $"A file named {Path.GetFileName(previous)} is in the way of the export and was left as it is. Delete it, or choose another file name.";

    /// <summary>
    /// Writes <paramref name="image"/>, a complete vault file read from <paramref name="vaultPath"/>, to
    /// <paramref name="destination"/>. Throws <see cref="IOException"/>, with a text for the user, when the
    /// destination is refused or the write fails; the destination then keeps what it held.
    /// </summary>
    public static void Write(ReadOnlySpan<byte> image, string vaultPath, string destination)
    {
        string vault = Path.GetFullPath(vaultPath);
        string target = Path.GetFullPath(destination);
        string vaultFolder = Path.GetDirectoryName(vault) ?? throw new IOException(InVaultFolderText);
        string folder = Path.GetDirectoryName(target) ?? throw new IOException(InVaultFolderText);
        if (IsSameOrBelow(folder, vaultFolder))
        {
            throw new IOException(InVaultFolderText);
        }

        if (new FileInfo(target).LinkTarget is not null)
        {
            throw new IOException($"Writing through a symbolic link or reparse point is not allowed ({target}).");
        }

        if (File.Exists(target))
        {
            // A second name of the vault file (a hard link) is the vault itself, wherever it lies.
            if (FileLinks.Read(target) is not { } existing || FileLinks.Read(vault) is not { } live)
            {
                throw new IOException(UncheckedText);
            }

            if (existing.Identity == live.Identity)
            {
                throw new IOException(InVaultFolderText);
            }
        }

        // The swap keeps the file it replaces under this name until it has overwritten it, and would overwrite and
        // delete whatever else is there, so a file already named so is never touched: choose another name.
        string previous = AtomicReplace.PreviousPath(target);
        if (File.Exists(previous) || Directory.Exists(previous) || new FileInfo(previous).LinkTarget is not null)
        {
            throw new IOException(PreviousInTheWayText(previous));
        }

        string temp = Path.Combine(folder, ".xrypt-export-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (FileStream fs = RestrictedFiles.OpenWrite(temp, FileMode.CreateNew))
            {
                fs.Write(image);
                fs.Flush(flushToDisk: true);
            }

            // The chosen folder may be the vault's own under another path (a link, a mount or a short name). The
            // temporary file then shows up beside the vault.
            if (File.Exists(Path.Combine(vaultFolder, Path.GetFileName(temp))))
            {
                throw new IOException(InVaultFolderText);
            }

            if (OperatingSystem.IsWindows() && File.Exists(target))
            {
                RestrictedFiles.Tighten(target); // ReplaceFile keeps the access list of the file it replaces
            }

            AtomicReplace.Replace(temp, target);
        }
        finally
        {
            SecureDelete.Discard(temp); // still there only when the write or the swap failed, and a whole copy of the vault
        }
    }

    /// <summary>Returns whether <paramref name="folder"/> is <paramref name="root"/> or lies below it, compared the way
    /// the file system does: Linux is case-sensitive, Windows and macOS are not.</summary>
    private static bool IsSameOrBelow(string folder, string root)
    {
        StringComparison comparison = OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        string inner = Path.TrimEndingDirectorySeparator(folder);
        string outer = Path.TrimEndingDirectorySeparator(root);
        return inner.Equals(outer, comparison) || inner.StartsWith(outer + Path.DirectorySeparatorChar, comparison);
    }
}
