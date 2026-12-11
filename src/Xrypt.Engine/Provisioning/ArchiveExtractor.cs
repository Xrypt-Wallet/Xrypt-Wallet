using System.Formats.Tar;
using System.IO.Compression;
using ICSharpCode.SharpZipLib.BZip2;
using Xrypt.Engine.Files;

namespace Xrypt.Engine.Provisioning;

/// <summary>
/// Copies a single named file out of a Monero CLI archive (.zip on Windows, .tar.bz2 elsewhere), or the few
/// files Tor and its bridge transport need out of a Tor Expert Bundle (.tar.gz). The archive already matched the signed checksum, so
/// its content is what was published. Even so, no path from inside the archive decides where a file is
/// written (only the entry's own name is compared), and the amount written is capped.
/// </summary>
internal static class ArchiveExtractor
{
    /// <summary>The size cap per file. monero-wallet-rpc takes a few tens of MB, so a file this large is not it.</summary>
    internal const long MaxFileBytes = 512L * 1024 * 1024;

    /// <summary>Extracts the first entry named <paramref name="fileName"/> to <paramref name="destination"/>,
    /// which is created and must not exist yet.</summary>
    /// <exception cref="InvalidOperationException">The archive has no such file, or the file is too large.</exception>
    public static void ExtractFile(string archivePath, string fileName, string destination, CancellationToken ct)
    {
        if (archivePath.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
        {
            ExtractFromZip(archivePath, fileName, destination, ct);
        }
        else if (archivePath.EndsWith(".tar.bz2", StringComparison.OrdinalIgnoreCase))
        {
            ExtractFromTarBz2(archivePath, fileName, destination, ct);
        }
        else
        {
            throw new InvalidOperationException("The archive format is not supported.");
        }
    }

    private static void ExtractFromZip(string archivePath, string fileName, string destination, CancellationToken ct)
    {
        using ZipArchive zip = ZipFile.OpenRead(archivePath);
        ZipArchiveEntry? entry = zip.Entries.FirstOrDefault(e => NameOf(e.FullName) == fileName);
        if (entry is null)
        {
            throw new InvalidOperationException($"{fileName} is not in the downloaded archive.");
        }

        if (entry.Length > MaxFileBytes)
        {
            throw new InvalidOperationException($"{fileName} in the archive is larger than expected.");
        }

        using Stream source = entry.Open();
        CopyCapped(source, destination, ct);
    }

    private static void ExtractFromTarBz2(string archivePath, string fileName, string destination, CancellationToken ct)
    {
        using FileStream file = File.OpenRead(archivePath);
        using var bzip2 = new BZip2InputStream(file);
        using var tar = new TarReader(bzip2);
        while (tar.GetNextEntry() is { } entry)
        {
            ct.ThrowIfCancellationRequested();
            if (entry.EntryType is TarEntryType.RegularFile or TarEntryType.V7RegularFile
                && NameOf(entry.Name) == fileName
                && entry.DataStream is { } data)
            {
                if (entry.Length > MaxFileBytes)
                {
                    throw new InvalidOperationException($"{fileName} in the archive is larger than expected.");
                }

                CopyCapped(data, destination, ct);
                return;
            }
        }

        throw new InvalidOperationException($"{fileName} is not in the downloaded archive.");
    }

    /// <summary>
    /// Unpacks what a Tor Expert Bundle (.tar.gz) needs to run into <paramref name="destinationDir"/>: every file
    /// directly under <c>tor/</c> (the binary and, on Linux and macOS, its libraries) plus <c>data/geoip</c> and
    /// <c>data/geoip6</c>, and, when <paramref name="lyrebirdFileName"/> is given, the bridge transport
    /// <c>tor/pluggable_transports/&lt;lyrebird&gt;</c> with its <c>pt_config.json</c> into the one subfolder
    /// <c>pluggable_transports</c>. Those two are taken together or not at all. Every other transport, debug builds and
    /// documentation are skipped. Entry names are compared exactly and never used as paths, and only a plain file name
    /// is written.
    /// </summary>
    /// <returns>The files written, relative to <paramref name="destinationDir"/> with forward slashes.</returns>
    /// <exception cref="InvalidOperationException">The archive has no tor binary, or an entry is too large.</exception>
    public static IReadOnlyList<string> ExtractTorBundle(string archivePath, string torFileName, string destinationDir, CancellationToken ct,
        string? lyrebirdFileName = null)
    {
        const string Transports = TorTransports.FolderName + "/";
        string transportDir = Path.Combine(destinationDir, TorTransports.FolderName);
        var written = new List<string>();
        using FileStream file = File.OpenRead(archivePath);
        using var gzip = new GZipStream(file, CompressionMode.Decompress);
        using var tar = new TarReader(gzip);
        while (tar.GetNextEntry() is { } entry)
        {
            ct.ThrowIfCancellationRequested();
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile) || entry.DataStream is not { } data)
            {
                continue;
            }

            string name = entry.Name.StartsWith("./", StringComparison.Ordinal) ? entry.Name[2..] : entry.Name;
            string? keep = name switch
            {
                "data/geoip" => "geoip",
                "data/geoip6" => "geoip6",
                _ when name.StartsWith("tor/", StringComparison.Ordinal) && IsPlainFileName(name[4..]) => name[4..],
                _ when lyrebirdFileName is not null
                       && (name == "tor/" + Transports + lyrebirdFileName || name == "tor/" + Transports + TorTransports.ConfigName) => name[4..],
                _ => null,
            };
            if (keep is null || written.Contains(keep, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            if (entry.Length > MaxFileBytes)
            {
                throw new InvalidOperationException($"{keep} in the archive is larger than expected.");
            }

            bool transport = keep.StartsWith(Transports, StringComparison.Ordinal);
            if (transport)
            {
                RestrictedFiles.EnsureDirectory(transportDir);
            }

            CopyCapped(data, transport ? Path.Combine(transportDir, keep[Transports.Length..]) : Path.Combine(destinationDir, keep), ct);
            written.Add(keep);
        }

        if (!written.Contains(torFileName, StringComparer.Ordinal))
        {
            throw new InvalidOperationException($"{torFileName} is not in the downloaded Tor Expert Bundle.");
        }

        // A bundle with only one of the two has no usable transport, so neither is kept.
        if (written.Count(w => w.StartsWith(Transports, StringComparison.Ordinal)) == 1)
        {
            Directory.Delete(transportDir, recursive: true);
            written.RemoveAll(w => w.StartsWith(Transports, StringComparison.Ordinal));
        }

        return written;
    }

    /// <summary>Returns whether a name is a bare file name of letters, digits, dots, dashes and underscores,
    /// other than "." or "..".</summary>
    private static bool IsPlainFileName(string name) =>
        name.Length is > 0 and <= 100
        && name.Trim('.').Length > 0
        && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_');

    /// <summary>Returns the last path component, whichever separator the archive used.</summary>
    private static string NameOf(string entryPath)
    {
        int slash = Math.Max(entryPath.LastIndexOf('/'), entryPath.LastIndexOf('\\'));
        return slash < 0 ? entryPath : entryPath[(slash + 1)..];
    }

    private static void CopyCapped(Stream source, string destination, CancellationToken ct)
    {
        using var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        byte[] buffer = new byte[81920];
        long total = 0;
        int read;
        while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
        {
            ct.ThrowIfCancellationRequested();
            total += read;
            if (total > MaxFileBytes)
            {
                throw new InvalidOperationException("The file in the archive is larger than expected.");
            }

            output.Write(buffer, 0, read);
        }

        output.Flush(flushToDisk: true);
    }
}
