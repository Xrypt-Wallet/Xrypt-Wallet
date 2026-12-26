using System.Security.Cryptography;
using System.Text;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;

namespace Xrypt.Engine.Money;

/// <summary>
/// Stores a secure wallet's wallet-rpc files (the keys file <c>name.keys</c> and the wallet file <c>name</c>) in a
/// folder the user picked, so the next open does not rescan the chain. Wallet-rpc encrypts the keys file under a
/// password derived from the passphrase (<see cref="DeriveFilePassword"/>), so the files open only with that
/// passphrase. The folder and the name are not recorded anywhere; the user supplies both at each open. When no folder
/// is picked, the files exist only in the session folder and are shredded when the session closes.
/// </summary>
public static class KeptWalletFiles
{
    /// <summary>The Argon2id parameters for the file password, equal to the vault default. They are constant and not
    /// stored, so every open derives the same password. Changing them would orphan existing kept files, and the wallet
    /// would rescan as if there were none.</summary>
    public static readonly VaultCipher.Argon2Parameters Kdf = new(MemoryKib: 262_144, Iterations: 4, Parallelism: 4);

    /// <summary>Lets a test substitute cheaper parameters for its own async flow.</summary>
    internal static readonly AsyncLocal<VaultCipher.Argon2Parameters?> KdfForTesting = new();

    /// <summary>The domain separator that distinguishes this derivation from every other use of the passphrase.</summary>
    private static ReadOnlySpan<byte> Context => "wallet-files/1"u8;

    /// <summary>The largest kept file that is read back. A synced mainnet wallet file is typically 15 to 30 MB.</summary>
    internal const long MaxFileBytes = 256L * 1024 * 1024;

    public const int MaxNameLength = 40;

    /// <summary>
    /// Derives the password for a secure wallet's kept files with Argon2id over the passphrase exactly as typed (the
    /// same characters the seed offset uses), salted with the seed words and the network. The same passphrase thus
    /// yields a different password for a different seed, and someone holding only the folder cannot test passphrases
    /// against its files without the seed. The result is hexadecimal in pinned memory, and the caller disposes it.
    /// </summary>
    public static CharSecret DeriveFilePassword(ReadOnlySpan<char> passphrase, string mnemonic, MoneroNetwork network)
    {
        if (passphrase.IsEmpty)
        {
            throw new ArgumentException("A secure wallet has a passphrase.", nameof(passphrase));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(mnemonic);
        byte[] salt = Salt(mnemonic, network);
        using var password = new PinnedSecret(Encoding.UTF8.GetByteCount(passphrase));
        Encoding.UTF8.GetBytes(passphrase, password.Span);
        using PinnedSecret key = VaultCipher.DeriveKey(password, salt, KdfForTesting.Value ?? Kdf);
        return CharSecret.Hex(key.Span);
    }

    /// <summary>Returns SHA-256 over the context, the network and the seed words. The words are lowercased and joined by
    /// single spaces, so spacing differences give the same salt, and the buffers are pinned.</summary>
    private static byte[] Salt(string mnemonic, MoneroNetwork network)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        sha.AppendData(Context);
        sha.AppendData([0, (byte)network, 0]);
        char[] words = GC.AllocateArray<char>(mnemonic.Length, pinned: true);
        byte[]? utf8 = null;
        try
        {
            int length = 0;
            bool isSpacePending = false;
            foreach (char c in mnemonic)
            {
                if (char.IsWhiteSpace(c))
                {
                    isSpacePending = length > 0;
                    continue;
                }

                if (isSpacePending)
                {
                    words[length++] = ' ';
                    isSpacePending = false;
                }

                words[length++] = char.ToLowerInvariant(c);
            }

            utf8 = GC.AllocateArray<byte>(Encoding.UTF8.GetByteCount(words.AsSpan(0, length)), pinned: true);
            Encoding.UTF8.GetBytes(words.AsSpan(0, length), utf8);
            sha.AppendData(utf8);
            return sha.GetHashAndReset();
        }
        finally
        {
            Array.Clear(words);
            if (utf8 is not null)
            {
                CryptographicOperations.ZeroMemory(utf8);
            }
        }
    }

    /// <summary>Returns why <paramref name="name"/> is not a valid secure wallet name, or null. The name is also the file
    /// name, so it is held to what every supported file system accepts.</summary>
    public static string? NameProblem(string? name)
    {
        string n = name ?? string.Empty;
        if (n.Trim().Length == 0 || n.Length > MaxNameLength)
        {
            return $"Give it a name (up to {MaxNameLength} characters).";
        }

        if (!string.Equals(n, n.Trim(), StringComparison.Ordinal) || n.EndsWith('.'))
        {
            return "A name cannot begin or end with a space, or end with a dot, because it names the wallet's files.";
        }

        if (n.Any(c => char.IsControl(c) || "\\/:*?\"<>|".Contains(c, StringComparison.Ordinal)))
        {
            return "A name cannot contain \\ / : * ? \" < > |, because it names the wallet's files.";
        }

        if (n.EndsWith(".keys", StringComparison.OrdinalIgnoreCase) || n.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)
            || n.EndsWith(".prev", StringComparison.OrdinalIgnoreCase))
        {
            return "A name cannot end in .keys, .tmp or .prev, because the wallet's file names use those endings.";
        }

        string stem = n.Split('.')[0].TrimEnd().ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" || (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal)) && char.IsAsciiDigit(stem[3])))
        {
            return "Windows reserves that name for a device. Choose a different one.";
        }

        return null;
    }

    public const string NotLocalText = "Choose a folder on this computer. A network folder can be read in transit, and a share that disappears loses the files when the wallet closes.";

    /// <summary>
    /// Returns why the files cannot be kept in <paramref name="folder"/>, or null. Network shares are rejected (a
    /// <c>\\server</c>, <c>//server</c> or <c>\\?\UNC</c> path, or a drive letter mapped to a share), as are device paths
    /// and anything at or below one of <paramref name="appFolders"/> (the vault folder and local program data), since
    /// those folders must not reveal that a secure wallet exists. Both sides are resolved through every link and junction
    /// before comparing, so a link into the program folders is caught. The check touches the disk, so callers run it off
    /// the UI thread.
    /// </summary>
    public static string? FolderProblem(string? folder, IEnumerable<string> appFolders)
    {
        ArgumentNullException.ThrowIfNull(appFolders);
        if (string.IsNullOrWhiteSpace(folder))
        {
            return "Choose the folder to keep its files in.";
        }

        if (IsNetworkPath(folder))
        {
            return NotLocalText;
        }

        string path = WithoutLongPrefix(folder);
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || !Path.IsPathFullyQualified(path) || !Directory.Exists(path))
        {
            return "No folder exists at that path. Choose it again, or check the path.";
        }

        if (IsOnNetworkMount(path))
        {
            return NotLocalText;
        }

        StringComparison pathComparison = PathComparison;
        string chosen = RealPath(path);
        foreach (string appFolder in appFolders)
        {
            string resolved = RealPath(appFolder);
            if (string.Equals(chosen, resolved, pathComparison) || chosen.StartsWith(resolved + Path.DirectorySeparatorChar, pathComparison))
            {
                return "Choose a folder outside Xrypt's own folders, so that nothing next to the vault shows that a secure wallet exists.";
            }
        }

        return null;
    }

    /// <summary>
    /// Returns true when <paramref name="folder"/>, followed through every link and junction, lies on a network file
    /// system: on Windows a share or a drive letter mapped to one, elsewhere the mount that holds the folder (the
    /// longest mount point above its real path) when .NET reports its file system type as a network one (NFS, SMB and
    /// CIFS, 9p, Ceph, AFS, sshfs, WebDAV, AFP and others). A mount whose type is not known is not refused. The disk is
    /// consulted.
    /// </summary>
    public static bool IsOnNetworkMount(string folder)
    {
        ArgumentNullException.ThrowIfNull(folder);
        try
        {
            // Judged where the folder leads, so a local folder that is a link to a share or to a mapped drive counts as
            // the network folder it is.
            string real = RealPath(folder);
            if (OperatingSystem.IsWindows())
            {
                // A share has no DriveInfo, so its path is recognized by its form first. RealPath reads a typed \\?\C:\x
                // folder as C:\x, as FolderProblem does: DriveInfo refuses a \\?\C:\ root.
                return IsNetworkPath(real)
                       || (Path.GetPathRoot(real) is { Length: > 0 } root && new DriveInfo(root).DriveType == DriveType.Network);
            }

            DriveInfo? mount = DriveInfo.GetDrives()
                .Where(d => real == d.Name || real.StartsWith(d.Name.EndsWith('/') ? d.Name : d.Name + "/", StringComparison.Ordinal))
                .MaxBy(d => d.Name.Length);
            return mount?.DriveType == DriveType.Network;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false; // not a network drive: the folder checks that follow report a folder that cannot be read
        }
    }

    /// <summary>Returns true when the text of <paramref name="path"/> names a share or a device (<c>\\server</c>,
    /// <c>//server</c>, <c>\\?\UNC\</c>, <c>\\.\</c> or <c>\\?\GLOBALROOT</c>). The disk is not consulted.</summary>
    public static bool IsNetworkPath(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        string normalized = path.Trim().Replace('/', '\\');
        if (normalized.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            string tail = normalized[4..];
            return tail.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase) || tail.StartsWith("GLOBALROOT", StringComparison.OrdinalIgnoreCase);
        }

        return normalized.StartsWith(@"\\", StringComparison.Ordinal);
    }

    /// <summary>Rewrites <c>\\?\C:\x</c> as <c>C:\x</c>, the form the other checks compare.</summary>
    internal static string WithoutLongPrefix(string path)
    {
        string p = path.Trim();
        return p.StartsWith(@"\\?\", StringComparison.Ordinal) && p.Length > 6 && p[5] == ':' ? p[4..] : p;
    }

    /// <summary>Resolves <paramref name="path"/> from the root down, replacing each folder that is a link or a junction
    /// with its final target, resolved the same way. A missing part, or a loop, is left as written.</summary>
    internal static string RealPath(string path, int depth = 0)
    {
        string full = WithoutLongPrefix(Path.GetFullPath(WithoutLongPrefix(path)));
        string? root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root) || depth > 16)
        {
            return Path.TrimEndingDirectorySeparator(full);
        }

        string current = root;
        foreach (string part in full[root.Length..].Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            try
            {
                var info = new DirectoryInfo(current);
                if (info.Exists && info.LinkTarget is not null && info.ResolveLinkTarget(returnFinalTarget: true) is { } target)
                {
                    current = RealPath(target.FullName, depth + 1);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // a link loop or an unreadable folder is compared as written
            }
        }

        return Path.TrimEndingDirectorySeparator(current);
    }

    public static string KeysPath(string folder, string name) => Path.Combine(folder, name + ".keys");

    public static string CachePath(string folder, string name) => Path.Combine(folder, name);

    /// <summary>Returns true when files under <paramref name="name"/> in <paramref name="folder"/> would be the files under
    /// <paramref name="otherName"/> in <paramref name="otherFolder"/>. Both folders are resolved through every link and
    /// junction, and names that differ only in case count as one, as on most drives. The disk is consulted.</summary>
    public static bool IsSamePlace(string folder, string name, string otherFolder, string otherName) =>
        string.Equals(name.Normalize(), otherName.Normalize(), StringComparison.OrdinalIgnoreCase)
        && string.Equals(RealPath(folder), RealPath(otherFolder), PathComparison);

    /// <summary>Gets how two resolved paths are compared on this system.</summary>
    private static StringComparison PathComparison =>
        OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    /// <summary>Returns true when either file exists in <paramref name="folder"/> under <paramref name="name"/>.</summary>
    public static bool AnyKept(string folder, string name) =>
        File.Exists(KeysPath(folder, name)) || File.Exists(CachePath(folder, name));

    /// <summary>Reads the files kept under <paramref name="name"/> into pinned memory, or returns null when neither
    /// exists; the caller disposes the result. The main address is unknown until they open, so
    /// <see cref="WalletFiles.Address"/> is empty. A link in place of a file, an oversized file, or a missing partner
    /// file causes an exception.</summary>
    public static WalletFiles? Read(string folder, string name)
    {
        string keysPath = KeysPath(folder, name);
        string cachePath = CachePath(folder, name);
        bool hasKeys = File.Exists(keysPath);
        bool hasCache = File.Exists(cachePath);
        if (!hasKeys && !hasCache)
        {
            return null;
        }

        if (!hasKeys || !hasCache)
        {
            throw new InvalidDataException("That folder holds only one of the wallet's two files.");
        }

        byte[] keys = ReadPinned(keysPath);
        try
        {
            return new WalletFiles(keys, ReadPinned(cachePath), string.Empty);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(keys);
            throw;
        }
    }

    /// <summary>Reads one file into a pinned array, so a collection cannot leave a copy behind. A link, or a file larger
    /// than <see cref="MaxFileBytes"/>, is refused, and the array is zeroed when the read fails.</summary>
    internal static byte[] ReadPinned(string path)
    {
        if (new FileInfo(path).LinkTarget is not null)
        {
            throw new IOException("That folder has a link where one of the wallet's files should be.");
        }

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length > MaxFileBytes)
        {
            throw new InvalidDataException("A file in that folder is far larger than a wallet file can be.");
        }

        byte[] bytes = GC.AllocateUninitializedArray<byte>((int)stream.Length, pinned: true);
        try
        {
            stream.ReadExactly(bytes);
            return bytes;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw;
        }
    }

    /// <summary>Writes <paramref name="files"/> to <paramref name="folder"/> under <paramref name="name"/>. Each file is
    /// written in full next to the current one and then swapped into place over it, as the vault is. No other file in the
    /// folder is touched, and no temporary file remains afterwards.</summary>
    public static void Write(string folder, string name, WalletFiles files)
    {
        ArgumentNullException.ThrowIfNull(files);
        if (NameProblem(name) is { } problem)
        {
            throw new ArgumentException(problem, nameof(name));
        }

        // Checked again at the write: the folder was checked when the wallet opened, but a share can be mounted
        // over it since.
        if (IsNetworkPath(folder) || IsOnNetworkMount(folder))
        {
            throw new NotLocalFolderException();
        }

        WriteOne(CachePath(folder, name), files.Cache);
        WriteOne(KeysPath(folder, name), files.Keys);
    }

    /// <summary>Returns a short reason for a failed <see cref="Write"/>, for the notice that says the files were not
    /// kept. The reason is one of a few fixed texts, never the message of the exception, which can carry a full path.</summary>
    public static string WriteFailureText(Exception ex)
    {
        ArgumentNullException.ThrowIfNull(ex);
        const int AccessDenied = unchecked((int)0x80070005);
        const int WriteProtected = unchecked((int)0x80070013);
        const int NotReady = unchecked((int)0x80070015);
        const int SharingViolation = unchecked((int)0x80070020);
        const int LockViolation = unchecked((int)0x80070021);
        const int HandleDiskFull = unchecked((int)0x80070027);
        const int DiskFull = unchecked((int)0x80070070);
        return ex switch
        {
            NotLocalFolderException => "the folder is now on a network share",
            TimeoutException => "its drive did not answer in time",
            DirectoryNotFoundException => "the folder is not there anymore",
            PathTooLongException => "the path of the folder is too long",
            UnauthorizedAccessException or IOException { HResult: AccessDenied } => "this account may not write to that folder",
            IOException { HResult: DiskFull or HandleDiskFull } => "the drive is full",
            IOException { HResult: NotReady } => "the drive is not ready",
            IOException { HResult: WriteProtected } => "the drive is write-protected",
            IOException { HResult: SharingViolation or LockViolation } => "another program is using one of its files",
            IOException => "the folder could not be written",
            _ => ex.GetType().Name,
        };
    }

    private static void WriteOne(string path, byte[] bytes)
    {
        string staged = path + ".tmp";
        try
        {
            RestrictedFiles.WriteAllBytes(staged, bytes);
            AtomicReplace.Replace(staged, path);
        }
        catch
        {
            try
            {
                if (File.Exists(staged) && new FileInfo(staged).LinkTarget is null)
                {
                    SecureDelete.File(staged);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // the caller sees the original write failure, not this one
            }

            throw;
        }
    }
}

/// <summary>Thrown by <see cref="KeptWalletFiles.Write"/> when the folder has come to lie on a network share since it was
/// checked.</summary>
public sealed class NotLocalFolderException : IOException
{
    public NotLocalFolderException()
        : base(KeptWalletFiles.NotLocalText)
    {
    }
}
