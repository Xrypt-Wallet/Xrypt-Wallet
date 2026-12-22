using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Xrypt.Engine.Provisioning;

/// <summary>
/// Holds the host app's rules for a program Xrypt is about to run that the in-app installer did not place
/// (the user's own monero-wallet-rpc or tor): the SHA-256 recorded when the user chose it, and whether a copy
/// other accounts could swap is refused. Nothing is set by default, so a library caller accepts any file at a
/// full path; Xrypt.App sets both rules at start.
/// </summary>
public sealed record BinaryTrustPolicy
{
    /// <summary>Returns the hex SHA-256 recorded for the file at a path, or null when none was recorded. A file
    /// without a recorded hash is never started. When a hash is first recorded is up to the host.</summary>
    public required Func<string, string?> PinnedHash { get; init; }

    /// <summary>Gets whether a file is refused when another account could write to or replace it or a folder above it.</summary>
    public bool RequireSafeLocation { get; init; } = true;
}

/// <summary>
/// Checks a program's bytes and who can replace it. The in-app installer keeps a hash list beside what it
/// installs (install.json). A copy the user supplied has none, so the host pins its hash when the user picks
/// it, and <see cref="EnsureTrusted"/> refuses the file once the bytes differ, or while another account could
/// swap it (a folder created under the C: drive root, for instance, is writable by every local account).
/// </summary>
public static class ReleaseVerifier
{
    private static BinaryTrustPolicy? _policy;

    /// <summary>Gets or sets the host's rules; null means none (see <see cref="BinaryTrustPolicy"/>).</summary>
    public static BinaryTrustPolicy? Policy
    {
        get => Volatile.Read(ref _policy);
        set => Volatile.Write(ref _policy, value);
    }

    /// <summary>Returns the SHA-256 of the file as uppercase hex.</summary>
    public static string Sha256Hex(string path)
    {
        using FileStream fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs));
    }

    /// <summary>
    /// Throws unless the host's <see cref="Policy"/> allows running <paramref name="path"/>, a program that is
    /// not an in-app install. Without a policy the method does nothing.
    /// </summary>
    /// <exception cref="InvalidOperationException">The location is shared or the bytes changed; the message says what to do.</exception>
    public static void EnsureTrusted(string path, string what) => EnsureTrusted(path, what, Policy);

    /// <param name="sha256">The hash of the copy that runs, when the caller made one; otherwise the file is hashed.</param>
    internal static void EnsureTrusted(string path, string what, BinaryTrustPolicy? policy, string? sha256 = null)
    {
        if (policy is null)
        {
            return;
        }

        if (policy.RequireSafeLocation && UnsafeLocationReason(path) is { } reason)
        {
            throw new InvalidOperationException(
                $"{what} at '{path}' was not started: {reason} Move it to a folder only you can change " +
                "(for example one under your user profile) and choose it again in Settings.");
        }

        string? pinned = policy.PinnedHash(path);
        if (pinned is null)
        {
            throw new InvalidOperationException(
                $"{what} at '{path}' has not been chosen in Settings, so it was not started. " +
                "Enter its full path in Settings and save it with your password.");
        }

        string actual;
        try
        {
            actual = sha256 ?? Sha256Hex(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"{what} at '{path}' could not be read to check it, so it was not started.", ex);
        }

        if (!string.Equals(actual, pinned, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"{what} at '{path}' is not the file that was chosen in Settings (its contents changed), so it was not started. " +
                "If you updated it yourself, enter its full path in Settings again and save with your password.");
        }
    }

    /// <summary>Returns why another account could replace or change <paramref name="path"/> or a folder above it, or null.</summary>
    public static string? UnsafeLocationReason(string path)
    {
        try
        {
            string full = Path.GetFullPath(path);

            // GetFullPath drops "folder/.." as text, while Linux and macOS follow the folder first when it is a link.
            if (!OperatingSystem.IsWindows() && path.Split('/').Contains(".."))
            {
                return "its path contains '..', so it could lead to another file than the one checked.";
            }

            // Two leading separators name a share only on Windows; on Linux and macOS //home/... is an ordinary path.
            if (OperatingSystem.IsWindows() && (HasUncPrefix(path) || HasUncPrefix(full)))
            {
                return "it is on a network share.";
            }

            return OperatingSystem.IsWindows() ? WindowsReason(full) : UnixReason(full);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException
                                       or System.Security.SecurityException or InvalidOperationException)
        {
            return "who can change it could not be checked.";
        }
    }

    // ---- Unix -----------------------------------------------------------------------------------

    /// <summary>Replaces the owner lookup in tests; a null result means the owner cannot be read. The value
    /// follows the caller's async flow, so tests running in parallel do not see each other's setting.</summary>
    internal static readonly AsyncLocal<Func<string, uint?>?> UnixOwnerForTesting = new();

    /// <summary>Returns the owner of <paramref name="path"/> itself, without following a link. An unreadable owner
    /// (no stat on this system, or no answer) throws, so the location counts as unchecked. The modes alone do not
    /// show who could take over the folder, and the program at stake is the one handed the seed.</summary>
    [UnsupportedOSPlatform("windows")]
    private static uint UnixOwner(string path) =>
        (UnixOwnerForTesting.Value is { } stand ? stand(path) : Rpc.SessionSweeper.OwnerUidOf(path))
        ?? throw new InvalidOperationException($"The owner of '{path}' could not be read.");

    /// <summary>Returns whether root or this account owns the path, since any other owner can replace its contents.</summary>
    [UnsupportedOSPlatform("windows")]
    private static bool IsOwnedBySelfOrRoot(string path)
    {
        uint owner = UnixOwner(path);
        return owner == 0 || owner == Rpc.SessionSweeper.EffectiveUid();
    }

    /// <summary>Replaces the group lookup ("gid:name") in tests; a null result means the group cannot be read.
    /// Scoped like <see cref="UnixOwnerForTesting"/>.</summary>
    internal static readonly AsyncLocal<Func<string, string?>?> UnixGroupForTesting = new();

    /// <summary>Replaces the access-list lookup in tests: true when the path carries a POSIX access list. Scoped
    /// like <see cref="UnixOwnerForTesting"/>.</summary>
    internal static readonly AsyncLocal<Func<string, bool>?> UnixAccessListForTesting = new();

    /// <summary>Replaces the group-member lookup in tests: true when an account other than this one belongs to the
    /// group with the given id. Scoped like <see cref="UnixOwnerForTesting"/>.</summary>
    internal static readonly AsyncLocal<Func<uint, bool>?> UnixGroupSharedForTesting = new();

    /// <summary>Returns whether other accounts can write the path. Group write is harmless only on something the
    /// user owns whose group is the user's private primary group (named after the account, as most Linux systems
    /// create one per user, and with no other account in it). A shared group (staff on macOS, a users group) lets
    /// every member replace what it may write, and on something another account owns, group write belongs to that
    /// owner's group. With a POSIX access list the group bits show the list's mask, so they may stand for a named
    /// account's write access, and the path counts as writable by others.</summary>
    [UnsupportedOSPlatform("windows")]
    private static bool OthersCanWrite(string path, UnixFileMode mode)
    {
        if ((mode & UnixFileMode.OtherWrite) != 0)
        {
            return true;
        }

        return (mode & UnixFileMode.GroupWrite) != 0
               && (UnixOwner(path) != Rpc.SessionSweeper.EffectiveUid() || HasAccessList(path) || !InOwnPrivateGroup(path));
    }

    /// <summary>Returns whether the path's group is this account's primary group, carries the account name and has
    /// no other account in it. An unreadable group returns false.</summary>
    [UnsupportedOSPlatform("windows")]
    private static bool InOwnPrivateGroup(string path)
    {
        string? group = UnixGroupForTesting.Value is { } stand ? stand(path) : Rpc.SessionSweeper.Stat("%g:%G", "%g:%Sg", path);
        return group?.Split(':', 2) is [string gid, string name]
               && uint.TryParse(gid, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out uint id)
               && id == Rpc.SessionSweeper.EffectiveGid()
               && string.Equals(name, Environment.UserName, StringComparison.Ordinal)
               && !GroupHasOtherAccounts(id);
    }

    /// <summary>Returns whether an account other than this one belongs to the group, either listed as a member in
    /// /etc/group or with the group as its primary group in /etc/passwd. A group missing from /etc/group, or files
    /// that pull in accounts from elsewhere (a line starting with + or -), count as shared, since the members cannot
    /// be confirmed. Accounts served only by a directory service (LDAP, for example) are not seen.</summary>
    [UnsupportedOSPlatform("windows")]
    private static bool GroupHasOtherAccounts(uint gid)
    {
        if (UnixGroupSharedForTesting.Value is { } stand)
        {
            return stand(gid);
        }

        string me = Environment.UserName;
        bool found = false;
        foreach (string line in File.ReadLines("/etc/group"))
        {
            if (line.StartsWith('+') || line.StartsWith('-'))
            {
                return true;
            }

            string[] fields = line.Split(':');
            if (fields.Length < 4 || !ParsesTo(fields[2], gid))
            {
                continue;
            }

            found = true;
            if (fields[3].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Any(member => !string.Equals(member, me, StringComparison.Ordinal)))
            {
                return true;
            }
        }

        if (!found)
        {
            return true;
        }

        foreach (string line in File.ReadLines("/etc/passwd"))
        {
            if (line.StartsWith('+') || line.StartsWith('-'))
            {
                return true;
            }

            string[] fields = line.Split(':');
            if (fields.Length >= 4 && ParsesTo(fields[3], gid) && !string.Equals(fields[0], me, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ParsesTo(string text, uint expected) =>
        uint.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out uint value)
        && value == expected;

    private const int NoData = 61;          // ENODATA on Linux: no such attribute
    private const int NotSupported = 95;    // EOPNOTSUPP on Linux: the file system keeps no attributes

    /// <summary>Returns whether the path itself (not a link's target) carries a POSIX access list. Only Linux keeps
    /// one as the system.posix_acl_access attribute; macOS access lists are not read (see SECURITY.md). An error
    /// other than "no such attribute" throws, so the location counts as unchecked.</summary>
    [UnsupportedOSPlatform("windows")]
    private static bool HasAccessList(string path)
    {
        if (UnixAccessListForTesting.Value is { } stand)
        {
            return stand(path);
        }

        if (!OperatingSystem.IsLinux())
        {
            return false;
        }

        nint size = LGetXattr(NullTerminated(path), NullTerminated("system.posix_acl_access"), IntPtr.Zero, 0);
        if (size >= 0)
        {
            return true;
        }

        int error = Marshal.GetLastPInvokeError();
        return error is NoData or NotSupported
            ? false
            : throw new IOException($"The access list of '{path}' could not be read (error {error}).");
    }

    private static byte[] NullTerminated(string text) => System.Text.Encoding.UTF8.GetBytes(text + "\0");

    [DllImport("libc", EntryPoint = "lgetxattr", SetLastError = true)]
    private static extern nint LGetXattr(byte[] path, byte[] name, IntPtr value, nuint size);

    /// <summary>Replaces the mount lookup in tests: true when the path lies on a file system the runtime reports as
    /// a network share. Scoped like <see cref="UnixOwnerForTesting"/>.</summary>
    internal static readonly AsyncLocal<Func<string, bool>?> UnixNetworkForTesting = new();

    /// <summary>Returns whether the folder lies on a file system the runtime reports as a network share (NFS, SMB,
    /// 9p and others it knows; a FUSE mount such as sshfs may not be recognized). The mount is the one with the
    /// longest mount point that contains the path, and only that mount is asked for its type.</summary>
    [UnsupportedOSPlatform("windows")]
    private static bool IsOnUnixNetwork(string dir)
    {
        if (UnixNetworkForTesting.Value is { } stand)
        {
            return stand(dir);
        }

        DriveInfo? best = null;
        foreach (DriveInfo drive in DriveInfo.GetDrives())
        {
            string root = drive.Name;
            bool contains = root == "/"
                || string.Equals(dir, root.TrimEnd('/'), StringComparison.Ordinal)
                || dir.StartsWith(root.TrimEnd('/') + "/", StringComparison.Ordinal);
            if (contains && (best is null || root.Length > best.Name.Length))
            {
                best = drive;
            }
        }

        return best is not null && best.DriveType is DriveType.Network;
    }

    [UnsupportedOSPlatform("windows")]
    private static string? UnixReason(string full)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        string current = full;
        for (int hops = 0; ; hops++)
        {
            if (NextLinkTarget(new FileInfo(current)) is not { } next)
            {
                break;
            }

            if (hops >= MaxLinkDepth)
            {
                throw new IOException("Too many symbolic links.");
            }

            // Each hop and its folder chain are checked before moving on, because an intermediate link can be
            // repointed even when the final target lies in a safe folder.
            if (!IsOwnedBySelfOrRoot(current))
            {
                return LinkOwnerReason(current);
            }

            if (UnixDirectoryReason(Path.GetDirectoryName(current), immediate: true, seen, depth: 0) is { } linkReason)
            {
                return linkReason;
            }

            current = next;
        }

        if (OthersCanWrite(current, File.GetUnixFileMode(current)) || !IsOwnedBySelfOrRoot(current))
        {
            return "the file can be changed by other accounts (it is writable by others, or owned by another account).";
        }

        return UnixDirectoryReason(Path.GetDirectoryName(current), immediate: true, seen, depth: 0);
    }

    private static string LinkOwnerReason(string link) =>
        $"the link '{link}' belongs to another account, which can point it somewhere else.";

    /// <summary>Checks every folder from the one holding the file up to the root: each must be owned by root or
    /// this account and closed to others, the same rules the Windows check applies at every level. A folder that
    /// is a link is followed one hop at a time and checked both as a link and at each target, since whoever owns
    /// or can change any hop or its parents can move where the binary sits.</summary>
    /// <param name="seen">The entries this walk has already checked, one set per <see cref="UnsafeLocationReason"/> call.</param>
    [UnsupportedOSPlatform("windows")]
    private static string? UnixDirectoryReason(string? dir, bool immediate, HashSet<string> seen, int depth)
    {
        if (depth > MaxLinkDepth)
        {
            throw new IOException("Too many symbolic links.");
        }

        for (; !string.IsNullOrEmpty(dir); dir = Path.GetDirectoryName(dir), immediate = false)
        {
            if (!seen.Add((immediate ? "holder:" : "above:") + dir))
            {
                continue; // already checked under this rule, including the climb from its target
            }

            if (NextLinkTarget(new DirectoryInfo(dir)) is { } next)
            {
                // The owner of a link in a sticky folder (/tmp) can delete and recreate it pointing anywhere, so a
                // safe target today says nothing about the target tomorrow.
                if (!IsOwnedBySelfOrRoot(dir))
                {
                    return LinkOwnerReason(dir);
                }

                if (UnixDirectoryReason(next, immediate, seen, depth + 1) is { } nextReason)
                {
                    return nextReason;
                }

                continue;
            }

            // Every real folder on the way is reached here, including each link's target, so a file on a network
            // mount is caught whichever path leads to it. Whoever runs the server can change the files.
            if (IsOnUnixNetwork(dir))
            {
                return "it is on a network share.";
            }

            UnixFileMode mode = File.GetUnixFileMode(dir);

            // Higher up, a folder open to others is acceptable only when it is sticky and owned by root (/tmp),
            // since others cannot rename what they do not own there. The owner of a folder at any level can
            // replace everything below it.
            bool stickyOfRoot = (mode & UnixFileMode.StickyBit) != 0 && UnixOwner(dir) == 0;
            bool writable = OthersCanWrite(dir, mode) && (immediate || !stickyOfRoot);
            if (writable || !IsOwnedBySelfOrRoot(dir))
            {
                return $"the folder '{dir}' can be changed by other accounts (it is writable by others, or owned by another account).";
            }
        }

        return null;
    }

    // ---- Windows --------------------------------------------------------------------------------

    private const int WriteData = 0x2;              // on a folder, creates files
    private const int AppendData = 0x4;             // on a folder, creates subfolders
    private const int DeleteChild = 0x40;
    private const int WriteAttributes = 0x100;      // like WriteData, sets or removes a reparse point
    private const int Delete = 0x10000;
    private const int ChangePermissions = 0x40000;
    private const int TakeOwnership = 0x80000;
    private const int GenericAll = 0x10000000;
    private const int GenericWrite = 0x40000000;

    /// <summary>Rights that let an account change or replace the file itself.</summary>
    internal const int FileMask = WriteData | AppendData | Delete | ChangePermissions | TakeOwnership | GenericAll | GenericWrite;

    /// <summary>Rights over the folder holding the file that allow replacing it or planting a library beside it.</summary>
    internal const int FolderMask = FileMask | DeleteChild;

    /// <summary>Rights over a higher folder that allow renaming or removing the folder below, or changing who may.</summary>
    internal const int AncestorMask = Delete | DeleteChild | ChangePermissions | TakeOwnership | GenericAll | GenericWrite;

    /// <summary>Rights over a junction or link itself, at any level, that allow repointing it (setting a reparse
    /// point needs write-data or write-attributes access), removing it, or changing who may.</summary>
    internal const int LinkMask = FileMask | WriteAttributes;

    /// <summary>One access list entry, in the form <see cref="FirstUntrusted"/> reads.</summary>
    internal readonly record struct Ace(string Sid, int Rights, bool InheritOnly, bool Allow);

    /// <summary>Returns the owner when it is not in <paramref name="trusted"/>, otherwise the first account outside
    /// <paramref name="trusted"/> that an entry grants a right in <paramref name="mask"/>, or null. Inherit-only
    /// entries apply to the object's contents, not the object, and are skipped.</summary>
    internal static string? FirstUntrusted(IEnumerable<Ace> aces, string? owner, ISet<string> trusted, int mask)
    {
        if (owner is null || !trusted.Contains(owner))
        {
            return owner ?? "an unknown owner";
        }

        foreach (Ace ace in aces)
        {
            if (ace.Allow && !ace.InheritOnly && (ace.Rights & mask) != 0 && !trusted.Contains(ace.Sid) && !IsAppPackage(ace.Sid))
            {
                return ace.Sid;
            }
        }

        return null;
    }

    /// <summary>Returns whether <paramref name="sid"/> names one packaged app (an app container, or the capability that
    /// stands for it) and not an account. Windows gives a contained program only what its user's own entries allow as
    /// well, so such an entry opens nothing to another account; it says that one app this user runs may write here, and
    /// installing a packaged app can leave one on AppData. The entries for all packages, or for a capability many apps
    /// hold, are not of this form and still count.</summary>
    internal static bool IsAppPackage(string sid)
    {
        string[] parts = sid.Split('-');
        return parts.Length == 11 && sid.StartsWith("S-1-15-", StringComparison.OrdinalIgnoreCase) && parts[3] is "2" or "3"
               && parts[4..].All(p => uint.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out _));
    }

    /// <summary>The names Windows gives the groups a message about a changeable file most often names, used when the
    /// system cannot name a SID itself.</summary>
    private static readonly Dictionary<string, string> WellKnownAccounts = new(StringComparer.OrdinalIgnoreCase)
    {
        ["S-1-1-0"] = "Everyone",
        ["S-1-5-4"] = "Interactive",
        ["S-1-5-7"] = "Anonymous Logon",
        ["S-1-5-11"] = "Authenticated Users",
        ["S-1-5-32-545"] = "Users",
        ["S-1-5-32-546"] = "Guests",
        ["S-1-5-32-547"] = "Power Users",
        ["S-1-5-32-555"] = "Remote Desktop Users",
    };

    /// <summary>Returns the account name for <paramref name="sid"/> as this system shows it (a built-in group without
    /// its "NT AUTHORITY" or "BUILTIN" part), so a message names "Authenticated Users" rather than
    /// <c>S-1-5-11</c>. Text that is not a SID, and a SID nothing can name, are returned as given.</summary>
    internal static string AccountName(string sid)
    {
        if (OperatingSystem.IsWindows())
        {
            return AccountName(sid, TranslateSid);
        }

        return AccountName(sid, null);
    }

    internal static string AccountName(string sid, Func<string, string?>? translate)
    {
        ArgumentNullException.ThrowIfNull(sid);
        if (!sid.StartsWith("S-", StringComparison.OrdinalIgnoreCase))
        {
            return sid;
        }

        string? name = null;
        try
        {
            name = translate?.Invoke(sid);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // an account the system cannot name falls back to the list below, then to the SID
        }

        bool isWellKnown = WellKnownAccounts.TryGetValue(sid, out string? known);
        if (!string.IsNullOrWhiteSpace(name))
        {
            int slash = name.IndexOf('\\', StringComparison.Ordinal);
            return isWellKnown && slash >= 0 ? name[(slash + 1)..] : name;
        }

        return known ?? sid;
    }

    [SupportedOSPlatform("windows")]
    private static string? TranslateSid(string sid) => new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value;

    /// <summary>
    /// Returns true on Windows when the folder belongs to this user or an administrator and no other account may
    /// change its contents. Anything unreadable returns false. Other systems always return false, because the
    /// Unix path checks owner and mode itself.
    /// </summary>
    internal static bool IsPrivateWindowsFolder(string dir)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            return PrivateFolderCore(dir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException
                                       or System.Security.SecurityException)
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool PrivateFolderCore(string dir)
    {
        var info = new DirectoryInfo(dir);
        return FirstUntrusted(ReadAces(info), OwnerOf(info), TrustedSids(), FolderMask) is null;
    }

    [SupportedOSPlatform("windows")]
    private static HashSet<string> TrustedSids()
    {
        HashSet<string> trusted = new(StringComparer.OrdinalIgnoreCase)
        {
            "S-1-5-18",                                                            // SYSTEM
            "S-1-5-32-544",                                                        // Administrators
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",      // TrustedInstaller
            "S-1-3-0",                                                             // creator owner
        };
        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        if (current.User is { } me)
        {
            trusted.Add(me.Value);
        }

        return trusted;
    }

    private static string? WindowsReason(string full)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        return WindowsReasonCore(full);
    }

    [SupportedOSPlatform("windows")]
    private static string? WindowsReasonCore(string full)
    {
        if (IsOnWindowsNetwork(full))
        {
            return "it is on a network drive.";
        }

        HashSet<string> trusted = TrustedSids();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string current = full;
        for (int hops = 0; ; hops++)
        {
            var file = new FileInfo(current);
            string? next = NextLinkTarget(file);
            string? who = FirstUntrusted(ReadAces(file), OwnerOf(file), trusted, next is null ? FileMask : LinkMask);
            if (who is not null)
            {
                return $"the file can be changed by another account ({AccountName(who)}).";
            }

            if (next is null)
            {
                break;
            }

            if (hops >= MaxLinkDepth)
            {
                throw new IOException("Too many symbolic links.");
            }

            // Links are followed one hop at a time, and each hop's own ACL and folder chain are checked, because
            // any hop that can be changed could redirect the rest of the chain.
            if (WindowsDirectoryReason(Path.GetDirectoryName(current), immediate: true, trusted, seen, depth: 0) is { } linkReason)
            {
                return linkReason;
            }

            if (IsOnWindowsNetwork(next))
            {
                return "it is on a network drive.";
            }

            current = next;
        }

        return WindowsDirectoryReason(Path.GetDirectoryName(current), immediate: true, trusted, seen, depth: 0);
    }

    /// <summary>Checks every folder from the one holding the file up to the drive root, none of which an account
    /// outside <paramref name="trusted"/> may change. A junction or link is followed one hop at a time and checked
    /// both as a link and at each target, together with every folder above each hop, and a target on the network
    /// is refused.</summary>
    /// <param name="seen">The entries this walk has already checked, one set per <see cref="UnsafeLocationReason"/> call.</param>
    [SupportedOSPlatform("windows")]
    private static string? WindowsDirectoryReason(
        string? dir, bool immediate, HashSet<string> trusted, HashSet<string> seen, int depth)
    {
        if (depth > MaxLinkDepth)
        {
            throw new IOException("Too many symbolic links.");
        }

        for (; !string.IsNullOrEmpty(dir); dir = Path.GetDirectoryName(dir), immediate = false)
        {
            if (!seen.Add((immediate ? "holder:" : "above:") + dir))
            {
                continue; // already checked under this rule, including the climb from its target
            }

            if (IsOnWindowsNetwork(dir))
            {
                return "it is on a network drive.";
            }

            int mask = immediate ? FolderMask : AncestorMask;
            var info = new DirectoryInfo(dir);
            string? next = NextLinkTarget(info);

            // For a junction or link this reads the link itself, unfollowed, because whoever may write it can
            // repoint it. Each hop target is checked afterwards.
            string? who = FirstUntrusted(ReadAces(info), OwnerOf(info), trusted, next is null ? mask : mask | LinkMask);
            if (who is not null)
            {
                return $"the folder '{dir}' can be changed by another account ({AccountName(who)}).";
            }

            if (next is null)
            {
                continue;
            }

            if (IsOnWindowsNetwork(next))
            {
                return "it is on a network drive.";
            }

            if (WindowsDirectoryReason(next, immediate, trusted, seen, depth + 1) is { } targetReason)
            {
                return targetReason;
            }
        }

        return null;
    }

    private const int MaxLinkDepth = 16;

    /// <summary>Returns the next single hop of a junction or symbolic link, or null when <paramref name="info"/>
    /// is not a link. Following one hop at a time ensures no intermediate link is skipped.</summary>
    private static string? NextLinkTarget(FileSystemInfo info)
    {
        if (info.LinkTarget is null)
        {
            return null;
        }

        FileSystemInfo? target = info.ResolveLinkTarget(returnFinalTarget: false);
        if (target is null || info.LinkTarget is not { } text)
        {
            throw new IOException("A link changed into something else while it was being read.");
        }

        if (text.Split('/', Path.DirectorySeparatorChar).Contains("..") && (!OperatingSystem.IsWindows() || !Path.IsPathRooted(text)))
        {
            return Climb(Path.IsPathRooted(text) ? "/" : Path.GetDirectoryName(info.FullName)!, text);
        }

        string raw = OperatingSystem.IsWindows() ? WithoutDevicePrefix(target.FullName) : target.FullName;
        return Path.GetFullPath(raw);
    }

    /// <summary>Follows a link target holding ".." from <paramref name="folder"/> as the system does: ".." leaves the
    /// folder a link leads to, not the one the link lies in, which plain text handling would take. A target that goes
    /// into a link and out again is refused, because the walk over the folders would not see that link.</summary>
    private static string Climb(string folder, string target)
    {
        bool isBelowStart = false;
        int hops = 0;
        foreach (string part in target.Split(['/', Path.DirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".")
            {
                continue;
            }

            if (part != "..")
            {
                folder = Path.Combine(folder, part);
                isBelowStart = true;
                continue;
            }

            while (NextLinkTarget(new DirectoryInfo(folder)) is { } real)
            {
                if (isBelowStart || ++hops > MaxLinkDepth)
                {
                    throw new IOException("The target of a link goes through another link and back.");
                }

                folder = real;
            }

            folder = Path.GetDirectoryName(folder) ?? folder;
        }

        return folder;
    }

    /// <summary>Converts a <c>\\?\C:\...</c> or <c>\\?\UNC\server\...</c> path, which some systems return for a
    /// link target, into the ordinary name of the same place that the drive and share checks read.</summary>
    internal static string WithoutDevicePrefix(string path)
    {
        const string Unc = @"\\?\UNC\";
        const string Device = @"\\?\";
        if (path.StartsWith(Unc, StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + path[Unc.Length..];
        }

        return path.StartsWith(Device, StringComparison.Ordinal) ? path[Device.Length..] : path;
    }

    private static bool HasUncPrefix(string path) =>
        path.Length >= 2 && path[0] is '\\' or '/' && path[1] is '\\' or '/';

    /// <summary>Returns whether the path is on a share (<c>\\server\...</c>) or a drive letter mapped to one.</summary>
    [SupportedOSPlatform("windows")]
    internal static bool IsOnWindowsNetwork(string full)
    {
        if (HasUncPrefix(full))
        {
            return true;
        }

        string? root = Path.GetPathRoot(full);
        return root is not null && new DriveInfo(root).DriveType is DriveType.Network;
    }

    [SupportedOSPlatform("windows")]
    private static string? OwnerOf(FileSystemInfo info)
    {
        FileSystemSecurity security = SecurityOf(info);
        return (security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier)?.Value;
    }

    [SupportedOSPlatform("windows")]
    private static List<Ace> ReadAces(FileSystemInfo info)
    {
        FileSystemSecurity security = SecurityOf(info);
        var list = new List<Ace>();
        foreach (FileSystemAccessRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
        {
            list.Add(new Ace(
                rule.IdentityReference.Value,
                (int)rule.FileSystemRights,
                (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0,
                rule.AccessControlType == AccessControlType.Allow));
        }

        return list;
    }

    private const uint ReadControl = 0x20000;
    private const uint ShareAll = 0x1 | 0x2 | 0x4;
    private const uint OpenExisting = 3;
    private const uint FlagBackupSemantics = 0x02000000;  // required to open a folder
    private const uint FlagOpenReparsePoint = 0x00200000; // opens the junction or link itself, not its target
    private const int SeFileObject = 1;
    private const uint OwnerAndDacl = 0x1 | 0x4;

    /// <summary>Reads the owner and access list of the named file or folder itself. GetAccessControl is not
    /// used because it follows a junction or link and reads the target, which would let a junction created
    /// (and repointable) by another account pass as the folder it points at.</summary>
    [SupportedOSPlatform("windows")]
    private static FileSystemSecurity SecurityOf(FileSystemInfo info)
    {
        string path = info.FullName;
        using SafeFileHandle handle = CreateFileW(
            path.StartsWith(@"\\", StringComparison.Ordinal) ? path : @"\\?\" + path,
            ReadControl, ShareAll, IntPtr.Zero, OpenExisting, FlagBackupSemantics | FlagOpenReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            throw new IOException($"'{path}' could not be opened to read who may change it.", Marshal.GetHRForLastWin32Error());
        }

        uint error = GetSecurityInfo(handle, SeFileObject, OwnerAndDacl, out _, out _, out IntPtr dacl, out _, out IntPtr descriptor);
        if (error != 0)
        {
            throw new IOException($"Who may change '{path}' could not be read.", unchecked((int)(0x80070000 | (error & 0xFFFF))));
        }

        try
        {
            if (dacl == IntPtr.Zero)
            {
                throw new UnauthorizedAccessException($"'{path}' has no access list (everyone may change it).");
            }

            byte[] binary = new byte[GetSecurityDescriptorLength(descriptor)];
            Marshal.Copy(descriptor, binary, 0, binary.Length);
            FileSystemSecurity security = info is DirectoryInfo ? new DirectorySecurity() : new FileSecurity();
            security.SetSecurityDescriptorBinaryForm(binary, AccessControlSections.Owner | AccessControlSections.Access);
            return security;
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(
        string fileName, uint desiredAccess, uint shareMode, IntPtr securityAttributes, uint creationDisposition, uint flags, IntPtr template);

    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(
        SafeFileHandle handle, int objectType, uint securityInfo, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl,
        out IntPtr securityDescriptor);

    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr securityDescriptor);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
