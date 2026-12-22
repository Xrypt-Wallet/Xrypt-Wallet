using System.Diagnostics;
using System.Security.Cryptography;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Tor;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Covers the rules for user-supplied programs (monero-wallet-rpc, tor), which run only as chosen and only
/// where other accounts cannot swap them, and for installed copies, which must hold exactly what was verified.</summary>
public sealed class ReleaseVerifierTests : IDisposable
{
    private readonly string _dir = StagingFolder.Create("xrttrust_");

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private string Write(string name, string text)
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllText(path, text);
        return path;
    }

    private static string Sha(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));

    // Who may change a file: the Windows reading of an access list, as a pure function.

    private static readonly HashSet<string> Trusted = new(StringComparer.OrdinalIgnoreCase) { "S-1-5-18", "S-1-5-32-544", "S-1-5-21-1-2-3-1001" };
    private const string Owner = "S-1-5-21-1-2-3-1001";
    private const string AuthenticatedUsers = "S-1-5-11";

    private static ReleaseVerifier.Ace Allow(string sid, int rights, bool inheritOnly = false) => new(sid, rights, inheritOnly, true);

    [Fact]
    public void AuthenticatedUsersWithModifyOnAFolderUnderTheDriveRootIsCaught()
    {
        // A folder created directly under C:\ inherits Modify for Authenticated Users.
        const int Modify = 0x1301BF;
        var aces = new[] { Allow("S-1-5-18", 0x1F01FF), Allow(Owner, 0x1F01FF), Allow(AuthenticatedUsers, Modify) };

        Assert.Equal(AuthenticatedUsers, ReleaseVerifier.FirstUntrusted(aces, Owner, Trusted, ReleaseVerifier.FolderMask));
        Assert.Equal(AuthenticatedUsers, ReleaseVerifier.FirstUntrusted(aces, Owner, Trusted, ReleaseVerifier.FileMask));
    }

    /// <summary>Checks that a message names the account and not its SID: the system's own name first (without the
    /// authority part for a built-in group), then a known name, then the SID as a last resort.</summary>
    [Fact]
    public void AccountNameReplacesTheSid()
    {
        Assert.Equal("Authenticated Users", ReleaseVerifier.AccountName(AuthenticatedUsers, _ => @"NT AUTHORITY\Authenticated Users"));
        Assert.Equal("Utilisateurs authentifiés", ReleaseVerifier.AccountName(AuthenticatedUsers, _ => @"AUTORITE NT\Utilisateurs authentifiés"));
        Assert.Equal("Authenticated Users", ReleaseVerifier.AccountName(AuthenticatedUsers, _ => throw new InvalidOperationException("not mapped")));
        Assert.Equal("Authenticated Users", ReleaseVerifier.AccountName(AuthenticatedUsers, null));
        Assert.Equal("Everyone", ReleaseVerifier.AccountName("S-1-1-0", _ => null));
        Assert.Equal("Users", ReleaseVerifier.AccountName("S-1-5-32-545", _ => " "));
        Assert.Equal(@"PC\guest2", ReleaseVerifier.AccountName("S-1-5-21-9-9-9-1002", _ => @"PC\guest2"));
        Assert.Equal("S-1-5-21-9-9-9-1002", ReleaseVerifier.AccountName("S-1-5-21-9-9-9-1002", _ => throw new InvalidOperationException()));
        Assert.Equal("an unknown owner", ReleaseVerifier.AccountName("an unknown owner", _ => "never asked"));
        Assert.DoesNotContain(AuthenticatedUsers, ReleaseVerifier.AccountName(AuthenticatedUsers), StringComparison.Ordinal); // the system's own lookup, or the list where there is none
    }

    [Fact]
    public void AFolderOnlyTheUserSystemAndAdministratorsCanChangeIsFine()
    {
        const int ReadExecute = 0x1200A9;
        var aces = new[] { Allow("S-1-5-18", 0x1F01FF), Allow("S-1-5-32-544", 0x1F01FF), Allow(Owner, 0x1F01FF), Allow("S-1-1-0", ReadExecute) };
        Assert.Null(ReleaseVerifier.FirstUntrusted(aces, Owner, Trusted, ReleaseVerifier.FolderMask));
    }

    /// <summary>An entry for one packaged app names no account, and installing such an app can leave one on AppData, where
    /// the managed copies live. An entry for all packages, for a capability many apps hold, or one with other numbers
    /// still counts.</summary>
    [Fact]
    public void AnEntryForOnePackagedAppIsNoOtherAccount()
    {
        const string Numbers = "-3557520199-3666692283-3112367039-3524159787-2791857073-3163583606-3692855932";
        foreach (string app in new[] { "S-1-15-2" + Numbers, "S-1-15-3" + Numbers })
        {
            Assert.Null(ReleaseVerifier.FirstUntrusted([Allow(app, 0x1F01FF)], Owner, Trusted, ReleaseVerifier.FolderMask));
            Assert.Equal(app, ReleaseVerifier.FirstUntrusted([], app, Trusted, ReleaseVerifier.FolderMask)); // as an owner it is not known
        }

        foreach (string other in new[]
                 {
                     "S-1-15-2-1", "S-1-15-2-2", "S-1-15-3-1", "S-1-15-3-1024" + Numbers + "-1", "S-1-15-2" + Numbers + "-1", "S-1-15-4" + Numbers,
                     "S-1-5-21" + Numbers, "S-1-15-2-x" + Numbers[11..], AuthenticatedUsers,
                 })
        {
            Assert.Equal(other, ReleaseVerifier.FirstUntrusted([Allow(other, 0x1F01FF)], Owner, Trusted, ReleaseVerifier.FolderMask));
        }
    }

    [Fact]
    public void InheritOnlyEntriesAndDeniesGrantNothingOnTheFolder()
    {
        var aces = new[]
        {
            Allow(AuthenticatedUsers, 0x1301BF, inheritOnly: true), // the (OI)(CI)(IO) entry of the drive root
            new ReleaseVerifier.Ace("S-1-5-4", 0x1301BF, false, false),
        };
        Assert.Null(ReleaseVerifier.FirstUntrusted(aces, Owner, Trusted, ReleaseVerifier.AncestorMask));
    }

    [Fact]
    public void HigherFolderCountsForDeletingChildrenNotCreatingFiles()
    {
        const int CreateFiles = 0x2;
        const int DeleteChild = 0x40;
        Assert.Null(ReleaseVerifier.FirstUntrusted([Allow(AuthenticatedUsers, CreateFiles)], Owner, Trusted, ReleaseVerifier.AncestorMask));
        Assert.Equal(AuthenticatedUsers, ReleaseVerifier.FirstUntrusted([Allow(AuthenticatedUsers, DeleteChild)], Owner, Trusted, ReleaseVerifier.AncestorMask));
        Assert.Equal(AuthenticatedUsers, ReleaseVerifier.FirstUntrusted([Allow(AuthenticatedUsers, CreateFiles)], Owner, Trusted, ReleaseVerifier.FolderMask));
    }

    [Fact]
    public void AnOwnerThatIsNotTrustedCountsEvenWithACleanList()
    {
        Assert.Equal("S-1-5-21-9-9-9-500", ReleaseVerifier.FirstUntrusted([], "S-1-5-21-9-9-9-500", Trusted, ReleaseVerifier.FileMask));
        Assert.NotNull(ReleaseVerifier.FirstUntrusted([], null, Trusted, ReleaseVerifier.FileMask));
    }

    // The same rules on Unix, expressed through modes.

    [Fact]
    public void OnUnixAFileOrFolderOthersCanWriteIsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string own = Path.Combine(_dir, "own");
        Directory.CreateDirectory(own);
        File.SetUnixFileMode(own, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        string bin = Path.Combine(own, "tool");
        File.WriteAllText(bin, "x");
        File.SetUnixFileMode(bin, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        Assert.Null(ReleaseVerifier.UnsafeLocationReason(bin));

        File.SetUnixFileMode(bin, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.OtherWrite);
        Assert.Contains("file", ReleaseVerifier.UnsafeLocationReason(bin));

        File.SetUnixFileMode(bin, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        // Group write on your own folder is harmless when the group is your private one (most Linux systems give each
        // account its own group). A shared group (staff on macOS, a users group) could replace the tool.
        File.SetUnixFileMode(own, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupWrite);
        string ownGroup = Rpc.SessionSweeper.EffectiveGid().ToString(System.Globalization.CultureInfo.InvariantCulture) + ":" + Environment.UserName;
        try
        {
            // The folders above it answer with the private group, since a checkout can be group-writable (umask 002).
            ReleaseVerifier.UnixGroupSharedForTesting.Value = _ => false; // no other account in the group
            ReleaseVerifier.UnixGroupForTesting.Value = _ => ownGroup;
            Assert.Null(ReleaseVerifier.UnsafeLocationReason(bin));
            ReleaseVerifier.UnixGroupForTesting.Value = path => path == own ? "20:staff" : ownGroup;
            Assert.Contains("folder", ReleaseVerifier.UnsafeLocationReason(bin));
            ReleaseVerifier.UnixGroupForTesting.Value = path => path == own ? ownGroup.Split(':')[0] + ":users" : ownGroup; // your gid with a shared group name
            Assert.Contains("folder", ReleaseVerifier.UnsafeLocationReason(bin));
            ReleaseVerifier.UnixGroupForTesting.Value = _ => null; // the group cannot be read
            Assert.Contains("folder", ReleaseVerifier.UnsafeLocationReason(bin));
        }
        finally
        {
            ReleaseVerifier.UnixGroupForTesting.Value = null;
            ReleaseVerifier.UnixGroupSharedForTesting.Value = null;
        }

        File.SetUnixFileMode(own, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.OtherWrite);
        Assert.Contains("folder", ReleaseVerifier.UnsafeLocationReason(bin));
        File.SetUnixFileMode(own, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        // A higher folder open to everyone and not sticky lets its child, the folder holding the tool, be renamed away.
        string openUp = Path.Combine(_dir, "open");
        string below = Directory.CreateDirectory(Path.Combine(openUp, "below")).FullName;
        string tool = Path.Combine(below, "tool");
        File.WriteAllText(tool, "x");
        File.SetUnixFileMode(openUp, (UnixFileMode)0b111_111_111);
        Assert.Contains(openUp, ReleaseVerifier.UnsafeLocationReason(tool));
        File.SetUnixFileMode(openUp, (UnixFileMode)0b111_111_111 | UnixFileMode.StickyBit);

        // A sticky folder such as /tmp stops others renaming what they do not own, but only when root owns it.
        bool root = Rpc.SessionSweeper.EffectiveUid() == 0;
        Assert.Equal(root, ReleaseVerifier.UnsafeLocationReason(tool) is null);
    }

    [Fact]
    public void ANetworkPathIsRefused()
    {
        // A share name means a share only on Windows; elsewhere it is a relative name that is refused anyway.
        string? reason = ReleaseVerifier.UnsafeLocationReason(@"\\server\share\monero-wallet-rpc.exe");
        Assert.NotNull(reason);
        if (OperatingSystem.IsWindows())
        {
            Assert.Contains("network", reason);
        }
    }

    // The pinned hash.

    private static BinaryTrustPolicy PinsTo(string? hash) => new() { PinnedHash = _ => hash, RequireSafeLocation = false };

    [Fact]
    public void AFileRunsOnlyWhileItHasTheHashItWasChosenWith()
    {
        string bin = Write("tool", "genuine");
        ReleaseVerifier.EnsureTrusted(bin, "tool", PinsTo(Sha(bin))); // does not throw
        ReleaseVerifier.EnsureTrusted(bin, "tool", PinsTo(Sha(bin).ToLowerInvariant()));

        File.WriteAllText(bin, "swapped");
        var ex = Assert.Throws<InvalidOperationException>(() => ReleaseVerifier.EnsureTrusted(bin, "tool", PinsTo(Sha(Write("other", "genuine")))));
        Assert.Contains("not the file that was chosen", ex.Message);
    }

    [Fact]
    public void AFileWithNoRecordedHashIsNotRun()
    {
        string bin = Write("tool", "x");
        var ex = Assert.Throws<InvalidOperationException>(() => ReleaseVerifier.EnsureTrusted(bin, "tool", PinsTo(null)));
        Assert.Contains("has not been chosen", ex.Message);
    }

    [Fact]
    public void WithoutAHostPolicyNothingIsChecked()
    {
        Assert.Null(ReleaseVerifier.Policy); // a library caller without a policy accepts any file
        ReleaseVerifier.EnsureTrusted(Write("tool", "x"), "tool");
    }

    // An installed copy holds what was verified and nothing else.

    [Fact]
    public void AFilePlantedBesideAnInstalledWalletRpcFailsTheCheck()
    {
        WalletRpcInstaller.RegisterManagedRoot(_dir); // registered as the installer's own folder
        string bin = Write(ExecutableLocator.WalletRpcFileName, "genuine");
        Write("install.json", $"{{\"binarySha256\":\"{Sha(bin).ToLowerInvariant()}\"}}");
        WalletRpcInstaller.EnsureMatchesManifest(bin);

        string rogue = Write("iphlpapi.dll", "not a library");
        Assert.Throws<InvalidOperationException>(() => WalletRpcInstaller.EnsureMatchesManifest(bin));
        File.Delete(rogue);
        WalletRpcInstaller.EnsureMatchesManifest(bin);

        Directory.CreateDirectory(Path.Combine(_dir, "extra"));
        Assert.Throws<InvalidOperationException>(() => WalletRpcInstaller.EnsureMatchesManifest(bin));
    }

    [Fact]
    public void ATorManifestWithNoFileListDoesNotVouchForALibraryBesideIt()
    {
        TorInstaller.RegisterManagedRoot(_dir); // registered as the installer's own folder
        string tor = Write(TorInstaller.TorFileName, "tor");
        Write("install.json", $"{{\"torSha256\":\"{Sha(tor).ToLowerInvariant()}\"}}");
        TorInstaller.EnsureMatchesManifest(tor);

        Write("libevent-2.1.so.7", "x");
        Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(tor));
    }

    [Fact]
    public void TheLoaderPathPointsOnlyIntoAFolderTheInstallerVerified()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string tor = Write("tor", "tor");
        Write(OperatingSystem.IsMacOS() ? "libevent.dylib" : "libevent.so", "x"); // the library name this system's loader uses
        var own = new ProcessStartInfo("x");
        TorProcess.AddLibraryPath(own, tor);
        Assert.DoesNotContain(own.Environment, e => e.Key.EndsWith("LIBRARY_PATH", StringComparison.Ordinal) && e.Value == _dir);

        // A manifest alone does not make the folder the installer's, since anyone who can write the folder can add one.
        Write("install.json", "{}");
        var planted = new ProcessStartInfo("x");
        TorProcess.AddLibraryPath(planted, tor);
        Assert.DoesNotContain(planted.Environment, e => e.Key.EndsWith("LIBRARY_PATH", StringComparison.Ordinal) && e.Value == _dir);

        TorInstaller.RegisterManagedRoot(_dir);
        var managed = new ProcessStartInfo("x");
        TorProcess.AddLibraryPath(managed, tor);
        Assert.Contains(managed.Environment, e => e.Key.EndsWith("LIBRARY_PATH", StringComparison.Ordinal) && e.Value == _dir);
    }

    [Fact]
    public void GenericWriteAndGenericAllAreCaughtByAllMasks()
    {
        const int GenericAll = 0x10000000;
        const int GenericWrite = 0x40000000;

        foreach (int mask in new[] { ReleaseVerifier.FileMask, ReleaseVerifier.FolderMask, ReleaseVerifier.AncestorMask, ReleaseVerifier.LinkMask })
        {
            Assert.Equal(AuthenticatedUsers, ReleaseVerifier.FirstUntrusted([Allow(AuthenticatedUsers, GenericWrite)], Owner, Trusted, mask));
            Assert.Equal(AuthenticatedUsers, ReleaseVerifier.FirstUntrusted([Allow(AuthenticatedUsers, GenericAll)], Owner, Trusted, mask));
        }
    }

    [Fact]
    public void WindowsNullDaclIsRefusedAsUntrusted()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string nullDaclDir = Directory.CreateDirectory(Path.Combine(_dir, "null-dacl-dir")).FullName;
        string childInNullDir = Path.Combine(nullDaclDir, "tool.exe");
        File.WriteAllText(childInNullDir, "x");
        string nullDaclFile = Write("null-dacl-file.exe", "y");

        const int SeFileObject = 1;
        const uint DaclProtected = 0x80000004u; // DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        try
        {
            Assert.Equal(0u, SetNamedSecurityInfoW(nullDaclDir, SeFileObject, DaclProtected, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero));
            Assert.Equal(0u, SetNamedSecurityInfoW(nullDaclFile, SeFileObject, DaclProtected, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero));

            Assert.False(ReleaseVerifier.IsPrivateWindowsFolder(nullDaclDir));
            Assert.NotNull(ReleaseVerifier.UnsafeLocationReason(childInNullDir));
            Assert.NotNull(ReleaseVerifier.UnsafeLocationReason(nullDaclFile));
        }
        finally
        {
            RestoreOwnerAcl(nullDaclFile, isDirectory: false);
            RestoreOwnerAcl(nullDaclDir, isDirectory: true);
        }

        [System.Runtime.Versioning.SupportedOSPlatform("windows")]
        static void RestoreOwnerAcl(string path, bool isDirectory)
        {
            try
            {
                using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
                if (id.User is null)
                {
                    return;
                }

                if (isDirectory)
                {
                    var sec = new System.Security.AccessControl.DirectorySecurity();
                    sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                        id.User,
                        System.Security.AccessControl.FileSystemRights.FullControl,
                        System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                        System.Security.AccessControl.PropagationFlags.None,
                        System.Security.AccessControl.AccessControlType.Allow));
                    System.IO.FileSystemAclExtensions.SetAccessControl(new DirectoryInfo(path), sec);
                }
                else
                {
                    var sec = new System.Security.AccessControl.FileSecurity();
                    sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                        id.User,
                        System.Security.AccessControl.FileSystemRights.FullControl,
                        System.Security.AccessControl.AccessControlType.Allow));
                    System.IO.FileSystemAclExtensions.SetAccessControl(new FileInfo(path), sec);
                }
            }
            catch
            {
                // cleanup is best effort
            }
        }
    }

    [System.Runtime.InteropServices.DllImport("advapi32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern uint SetNamedSecurityInfoW(
        string objectName,
        int objectType,
        uint securityInfo,
        IntPtr owner,
        IntPtr group,
        IntPtr dacl,
        IntPtr sacl);
}
