using System.Security.Cryptography;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests.Provisioning;

/// <summary>
/// Covers the scope of install.json. The file is plain, so anyone who can write a folder can put one beside a
/// program, and it vouches for a program only under a folder the in-app installer writes to. Anywhere else the
/// program is a user-supplied copy that must match the hash chosen for it and sit in a folder others cannot change.
/// </summary>
[Collection(PinPolicyCollection.Name)]
public sealed class ManagedInstallRootTests : IDisposable
{
    private readonly string _dir = StagingFolder.Create("xrtroots_");

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private static string Sha(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));

    /// <summary>Creates a folder holding <paramref name="fileName"/> and an install.json recording its hash, in the
    /// form both installers write.</summary>
    private static string WithMatchingManifest(string folder, string fileName, string content)
    {
        Directory.CreateDirectory(folder);
        string bin = Path.Combine(folder, fileName);
        File.WriteAllText(bin, content);
        string hash = Sha(bin).ToLowerInvariant();
        File.WriteAllText(Path.Combine(folder, "install.json"), $"{{\"binarySha256\":\"{hash}\",\"torSha256\":\"{hash}\"}}");
        return bin;
    }

    private static BinaryTrustPolicy PinnedTo(string hash, bool safeLocation) =>
        new() { PinnedHash = _ => hash, RequireSafeLocation = safeLocation };

    /// <summary>An installed program that lost the owner's execute permission, as every start up to 1.1.0 took it on macOS, gets
    /// it back at the check before its launch. A program from elsewhere or one that changed does not.</summary>
    [Fact]
    public void AnInstalledProgramGetsItsExecutePermissionBack()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Windows has no file modes
        }

        const UnixFileMode Stripped = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        string rpcRoot = Path.Combine(_dir, "monero-cli");
        string torRoot = Path.Combine(_dir, "tor");
        WalletRpcInstaller.RegisterManagedRoot(rpcRoot);
        TorInstaller.RegisterManagedRoot(torRoot);
        string rpc = WithMatchingManifest(Path.Combine(rpcRoot, "v1"), ExecutableLocator.WalletRpcFileName, "installed");
        string tor = WithMatchingManifest(Path.Combine(torRoot, "v1"), TorInstaller.TorFileName, "installed");
        string broughtRpc = WithMatchingManifest(Path.Combine(_dir, "brought-rpc"), ExecutableLocator.WalletRpcFileName, "own");
        string broughtTor = WithMatchingManifest(Path.Combine(_dir, "brought-tor"), TorInstaller.TorFileName, "own");
        foreach (string file in new[] { rpc, tor, broughtRpc, broughtTor })
        {
            File.SetUnixFileMode(file, Stripped);
        }

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        try
        {
            ReleaseVerifier.Policy = PinnedTo(Sha(broughtRpc), safeLocation: false);
            WalletRpcInstaller.EnsureMatchesManifest(rpc);
            WalletRpcInstaller.EnsureMatchesManifest(broughtRpc);
            TorInstaller.EnsureMatchesManifest(tor);
            TorInstaller.EnsureMatchesManifest(broughtTor);
            Assert.Equal(Stripped | UnixFileMode.UserExecute, File.GetUnixFileMode(rpc));
            Assert.Equal(Stripped | UnixFileMode.UserExecute, File.GetUnixFileMode(tor));
            Assert.Equal(Stripped, File.GetUnixFileMode(broughtRpc));
            Assert.Equal(Stripped, File.GetUnixFileMode(broughtTor));

            foreach (string file in new[] { rpc, tor })
            {
                File.AppendAllText(file, "changed");
                File.SetUnixFileMode(file, Stripped);
            }

            Assert.Throws<InvalidOperationException>(() => WalletRpcInstaller.EnsureMatchesManifest(rpc));
            Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(tor));
            Assert.Equal(Stripped, File.GetUnixFileMode(rpc));
            Assert.Equal(Stripped, File.GetUnixFileMode(tor));
        }
        finally
        {
            ReleaseVerifier.Policy = before;
        }
    }

    [Fact]
    public void AManifestOutsideTheInstallRootDoesNotBypassThePin()
    {
        string rpcRoot = Path.Combine(_dir, "monero-cli");
        string torRoot = Path.Combine(_dir, "tor");
        WalletRpcInstaller.RegisterManagedRoot(rpcRoot);
        TorInstaller.RegisterManagedRoot(torRoot);

        // Another account leaves its own program in a folder it can write, with a manifest that matches it.
        string rpc = WithMatchingManifest(Path.Combine(_dir, "brought-rpc"), ExecutableLocator.WalletRpcFileName, "swapped");
        string tor = WithMatchingManifest(Path.Combine(_dir, "brought-tor"), TorInstaller.TorFileName, "swapped");
        string chosen = Convert.ToHexString(SHA256.HashData("the file the user chose"u8));

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        try
        {
            ReleaseVerifier.Policy = PinnedTo(chosen, safeLocation: false);
            var ex = Assert.Throws<InvalidOperationException>(() => WalletRpcInstaller.EnsureMatchesManifest(rpc));
            Assert.Contains("not the file that was chosen", ex.Message);
            ex = Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(tor));
            Assert.Contains("not the file that was chosen", ex.Message);

            if (!OperatingSystem.IsWindows())
            {
                // The bytes are right but the folder is writable by everyone, so the location rule still applies.
                File.SetUnixFileMode(Path.GetDirectoryName(rpc)!, (UnixFileMode)0b111_111_111);
                File.SetUnixFileMode(Path.GetDirectoryName(tor)!, (UnixFileMode)0b111_111_111);
                ReleaseVerifier.Policy = PinnedTo(Sha(rpc), safeLocation: true);
                ex = Assert.Throws<InvalidOperationException>(() => WalletRpcInstaller.EnsureMatchesManifest(rpc));
                Assert.Contains("folder", ex.Message);
                ex = Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(tor));
                Assert.Contains("folder", ex.Message);
            }
        }
        finally
        {
            ReleaseVerifier.Policy = before;
        }

        Assert.False(WalletRpcInstaller.IsInstallerManaged(rpc));
        Assert.False(TorInstaller.IsInstallerManaged(tor));
    }

    /// <summary>Checks that an install Xrypt made in a folder another account can change is refused with a fix. The
    /// folder belongs to the app, so the message asks for a permission change rather than a move.</summary>
    [Fact]
    public void InstallInAFolderOthersCanChangeIsRefusedWithAFix()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the message is shared, and a test cannot widen the folder ACL without an account to name
        }

        string rpcRoot = Path.Combine(_dir, "monero-cli");
        string torRoot = Path.Combine(_dir, "tor");
        WalletRpcInstaller.RegisterManagedRoot(rpcRoot);
        TorInstaller.RegisterManagedRoot(torRoot);
        string rpc = WithMatchingManifest(Path.Combine(rpcRoot, "v0.18.9.9"), ExecutableLocator.WalletRpcFileName, "installed");
        string tor = WithMatchingManifest(Path.Combine(torRoot, "v15.0.1"), TorInstaller.TorFileName, "installed");
        File.SetUnixFileMode(Path.GetDirectoryName(rpc)!, (UnixFileMode)0b111_111_111);
        File.SetUnixFileMode(Path.GetDirectoryName(tor)!, (UnixFileMode)0b111_111_111);

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        try
        {
            ReleaseVerifier.Policy = new BinaryTrustPolicy { PinnedHash = _ => null };
            foreach (Action launch in new Action[] { () => WalletRpcInstaller.EnsureMatchesManifest(rpc), () => TorInstaller.EnsureMatchesManifest(tor) })
            {
                var ex = Assert.Throws<InvalidOperationException>(launch);
                Assert.Contains("folder", ex.Message);
                Assert.Contains("changeable by you alone", ex.Message);
                Assert.Contains("reinstall from Settings", ex.Message);
                Assert.DoesNotContain("Move the install folder", ex.Message);
            }
        }
        finally
        {
            ReleaseVerifier.Policy = before;
        }
    }

    /// <summary>A caller that runs a copy of its own gives the hash of that copy. The copy is then judged, and the file on the
    /// disk, which another program may have put back in the meantime, does not count.</summary>
    [Fact]
    public void TheHashOfTheCopyThatRunsIsTheOneChecked()
    {
        string rpcRoot = Path.Combine(_dir, "monero-cli");
        WalletRpcInstaller.RegisterManagedRoot(rpcRoot);
        string installed = WithMatchingManifest(Path.Combine(rpcRoot, "v0.18.9.9"), ExecutableLocator.WalletRpcFileName, "installed");
        string own = WithMatchingManifest(Path.Combine(_dir, "own-rpc"), ExecutableLocator.WalletRpcFileName, "chosen");
        string swapped = Convert.ToHexString(SHA256.HashData("another program"u8));

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        try
        {
            ReleaseVerifier.Policy = PinnedTo(Sha(own), safeLocation: false);
            foreach (string path in new[] { installed, own })
            {
                WalletRpcInstaller.EnsureMatchesManifest(path, sha256: Sha(path));
                Assert.Throws<InvalidOperationException>(() => WalletRpcInstaller.EnsureMatchesManifest(path, sha256: swapped));
            }
        }
        finally
        {
            ReleaseVerifier.Policy = before;
        }
    }

    [Fact]
    public void AManifestUnderTheInstallRootVouchesForTheInstall()
    {
        string rpcRoot = Path.Combine(_dir, "monero-cli");
        string torRoot = Path.Combine(_dir, "tor");
        WalletRpcInstaller.RegisterManagedRoot(rpcRoot + Path.DirectorySeparatorChar); // a trailing separator names the same folder
        TorInstaller.RegisterManagedRoot(torRoot);
        string rpc = WithMatchingManifest(Path.Combine(rpcRoot, "v0.18.9.9"), ExecutableLocator.WalletRpcFileName, "installed");
        string tor = WithMatchingManifest(Path.Combine(torRoot, "v15.0.1"), TorInstaller.TorFileName, "installed");

        Assert.True(WalletRpcInstaller.IsInstallerManaged(rpc));
        Assert.True(TorInstaller.IsInstallerManaged(tor));
        Assert.False(TorInstaller.IsInstallerManaged(rpc)); // each installer keeps its own folders
        Assert.False(WalletRpcInstaller.IsInstallerManaged(tor));

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        try
        {
            ReleaseVerifier.Policy = new BinaryTrustPolicy { PinnedHash = _ => null }; // no program chosen in Settings
            WalletRpcInstaller.EnsureMatchesManifest(rpc); // checked against its install.json rather than a pin
            TorInstaller.EnsureMatchesManifest(tor);

            File.WriteAllText(rpc, "tampered");
            var ex = Assert.Throws<InvalidOperationException>(() => WalletRpcInstaller.EnsureMatchesManifest(rpc));
            Assert.Contains("no longer matches", ex.Message);
        }
        finally
        {
            ReleaseVerifier.Policy = before;
        }
    }

    [Fact]
    public void AFolderWhoseNameOnlyStartsLikeTheInstallRootIsNotInsideIt()
    {
        string root = Path.Combine(_dir, "monero-cli");
        WalletRpcInstaller.RegisterManagedRoot(root);
        string sibling = WithMatchingManifest(Path.Combine(_dir, "monero-cli-other", "v1.0"), ExecutableLocator.WalletRpcFileName, "x");
        string climbing = Path.Combine(root, "..", "monero-cli-other", "v1.0", ExecutableLocator.WalletRpcFileName);

        Assert.False(WalletRpcInstaller.IsInstallerManaged(sibling));
        Assert.False(WalletRpcInstaller.IsInstallerManaged(climbing)); // the same file, reached through the root
        Assert.False(WalletRpcInstaller.IsInstallerManaged(Path.Combine("relative", ExecutableLocator.WalletRpcFileName)));
    }

    /// <summary>Checks that on Windows a path spelled <c>\\?\C:\...</c>, as a link target sometimes is, matches its
    /// root, so an installed copy named that way is not mistaken for a user-supplied one. A <c>..</c> after the
    /// prefix still climbs out of the root.</summary>
    [Fact]
    public void OnWindowsAPathWithTheDevicePrefixIsInsideTheRootItNames()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string root = Path.Combine(_dir, "monero-cli");
        WalletRpcInstaller.RegisterManagedRoot(root);
        string rpc = WithMatchingManifest(Path.Combine(root, "v0.18.9.9"), ExecutableLocator.WalletRpcFileName, "installed");
        WithMatchingManifest(Path.Combine(_dir, "monero-cli-other", "v1.0"), ExecutableLocator.WalletRpcFileName, "x");

        Assert.True(WalletRpcInstaller.IsInstallerManaged(@"\\?\" + rpc));
        Assert.False(WalletRpcInstaller.IsInstallerManaged(
            @"\\?\" + Path.Combine(root, "..", "monero-cli-other", "v1.0", ExecutableLocator.WalletRpcFileName)));
    }

    [Fact]
    public void ALinkThatLeavesTheInstallRootIsNotInstallerManaged()
    {
        string root = Directory.CreateDirectory(Path.Combine(_dir, "monero-cli")).FullName;
        WalletRpcInstaller.RegisterManagedRoot(root);
        string outside = WithMatchingManifest(Path.Combine(_dir, "outside"), ExecutableLocator.WalletRpcFileName, "swapped");
        string inside = WithMatchingManifest(Path.Combine(root, "v2.0"), ExecutableLocator.WalletRpcFileName, "installed");

        string linkedFolder = Path.Combine(root, "v9.0");
        string linkedFile = Path.Combine(Directory.CreateDirectory(Path.Combine(root, "v8.0")).FullName, ExecutableLocator.WalletRpcFileName);
        string linkWithin = Path.Combine(root, "current");
        try
        {
            Directory.CreateSymbolicLink(linkedFolder, Path.GetDirectoryName(outside)!);
            File.CreateSymbolicLink(linkedFile, outside);
            Directory.CreateSymbolicLink(linkWithin, Path.GetDirectoryName(inside)!);
        }
        catch (Exception ex) when (OperatingSystem.IsWindows() && ex is IOException or UnauthorizedAccessException)
        {
            return; // creating a symlink requires a privilege on Windows
        }

        File.WriteAllText(Path.Combine(root, "v8.0", "install.json"), $"{{\"binarySha256\":\"{Sha(outside).ToLowerInvariant()}\"}}");

        // The folder holding the program links out of the root, so its manifest belongs to whoever owns the target.
        string throughFolder = Path.Combine(linkedFolder, ExecutableLocator.WalletRpcFileName);
        Assert.True(File.Exists(Path.Combine(linkedFolder, "install.json")));
        Assert.False(WalletRpcInstaller.IsInstallerManaged(throughFolder));

        // The program itself links out of the root, beside a manifest that matches its target.
        Assert.False(WalletRpcInstaller.IsInstallerManaged(linkedFile));

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        try
        {
            ReleaseVerifier.Policy = PinnedTo(Convert.ToHexString(SHA256.HashData("the file the user chose"u8)), safeLocation: false);
            Assert.Throws<InvalidOperationException>(() => WalletRpcInstaller.EnsureMatchesManifest(throughFolder));
            Assert.Throws<InvalidOperationException>(() => WalletRpcInstaller.EnsureMatchesManifest(linkedFile));
        }
        finally
        {
            ReleaseVerifier.Policy = before;
        }

        // A link that stays inside the root names something the installer folder actually holds.
        Assert.True(WalletRpcInstaller.IsInstallerManaged(Path.Combine(linkWithin, ExecutableLocator.WalletRpcFileName)));
    }

    [Fact]
    public void AMultiHopLinkThatDetoursOutsideIsNotInstallerManaged()
    {
        string root = Directory.CreateDirectory(Path.Combine(_dir, "monero-cli")).FullName;
        WalletRpcInstaller.RegisterManagedRoot(root);
        string inside = WithMatchingManifest(Path.Combine(root, "v2.0"), ExecutableLocator.WalletRpcFileName, "installed");
        string outside = Directory.CreateDirectory(Path.Combine(_dir, "outside")).FullName;

        string mid = Path.Combine(outside, "mid");
        string detour = Path.Combine(root, "detour");
        LinkDirectory(mid, Path.GetDirectoryName(inside)!);
        LinkDirectory(detour, mid);
        try
        {
            Assert.False(WalletRpcInstaller.IsInstallerManaged(Path.Combine(detour, ExecutableLocator.WalletRpcFileName)));
        }
        finally
        {
            if (Directory.Exists(detour))
            {
                Directory.Delete(detour);
            }

            if (Directory.Exists(mid))
            {
                Directory.Delete(mid);
            }
        }
    }

    [Fact]
    public void ALinkLoopInsideTheInstallRootIsNotInstallerManaged()
    {
        string root = Directory.CreateDirectory(Path.Combine(_dir, "monero-cli")).FullName;
        WalletRpcInstaller.RegisterManagedRoot(root);
        string loopA = Path.Combine(root, "loopA");
        string loopB = Directory.CreateDirectory(Path.Combine(root, "loopB")).FullName;
        LinkDirectory(loopA, loopB);
        Directory.Delete(loopB);
        LinkDirectory(loopB, loopA);
        try
        {
            Assert.False(WalletRpcInstaller.IsInstallerManaged(Path.Combine(loopA, ExecutableLocator.WalletRpcFileName)));
        }
        finally
        {
            if (Directory.Exists(loopA))
            {
                Directory.Delete(loopA);
            }

            if (Directory.Exists(loopB))
            {
                Directory.Delete(loopB);
            }
        }
    }

    private static void LinkDirectory(string link, string target)
    {
        if (OperatingSystem.IsWindows())
        {
            using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", ["/d", "/c", "mklink", "/J", link, target])
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            })!;
            p.WaitForExit(30_000);
            Assert.Equal(0, p.ExitCode);
            return;
        }

        Directory.CreateSymbolicLink(link, target);
    }
}
