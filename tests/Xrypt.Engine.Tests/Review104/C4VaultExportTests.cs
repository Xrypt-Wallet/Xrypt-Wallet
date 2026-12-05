using System.Runtime.InteropServices;
using Xrypt.Engine.Files;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>C4: an export never lands on the vault (by its own name, a second name or another path to its folder),
/// and an earlier backup at the destination is replaced only by a complete, flushed copy.</summary>
public class C4VaultExportTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("xrt-c4-").FullName;

    public C4VaultExportTests()
    {
        Directory.CreateDirectory(DataDir);
        Directory.CreateDirectory(ExportDir);
        PendingDuressWork.CreateVault(VaultPath);
    }

    private string DataDir => Path.Combine(_root, "data");

    private string VaultPath => Path.Combine(DataDir, "wallets.dat");

    private string ExportDir => Path.Combine(_root, "usb");

    private string Backup => Path.Combine(ExportDir, "xrypt-backup.dat");

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    [Fact]
    public void ExportOntoTheVaultIsRefused()
    {
        byte[] vault = File.ReadAllBytes(VaultPath);

        IOException refused = Assert.Throws<IOException>(() => VaultExport.Write(vault, VaultPath, VaultPath));

        Assert.Equal(VaultExport.InVaultFolderText, refused.Message);
        Assert.Equal(vault, File.ReadAllBytes(VaultPath));
        Assert.Empty(Directory.GetFiles(DataDir, ".xrypt-export-*"));
    }

    [Fact]
    public void ExportIntoTheVaultFolderIsRefused()
    {
        string beside = Path.Combine(DataDir, "xrypt-backup.dat");

        Assert.Throws<IOException>(() => VaultExport.Write(File.ReadAllBytes(VaultPath), VaultPath, beside));

        Assert.False(File.Exists(beside));
    }

    [Fact]
    public void ExportOntoASecondNameOfTheVaultIsRefused()
    {
        HardLink(VaultPath, Backup);
        byte[] vault = File.ReadAllBytes(VaultPath);

        IOException refused = Assert.Throws<IOException>(() => VaultExport.Write(vault, VaultPath, Backup));

        Assert.Equal(VaultExport.InVaultFolderText, refused.Message);
        Assert.Equal(vault, File.ReadAllBytes(VaultPath));
    }

    [Fact]
    public void ExportThroughALinkToTheVaultFolderIsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // creating a symbolic link takes Developer Mode or an administrator there
        }

        string alias = Path.Combine(_root, "alias");
        Directory.CreateSymbolicLink(alias, DataDir);

        Assert.Throws<IOException>(() => VaultExport.Write(File.ReadAllBytes(VaultPath), VaultPath, Path.Combine(alias, "xrypt-backup.dat")));

        Assert.Equal(["wallets.dat"], Directory.GetFiles(DataDir).Select(Path.GetFileName));
    }

    [Fact]
    public void UnrelatedFileNamedLikeTheDisplacedBackupIsLeftAlone()
    {
        string previous = Backup + ".prev";
        File.WriteAllText(Backup, "an earlier backup");
        File.WriteAllText(previous, "something of the user's, not a vault");

        IOException refused = Assert.Throws<IOException>(() => VaultExport.Write(File.ReadAllBytes(VaultPath), VaultPath, Backup));

        Assert.Equal(VaultExport.PreviousInTheWayText(previous), refused.Message);
        Assert.Equal("something of the user's, not a vault", File.ReadAllText(previous));
        Assert.Equal("an earlier backup", File.ReadAllText(Backup));
        Assert.Equal(["xrypt-backup.dat", "xrypt-backup.dat.prev"], Directory.GetFiles(ExportDir).Select(Path.GetFileName).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void FolderNamedLikeTheDisplacedBackupIsLeftAlone()
    {
        string previous = Backup + ".prev";
        Directory.CreateDirectory(previous);
        File.WriteAllText(Path.Combine(previous, "kept.txt"), "kept");

        Assert.Throws<IOException>(() => VaultExport.Write(File.ReadAllBytes(VaultPath), VaultPath, Backup));

        Assert.Equal("kept", File.ReadAllText(Path.Combine(previous, "kept.txt")));
        Assert.False(File.Exists(Backup));
    }

    [Fact]
    public void NewBackupIsWrittenOwnerOnly()
    {
        byte[] vault = File.ReadAllBytes(VaultPath);

        VaultExport.Write(vault, VaultPath, Backup);

        Assert.Equal(vault, File.ReadAllBytes(Backup));
        Assert.Equal(["xrypt-backup.dat"], Directory.GetFiles(ExportDir).Select(Path.GetFileName));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(RestrictedFiles.OwnerFile, File.GetUnixFileMode(Backup));
        }
    }

    [Fact]
    public void EarlierBackupIsReplacedWhole()
    {
        File.WriteAllText(Backup, "an earlier backup");
        byte[] vault = File.ReadAllBytes(VaultPath);

        VaultExport.Write(vault, VaultPath, Backup);

        Assert.Equal(vault, File.ReadAllBytes(Backup));
        Assert.Equal(["xrypt-backup.dat"], Directory.GetFiles(ExportDir).Select(Path.GetFileName)); // nothing else left
    }

    [Fact]
    public void FailedSwapKeepsTheEarlierBackup()
    {
        File.WriteAllText(Backup, "an earlier backup");
        AtomicReplace.FaultAfterBackupForTesting.Value = (_, _, _) => throw new InvalidOperationException("cut off");
        try
        {
            Assert.Throws<InvalidOperationException>(() => VaultExport.Write(File.ReadAllBytes(VaultPath), VaultPath, Backup));
        }
        finally
        {
            AtomicReplace.FaultAfterBackupForTesting.Value = null;
        }

        Assert.Equal("an earlier backup", File.ReadAllText(Backup));
        Assert.Equal(["xrypt-backup.dat"], Directory.GetFiles(ExportDir).Select(Path.GetFileName));
    }

    private static void HardLink(string existing, string newName)
    {
        bool linked = OperatingSystem.IsWindows() ? CreateHardLinkW(newName, existing, IntPtr.Zero) : link(existing, newName) == 0;
        Assert.True(linked, "could not create a hard link");
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int link(string existing, string newName);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string newName, string existing, IntPtr securityAttributes);
}
