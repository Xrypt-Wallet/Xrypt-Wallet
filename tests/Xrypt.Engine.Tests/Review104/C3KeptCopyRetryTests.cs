using Xrypt.Engine.Files;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>C3: a kept copy of the vault (<c>wallets.dat.replaced-*</c>) that another program holds open survives the
/// duress wipe's overwrite, so it is tried again at every later unlock attempt and write and as the app exits, until it
/// is gone. Only the copies the wipe left are tried again: a copy that a later restore keeps stays.</summary>
[Collection(PendingDuressWork.Name)]
public class C3KeptCopyRetryTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-c3-").FullName;

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

    private string HeldCopy => VaultPath + ".replaced-20261201-120000";

    public void Dispose()
    {
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    [Fact]
    public void HeldCopyGoesOnceReleasedAndALaterRestoreCopyStays()
    {
        PendingDuressWork.CreateVault(VaultPath);
        File.Copy(VaultPath, HeldCopy); // an earlier vault, with the real profile in it

        bool isHeld = true; // a backup tool reads it until it lets go
        AtomicReplace.CopyHeldForTesting.Value = copy => isHeld && SamePath(copy, HeldCopy);
        try
        {
            Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
            Assert.True(File.Exists(HeldCopy));
            Assert.True(VaultStore.PendingDuressWorkForTesting(VaultPath).Shreds);

            // A restore after the wipe keeps the vault it replaced, and that copy is not the wipe's to remove.
            string later = VaultPath + ".replaced-20261202-120000";
            File.Copy(VaultPath, later);

            Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), "a wrong password")); // still held
            Assert.True(File.Exists(HeldCopy));

            isHeld = false;
            Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), "a wrong password")); // every attempt retries
            Assert.False(File.Exists(HeldCopy));
            Assert.True(File.Exists(later));
            Assert.False(VaultStore.PendingDuressWorkForTesting(VaultPath).Shreds);
        }
        finally
        {
            AtomicReplace.CopyHeldForTesting.Value = null;
        }
    }

    [Fact]
    public void HeldCopyGoesAsTheAppExits()
    {
        PendingDuressWork.CreateVault(VaultPath);
        File.Copy(VaultPath, HeldCopy);

        bool isHeld = true;
        AtomicReplace.CopyHeldForTesting.Value = copy => isHeld && SamePath(copy, HeldCopy);
        try
        {
            Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
            Assert.True(File.Exists(HeldCopy));

            isHeld = false;
            VaultStore.FinishPendingDuressWork(VaultPath); // what the app runs as it closes, for this vault alone
            Assert.False(File.Exists(HeldCopy));
            Assert.False(VaultStore.PendingDuressWorkForTesting(VaultPath).Shreds);
        }
        finally
        {
            AtomicReplace.CopyHeldForTesting.Value = null;
        }
    }

    [Fact]
    public void CopyOpenInAnotherProgramIsRetriedOnWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // an open file can still be overwritten and unlinked on Linux and macOS
        }

        PendingDuressWork.CreateVault(VaultPath);
        File.Copy(VaultPath, HeldCopy);
        using (new FileStream(HeldCopy, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
            Assert.True(File.Exists(HeldCopy));
            Assert.True(VaultStore.PendingDuressWorkForTesting(VaultPath).Shreds);
        }

        Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), "a wrong password"));
        Assert.False(File.Exists(HeldCopy));
        Assert.False(VaultStore.PendingDuressWorkForTesting(VaultPath).Shreds);
    }

    private static bool SamePath(string a, string b) =>
        string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase);
}
