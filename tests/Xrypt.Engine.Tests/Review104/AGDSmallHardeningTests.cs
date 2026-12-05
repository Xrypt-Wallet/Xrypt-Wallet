using System.Text;
using Xrypt.Engine.Files;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>AntiGravity D4 and D9, small hardening. D4: a dangling symbolic link at a temporary name (wallets.dat.tmp,
/// wallets.cache.tmp) read as no file, so it was never removed and every later save failed on it. D9: a null entry in a
/// slot's wallets or contacts gave a NullReferenceException instead of being skipped as a null payment is.</summary>
public class AGDSmallHardeningTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-agd-").FullName;

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    [Fact]
    public void DanglingLinkAtATemporaryNameIsRemoved()
    {
        string tmp = Path.Combine(_dir, "wallets.dat.tmp");
        try
        {
            File.CreateSymbolicLink(tmp, Path.Combine(_dir, "missing"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // this account may not create symbolic links (Windows without Developer Mode)
        }

        Assert.NotNull(new FileInfo(tmp).LinkTarget);

        SecureDelete.Discard(tmp);

        Assert.Null(new FileInfo(tmp).LinkTarget);
        Assert.False(File.Exists(tmp));
        Assert.False(File.Exists(Path.Combine(_dir, "missing"))); // nothing was created through the link
    }

    [Fact]
    public void ADirectoryAtATemporaryNameStaysABlocker()
    {
        string tmp = Directory.CreateDirectory(Path.Combine(_dir, "wallets.dat.tmp")).FullName;

        SecureDelete.Discard(tmp);

        Assert.True(Directory.Exists(tmp)); // the blocker the pending-wipe tests rely on
    }

    [Fact]
    public void NullEntriesInASlotAreSkipped()
    {
        byte[] payload = Encoding.UTF8.GetBytes(
            """{"v":1,"active":"x","wallets":[null,{"id":"x","name":"W","type":0,"network":1,"mnemonic":"m","daemonAddress":"http://127.0.0.1:38081"}],"contacts":[null,{"id":"c","name":"Shop","address":"a"}]}""");

        WalletProfile p = SlotContent.Deserialize(payload, out _);

        Assert.Equal("x", Assert.Single(p.Wallets).Id);
        Assert.Equal("Shop", Assert.Single(p.Contacts).Name);
    }

    [Fact]
    public void ASlotWithOnlyNullWalletsHasNoWallet()
    {
        byte[] payload = Encoding.UTF8.GetBytes("""{"v":1,"active":"x","wallets":[null],"contacts":[]}""");

        InvalidDataException ex = Assert.Throws<InvalidDataException>(() => SlotContent.Deserialize(payload, out _));
        Assert.Equal("This vault contains no wallet.", ex.Message);
    }
}
