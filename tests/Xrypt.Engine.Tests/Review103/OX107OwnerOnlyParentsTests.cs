using Xrypt.Engine.Files;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>OX1-07: folders missing between the home folder and the data folder are created owner-only, not with
/// the umask's mode, so another account cannot swap the data folder through a shared ~/.config.</summary>
public class OX107OwnerOnlyParentsTests : IDisposable
{
    private readonly string _home = Directory.CreateTempSubdirectory("xrt-ox107-").FullName;

    public void Dispose()
    {
        try
        {
            Directory.Delete(_home, recursive: true);
        }
        catch (IOException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    [Fact]
    public void MissingParentsBelowHomeAreOwnerOnly()
    {
        string data = Path.Combine(_home, ".config", "nested", "Xrypt");
        RestrictedFiles.EnsureDirectory(data, _home);
        if (OperatingSystem.IsWindows())
        {
            Assert.True(Directory.Exists(data));
            return;
        }

        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(data));
        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(Path.Combine(_home, ".config", "nested")));
        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(Path.Combine(_home, ".config")));
    }

    [Fact]
    public void ExistingParentsAndFoldersOutsideHomeKeepTheirModes()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string shared = Path.Combine(_home, "shared");
        Directory.CreateDirectory(shared);
        File.SetUnixFileMode(shared, (UnixFileMode)0b111_101_101); // 0755, an existing folder the user chose
        RestrictedFiles.EnsureDirectory(Path.Combine(shared, "Xrypt"), _home);
        Assert.Equal((UnixFileMode)0b111_101_101, File.GetUnixFileMode(shared));

        // A data folder outside the home folder gets 0700 itself, and its new parents are left to the system.
        string elsewhere = Path.Combine(_home, "outside");
        string otherHome = Path.Combine(_home, "home-of-someone");
        Directory.CreateDirectory(otherHome);
        RestrictedFiles.EnsureDirectory(Path.Combine(elsewhere, "Xrypt"), otherHome);
        Assert.Equal(RestrictedFiles.OwnerDirectory, File.GetUnixFileMode(Path.Combine(elsewhere, "Xrypt")));
    }
}
