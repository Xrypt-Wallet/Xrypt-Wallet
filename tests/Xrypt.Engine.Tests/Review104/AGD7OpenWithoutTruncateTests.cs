using Xrypt.Engine.Files;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>AntiGravity D7: on Linux and macOS an owner-only write opened its file with truncation, so a symbolic link
/// put in its place after the link check emptied the file it pointed to before the check after the open refused it. The
/// file is now opened without truncation and emptied only once that check has passed.</summary>
public class AGD7OpenWithoutTruncateTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-agd7-").FullName;

    public void Dispose()
    {
        RestrictedFiles.BeforeOpenForTesting.Value = null;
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
    public void ALinkSwappedInBeforeTheOpenLeavesItsTargetWhole()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the Windows open is unchanged; making a link there needs a privilege
        }

        string victim = Path.Combine(_dir, "other-file");
        File.WriteAllText(victim, "content that must survive");
        string target = Path.Combine(_dir, "wallets.dat.tmp");
        File.WriteAllText(target, "an earlier temporary file");

        // The file passes the link check; then, before the open, a link to the other file takes its name.
        RestrictedFiles.BeforeOpenForTesting.Value = path =>
        {
            File.Delete(path);
            File.CreateSymbolicLink(path, victim);
        };

        Assert.Throws<IOException>(() => RestrictedFiles.OpenWrite(target));

        RestrictedFiles.BeforeOpenForTesting.Value = null;
        Assert.Equal("content that must survive", File.ReadAllText(victim));
    }

    [Fact]
    public void ARewriteStillLeavesOnlyTheNewBytesOwnerOnly()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // modes are a Linux and macOS matter
        }

        string path = Path.Combine(_dir, "file");
        File.WriteAllText(path, "a longer earlier content than the new one");
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);

        RestrictedFiles.WriteAllText(path, "new");

        Assert.Equal("new", File.ReadAllText(path));
        Assert.Equal(RestrictedFiles.OwnerFile, File.GetUnixFileMode(path));
    }

    [Fact]
    public void ANewFileIsCreatedEmptyAndOwnerOnly()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // modes are a Linux and macOS matter
        }

        string path = Path.Combine(_dir, "fresh");
        using (FileStream fs = RestrictedFiles.OpenWrite(path))
        {
            Assert.Equal(0, fs.Length);
        }

        Assert.Equal(RestrictedFiles.OwnerFile, File.GetUnixFileMode(path));
    }
}
