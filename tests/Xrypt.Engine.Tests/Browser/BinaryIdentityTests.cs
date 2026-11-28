using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

/// <summary>Covers the integrity check comparison of a connection's program with the running app, byte for byte.</summary>
public sealed class BinaryIdentityTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-fp-").FullName;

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

    [Fact]
    public void ACopyMatchesAndAChangedFileDoesNot()
    {
        string app = BinaryIdentity.Sha256(Write("a.exe", "Xrypt build 1"))!;
        Assert.Equal(64, app.Length);
        Assert.Equal(FingerprintMatch.Same, BinaryIdentity.Compare(app, BinaryIdentity.Sha256(Write("copy.exe", "Xrypt build 1"))));
        Assert.Equal(FingerprintMatch.Different, BinaryIdentity.Compare(app, BinaryIdentity.Sha256(Write("other.exe", "something else"))));
    }

    [Fact]
    public void AFileReplacedAtTheSamePathIsNoticed()
    {
        string path = Write("x.exe", "the app as started");
        string? atStart = BinaryIdentity.Sha256(path);
        File.WriteAllText(path, "a stand-in");
        Assert.Equal(FingerprintMatch.Different, BinaryIdentity.Compare(atStart, BinaryIdentity.Sha256(path)));
    }

    [Fact]
    public void UnreadableFileIsUnknownNotAFailure()
    {
        Assert.Null(BinaryIdentity.Sha256(Path.Combine(_dir, "missing.exe")));
        Assert.Null(BinaryIdentity.Sha256("relative.exe"));
        Assert.Null(BinaryIdentity.Sha256(null));
        Assert.Null(BinaryIdentity.Sha256(Write("empty.exe", "")));
        Assert.Null(BinaryIdentity.Sha256(_dir));
        Assert.Null(BinaryIdentity.Sha256(@"\\server\share\x.exe"));
        Assert.Null(BinaryIdentity.Sha256("//server/share/x.exe"));
        Assert.Null(BinaryIdentity.Sha256(@"/\server\share\x.exe"));
        Assert.Equal(FingerprintMatch.Unknown, BinaryIdentity.Compare(null, "ab"));
        Assert.Equal(FingerprintMatch.Unknown, BinaryIdentity.Compare("ab", null));
    }

    [Fact]
    public void DevicePrefixedDrivePathIsReadAndShareIsNot()
    {
        string path = Write("dev.exe", "bytes");
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal(BinaryIdentity.Sha256(path), BinaryIdentity.Sha256(@"\\?\" + path));
            Assert.Null(BinaryIdentity.Sha256(@"\\?\UNC\server\share\x.exe"));
            Assert.Null(BinaryIdentity.Sha256(@"\\.\" + path));
        }
        else
        {
            Assert.NotNull(BinaryIdentity.Sha256(path));
            Assert.Null(BinaryIdentity.Sha256("/" + path)); // a leading "//" starts a network path on Unix
        }
    }

    [Fact]
    public void SymlinkedTargetIsRefusedBySha256()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // file symlinks require elevation on Windows
        }

        string real = Write("real", "binary");
        string link = Path.Combine(_dir, "link");
        File.CreateSymbolicLink(link, real);
        Assert.Null(BinaryIdentity.Sha256(link));
    }
}
