using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

/// <summary>Covers the integrity check reading a program file in full on every pass, since equal size and time do not mean equal bytes.</summary>
public sealed class FingerprintPassTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-fpp-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    [Fact]
    public void SameSizeAndTimeReplacementIsSeenNextPass()
    {
        string path = Path.Combine(_dir, "app.exe");
        File.WriteAllText(path, "Xrypt build 1");
        DateTime stamp = File.GetLastWriteTimeUtc(path);
        string atStart = BinaryIdentity.Sha256(path)!;
        Assert.Equal(FingerprintMatch.Same, BinaryIdentity.Compare(atStart, new FingerprintPass().Hash(path)));

        File.WriteAllText(path, "Xrypt build X"); // equal length
        File.SetLastWriteTimeUtc(path, stamp);          // equal timestamp
        Assert.Equal(FingerprintMatch.Different, BinaryIdentity.Compare(atStart, new FingerprintPass().Hash(path)));
    }

    [Fact]
    public void AFileIsReadOnceInAPass()
    {
        string path = Path.Combine(_dir, "app.exe");
        File.WriteAllText(path, "one");
        var pass = new FingerprintPass();
        string? first = pass.Hash(path);
        File.WriteAllText(path, "two");
        Assert.Equal(first, pass.Hash(path));
        Assert.NotEqual(first, new FingerprintPass().Hash(path));
        Assert.Null(pass.Hash(Path.Combine(_dir, "missing.exe")));
    }
}
