using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Guards the comparison of the SDK's own apphost pack with the pinned package (S6-01): it compares the two
/// host stubs a publish takes, singlefilehost and apphost, and not every file of the pack: the other files never reach
/// a published program, and the macOS SDK's libnethost.dylib differs from the NuGet copy.</summary>
public sealed class S601HostStubTests
{
    private static string Script()
    {
        for (string? dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            if (File.Exists(Path.Combine(dir, "Xrypt.sln")))
            {
                return File.ReadAllText(Path.Combine(dir, "tools", "runtime-packs.sh")).Replace("\r\n", "\n", StringComparison.Ordinal);
            }
        }

        throw new InvalidOperationException("The repository root (Xrypt.sln) was not found above the test folder.");
    }

    [Fact]
    public void TheSdkComparisonNamesTheTwoHostStubs()
    {
        string script = Script();
        int start = script.IndexOf("sdk_hosts_match() {", StringComparison.Ordinal);
        Assert.True(start >= 0, "no sdk_hosts_match in tools/runtime-packs.sh");
        int end = script.IndexOf("\n}\n", start, StringComparison.Ordinal);
        string body = script[start..end];

        Assert.Contains("for name in \"singlefilehost$ext\" \"apphost$ext\"; do", body, StringComparison.Ordinal);
        Assert.Contains("win-*) ext=\".exe\"", body, StringComparison.Ordinal);
        Assert.DoesNotContain("\"$native\"/*", body, StringComparison.Ordinal); // not every file of the pack

        // A stub missing from the SDK's pack or from the pinned package fails rather than being skipped.
        Assert.Contains("has no $name, so it could not be compared", body, StringComparison.Ordinal);
        Assert.Contains("package has no $name", body, StringComparison.Ordinal);
    }
}
