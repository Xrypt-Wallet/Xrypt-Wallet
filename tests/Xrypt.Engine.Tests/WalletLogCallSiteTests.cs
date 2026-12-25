using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that log calls record exception types and never exception messages, because what a node or the
/// backend reports can differ between the two profiles of a vault.</summary>
public class WalletLogCallSiteTests
{
    private static string Root()
    {
        for (string? dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            if (File.Exists(Path.Combine(dir, "Xrypt.sln")))
            {
                return dir;
            }
        }

        throw new InvalidOperationException("The repository root (Xrypt.sln) was not found above the test folder.");
    }

    [Fact]
    public void WalletScreensLogTypesOnly()
    {
        foreach (string file in Directory.EnumerateFiles(Path.Combine(Root(), "src", "Xrypt.App", "ViewModels"), "WalletViewModel*.cs"))
        {
            foreach (string line in File.ReadAllLines(file))
            {
                Assert.False(line.Contains("Log.", StringComparison.Ordinal) && line.Contains(".Message", StringComparison.Ordinal),
                    $"{Path.GetFileName(file)} logs a message: {line.Trim()}");
            }
        }
    }

    [Fact]
    public void WindowsChildJobWarnsOncePerRun()
    {
        // It runs for every backend, and a warning for each would count the wallets of the open profile in a log both
        // profiles share. The class works on Windows only, so its source is checked.
        string source = File.ReadAllText(Path.Combine(Root(), "src", "Xrypt.Engine", "Rpc", "WindowsChildJob.cs"));
        Assert.Contains("Log.WarnOnce(", source, StringComparison.Ordinal);
        Assert.DoesNotContain("Log.Warn(", source, StringComparison.Ordinal);
    }

    [Fact]
    public void NoSourceFileLogsAnExceptionMessage()
    {
        // Tor and installer messages repeat what a download or another program printed, and both profiles share the log.
        foreach (string file in Directory.EnumerateFiles(Path.Combine(Root(), "src"), "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            {
                continue;
            }

            foreach (string line in File.ReadAllLines(file))
            {
                Assert.False(line.Contains("Log.", StringComparison.Ordinal) && line.Contains(".Message", StringComparison.Ordinal),
                    $"{Path.GetFileName(file)} logs a message: {line.Trim()}");
            }
        }
    }
}
