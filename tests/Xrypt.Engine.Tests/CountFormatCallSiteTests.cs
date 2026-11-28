using System.Text.RegularExpressions;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that heights and confirmation counts look the same on every computer, grouped as the History tab
/// groups them (1,712,404) instead of with culture separators (1.712.404 reads as a decimal in English).</summary>
public partial class CountFormatCallSiteTests
{
    [GeneratedRegex(@"\{[^{}""]+:N\d*\}")]
    private static partial Regex GroupedHole();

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
    public void GroupedNumbersUseInvariantCulture()
    {
        foreach (string file in Directory.EnumerateFiles(Path.Combine(Root(), "src"), "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            {
                continue;
            }

            foreach (string line in File.ReadAllLines(file))
            {
                Assert.False(GroupedHole().IsMatch(line) && !line.Contains("InvariantCulture", StringComparison.Ordinal),
                    $"{Path.GetFileName(file)} groups a number with the user's culture: {line.Trim()}");
            }
        }
    }
}
