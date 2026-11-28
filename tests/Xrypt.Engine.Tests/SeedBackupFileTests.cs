using System.Text.RegularExpressions;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that real and decoy seed backups share one naming scheme.</summary>
public class SeedBackupFileTests
{
    [Fact]
    public void SuggestedNameOmitsDecoyDuressAndReal()
    {
        for (int i = 0; i < 100; i++)
        {
            string name = SeedBackupFile.SuggestedName(DateTime.Now);
            Assert.DoesNotContain("decoy", name, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("duress", name, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("real", name, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void SuggestedNameMatchesNeutralPattern()
    {
        string name = SeedBackupFile.SuggestedName(new DateTime(2030, 3, 14, 12, 0, 0, DateTimeKind.Local));
        Assert.Matches(new Regex("^wallet-backup-20300314-[0-9]{6}\\.txt$"), name);
    }

    [Fact]
    public void SameDayBackupsUsuallyGetDistinctNames()
    {
        var day = new DateTime(2030, 3, 14, 12, 0, 0, DateTimeKind.Local);
        var names = new HashSet<string>(Enumerable.Range(0, 20).Select(_ => SeedBackupFile.SuggestedName(day)));
        Assert.True(names.Count > 1);
    }
}
