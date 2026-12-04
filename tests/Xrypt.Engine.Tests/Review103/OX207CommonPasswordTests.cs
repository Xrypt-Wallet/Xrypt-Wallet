using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>OX2-07: list entries are matched after the digits and symbols at either end are trimmed, so each entry
/// must be stored trimmed. "trustno1" could never match before.</summary>
public class OX207CommonPasswordTests
{
    [Theory]
    [InlineData("trustno1")]
    [InlineData("trustno1!")]
    [InlineData("TrustNo1")]
    [InlineData("p@ssword")]
    [InlineData("1qaz2wsx")]
    [InlineData("zaq12wsx")]
    public void CommonPasswordsAreRefused(string password)
    {
        (StrengthLevel level, double bits) = PasswordStrength.Evaluate(password);
        Assert.True(level < PasswordStrength.MinimumAccepted, $"{password}: {level} ({bits:F1} bits)");
    }

    [Fact]
    public void EveryListEntryCanMatch()
    {
        var list = (HashSet<string>)typeof(PasswordStrength)
            .GetField("CommonPasswords", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!
            .GetValue(null)!;
        foreach (string entry in list)
        {
            Assert.Equal(entry, entry.Trim("0123456789!@#$%^&*.?_-+ ".ToCharArray()));
        }
    }
}
