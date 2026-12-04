using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Covers how a path a browser connection leads to is shown in a warning (S4-10): a hidden character is
/// marked rather than removed, and a long path keeps its end.</summary>
public sealed class S410ShowPathTests
{
    [Fact]
    public void AHiddenCharacterIsMarkedNotRemoved()
    {
        const string Real = "/home/u/Xrypt/Xrypt";
        string lookalike = "/home/u/Xrypt/Xr\u200Bypt";

        Assert.Equal(Real, ForeignText.Clean(lookalike, 120)); // what the warning showed before
        Assert.NotEqual(ForeignText.ShowPath(Real, 120), ForeignText.ShowPath(lookalike, 120));
        Assert.Equal("/home/u/Xrypt/Xr[U+200B]ypt", ForeignText.ShowPath(lookalike, 120));
        Assert.Equal(Real, ForeignText.ShowPath(Real, 120));
        Assert.Equal("/a[U+000A]b[U+202E]c d", ForeignText.ShowPath("/a\nb\u202Ec d", 120));
        Assert.Equal("a[U+D800]b", ForeignText.ShowPath("a\uD800b", 120));
    }

    [Fact]
    public void ALongPathIsCutInTheMiddleSoTheFileNameStays()
    {
        string path = "/home/u/Xrypt/" + string.Concat(Enumerable.Repeat("./", 80)) + "evil/stand-in";
        string shown = ForeignText.ShowPath(path, 120);

        Assert.True(shown.Length <= 120, shown);
        Assert.StartsWith("/home/u/Xrypt/", shown, StringComparison.Ordinal);
        Assert.EndsWith("evil/stand-in", shown, StringComparison.Ordinal);
        Assert.Contains("...", shown, StringComparison.Ordinal);
        Assert.DoesNotContain("evil", ForeignText.Clean(path, 120), StringComparison.Ordinal); // the old cut lost it

        // A surrogate pair at either cut stays whole.
        string emoji = string.Concat(Enumerable.Repeat("\U0001F600", 100));
        string cut = ForeignText.ShowPath(emoji, 21);
        Assert.False(ForeignText.HasHiddenCharacters(cut));
    }
}
