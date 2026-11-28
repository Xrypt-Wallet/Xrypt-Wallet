using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that outside text is cleaned for display so that nothing in it changes how the surrounding text reads.</summary>
public class ForeignTextTests
{
    /// <summary>Builds one character from a code point (a lone surrogate included), which keeps invisible characters out of this file.</summary>
    internal static string Ch(int codePoint) =>
        codePoint is >= 0xD800 and <= 0xDFFF ? ((char)codePoint).ToString() : char.ConvertFromUtf32(codePoint);

    [Fact]
    public void CleanKeepsPlainText()
    {
        string plain = "Rent & utilities, July (Caf" + Ch(0xE9) + ", " + Ch(0x6771) + Ch(0x4EAC) + ", " + Ch(0x1F600) + ")";
        Assert.False(ForeignText.HasHiddenCharacters(plain));
        Assert.Equal(plain, ForeignText.Clean(plain, 100));
        Assert.Equal("Rent & utilities, July", ForeignText.Clean("  Rent &   utilities,\tJuly \r\n", 100));
        Assert.Equal(string.Empty, ForeignText.Clean(null, 10));
    }

    [Theory]
    [InlineData(0x0007)]  // a control character
    [InlineData(0x0085)]  // next line
    [InlineData(0x202E)]  // right-to-left override
    [InlineData(0x2067)]  // right-to-left isolate
    [InlineData(0x200B)]  // zero-width space
    [InlineData(0xFEFF)]  // byte order mark
    [InlineData(0x2028)]  // line separator
    [InlineData(0x2029)]  // paragraph separator
    [InlineData(0xE000)]  // private use
    [InlineData(0xE0041)] // a tag character, outside the BMP
    [InlineData(0xD800)]  // a lone high surrogate
    [InlineData(0xDC00)]  // a lone low surrogate
    public void HiddenCharactersAreDetectedAndRemoved(int codePoint)
    {
        string hidden = Ch(codePoint);
        Assert.True(ForeignText.HasHiddenCharacters("a" + hidden + "b"));
        Assert.DoesNotContain(hidden, ForeignText.Clean("a" + hidden + "b", 100), StringComparison.Ordinal);
    }

    [Fact]
    public void CleanTurnsSeparatorsIntoSpaces()
    {
        Assert.Equal("Pay Alice", ForeignText.Clean("Pay" + Ch(0x2028) + "Alice", 100));
        Assert.Equal("Pay ecilA", ForeignText.Clean("Pay " + Ch(0x202E) + "ecilA", 100));
    }

    [Fact]
    public void CleanKeepsSurrogatePairsWhole()
    {
        string smile = Ch(0x1F600);
        Assert.Equal(smile + smile + "...", ForeignText.Clean(string.Concat(Enumerable.Repeat(smile, 10)), 8));
        Assert.Equal("abcd...", ForeignText.Clean("abcdefghij", 7));
        Assert.Throws<ArgumentOutOfRangeException>(() => ForeignText.Clean("x", 3));
    }
}
