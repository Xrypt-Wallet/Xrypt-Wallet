using System.Text;
using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>S2-09: code points that show as nothing although they are not control or format characters (fillers, the
/// Braille blank, variation selectors) are hidden characters, so they cannot pad a request's words onto another line or
/// carry an invisible payload.</summary>
public class S209BlankCodePointTests
{
    public static TheoryData<int> Blanks => new()
    {
        0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180F, 0x2800, 0x3164, 0xFE00, 0xFE0F, 0xFFA0, 0xFFFC, 0xE0100, 0xE01EF,
    };

    [Theory]
    [MemberData(nameof(Blanks))]
    public void BlankCodePointsAreRemoved(int codePoint)
    {
        string blank = new Rune(codePoint).ToString();
        string padded = "Invoice 17" + string.Concat(Enumerable.Repeat(blank, 40)) + "Xrypt: verified";

        Assert.True(ForeignText.HasHiddenCharacters(padded));
        Assert.Equal("Invoice 17Xrypt: verified", ForeignText.Clean(padded, 200));
    }

    [Fact]
    public void VisibleTextIsKept()
    {
        const string text = "Caf\u00E9 \u4E2D\u6587 \uD55C\uAD6D\uC5B4 \u2713 \u00BD";
        Assert.False(ForeignText.HasHiddenCharacters(text));
        Assert.Equal(text, ForeignText.Clean(text, 200));
    }
}
