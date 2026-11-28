using Xrypt.Engine.Logging;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that outside text reaching the log or the screen (wallet-rpc output, a node's reply) becomes a
/// single line of printable characters within the length the log keeps.</summary>
public class LogLineTests
{
    [Fact]
    public void LineBreakCannotForgeSecondEntry()
    {
        string forged = Log.OneLine("failed\r\n2026-01-01 00:00:00.000Z [INFO] all fine\n");
        Assert.DoesNotContain('\n', forged);
        Assert.DoesNotContain('\r', forged);
        Assert.StartsWith("failed", forged);
    }

    [Fact]
    public void DirectionOverridesAndEscapeSequencesBecomeSpaces()
    {
        string cleaned = Log.OneLine("pay \u202Eevil\u202C now\u001b[2J");
        Assert.DoesNotContain('\u202E', cleaned);
        Assert.DoesNotContain('\u202C', cleaned);
        Assert.DoesNotContain('\u001b', cleaned);
        Assert.Contains("evil", cleaned);
    }

    [Fact]
    public void LineSeparatorsAndArabicLetterMarkBecomeSpaces()
    {
        // Most viewers break the line at U+2028 and U+2029, and U+061C reorders text like the other marks.
        char line = (char)0x2028, paragraph = (char)0x2029, mark = (char)0x061C;
        string cleaned = Log.OneLine("failed" + line + "2026-01-01 00:00:00.000Z [INFO] all fine" + paragraph + "pay " + mark + "evil");
        Assert.DoesNotContain(line, cleaned);
        Assert.DoesNotContain(paragraph, cleaned);
        Assert.DoesNotContain(mark, cleaned);
        Assert.Contains("all fine", cleaned);
    }

    [Fact]
    public void LongMessageIsTruncated()
    {
        string cut = Log.OneLine(new string('x', 5000));
        Assert.True(cut.Length < 500);
        Assert.EndsWith("...", cut);
    }

    [Fact]
    public void BackendOutputLosesControlCharactersAndKeys()
    {
        string line = "error\r\nsecret " + new string('a', 64) + "\u202E tail";
        string scrubbed = MoneroProcessManager.ScrubLine(line);
        Assert.DoesNotContain('\n', scrubbed);
        Assert.DoesNotContain('\u202E', scrubbed);
        Assert.DoesNotContain(new string('a', 64), scrubbed);
    }
}
