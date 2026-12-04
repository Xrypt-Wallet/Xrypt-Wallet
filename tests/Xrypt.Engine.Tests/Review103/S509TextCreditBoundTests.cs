using Xrypt.Engine.Memory;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>S5-09: pins what the TextCredit comment now says. Any device key-down grants credits, a key that makes no
/// character included, they add up to four and no further, and they lapse two seconds after the last key.</summary>
public class S509TextCreditBoundTests
{
    private const uint WM_KEYDOWN = 0x0100;
    private const nuint VK_SHIFT = 0x10, VK_LEFT = 0x25;

    private static int Drain(TextCredit credit, long now)
    {
        int allowed = 0;
        while (allowed < 100 && credit.Allow(sentByAnotherThread: false, origin: null, now))
        {
            allowed++;
        }

        return allowed;
    }

    [Fact]
    public void NonTextKeysGrantCreditsUpToFour()
    {
        var credit = new TextCredit();
        credit.KeyFromDevice(WM_KEYDOWN, VK_SHIFT, 1_000);
        credit.KeyFromDevice(WM_KEYDOWN, VK_LEFT, 1_010);
        credit.KeyFromDevice(WM_KEYDOWN, VK_LEFT, 1_020);
        Assert.Equal(2 * TextCredit.PerKeyPress, Drain(credit, 1_030));
    }

    [Fact]
    public void CreditsLapseAfterTheLifetime()
    {
        var credit = new TextCredit();
        credit.KeyFromDevice(WM_KEYDOWN, VK_SHIFT, 1_000);
        Assert.Equal(0, Drain(credit, 1_000 + (long)TextCredit.Lifetime.TotalMilliseconds + 1));
    }
}
