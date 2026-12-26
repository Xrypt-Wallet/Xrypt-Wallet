using Xrypt.Engine.Memory;
using Xunit;

namespace Xrypt.App.Tests;

/// <summary>What the window filter of Enhanced Security on Windows does with a message once its source is known. The
/// messages themselves need Windows.</summary>
public sealed class EnhancedInputFilterTests
{
    private const uint WM_MOUSEMOVE = 0x0200, WM_NCPOINTERUPDATE = 0x0241, WM_NCPOINTERDOWN = 0x0242, WM_NCPOINTERUP = 0x0243,
        WM_POINTERUPDATE = 0x0245, WM_POINTERDOWN = 0x0246, WM_POINTERENTER = 0x0249, WM_POINTERLEAVE = 0x024A;

    /// <summary>One test, because the filter remembers whether anything came from a device yet.</summary>
    [Fact]
    public void APenThatAnotherProgramMovesNeverReachesTheWindowAndARealOneAlwaysDoes()
    {
        int asked = 0;
        void Asked() => asked++;
        EnhancedSecurity.InputIgnoredRepeatedly += Asked;
        try
        {
            foreach (uint update in (uint[])[WM_POINTERUPDATE, WM_NCPOINTERUPDATE])
            {
                Assert.True(EnhancedSecurity.IsActivitySignal(update)); // or the filter would not look at it
                Assert.True(EnhancedSecurity.Drops(update, 0, sent: false, InputTrust.OriginInjected));
                Assert.True(EnhancedSecurity.Drops(update, 0, sent: false, InputTrust.OriginUnavailable));
                Assert.True(EnhancedSecurity.Drops(update, 0, sent: true, InputTrust.OriginHardware));
                Assert.True(EnhancedSecurity.Drops(update, 0, sent: false, origin: null));
            }

            Assert.Equal(0, asked); // moves are no presses that the user misses

            Assert.True(EnhancedSecurity.Drops(WM_NCPOINTERDOWN, 0, sent: false, InputTrust.OriginInjected));
            Assert.True(EnhancedSecurity.Drops(WM_NCPOINTERUP, 0, sent: false, InputTrust.OriginInjected));
            Assert.True(EnhancedSecurity.Drops(WM_POINTERDOWN, 0, sent: false, InputTrust.OriginInjected));
            Assert.Equal(1, asked);
        }
        finally
        {
            EnhancedSecurity.InputIgnoredRepeatedly -= Asked;
        }

        foreach (uint message in (uint[])[WM_POINTERENTER, WM_POINTERUPDATE, WM_POINTERDOWN, WM_POINTERLEAVE, WM_NCPOINTERUPDATE, WM_NCPOINTERDOWN, WM_NCPOINTERUP, WM_MOUSEMOVE])
        {
            Assert.False(EnhancedSecurity.Drops(message, 0, sent: false, InputTrust.OriginHardware), $"0x{message:x}");
            Assert.False(EnhancedSecurity.Drops(message, 0, sent: false, InputTrust.OriginSystem), $"0x{message:x}");
        }

        // A move that can carry no press passes whatever its source.
        Assert.False(EnhancedSecurity.Drops(WM_MOUSEMOVE, 0, sent: false, InputTrust.OriginInjected));
        Assert.False(EnhancedSecurity.Drops(WM_POINTERLEAVE, 0, sent: false, InputTrust.OriginInjected));
    }
}
