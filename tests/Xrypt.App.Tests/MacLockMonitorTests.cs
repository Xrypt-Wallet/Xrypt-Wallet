using Xunit;

namespace Xrypt.App.Tests;

/// <summary>The macOS lock watch against the real notification centers. It runs on macOS only (the macOS job of CI and a Mac);
/// elsewhere the run lists it as skipped, because the Objective-C runtime is not there.</summary>
public sealed class MacLockMonitorTests
{
    [MacFact]
    public void ScreenIsLockedAndWillSleepEachLockTheWallet()
    {
        // The run loop of a test thread is not the main one, so the test runs on a thread of its own and pumps that
        // thread's run loop, which is where a distributed notification posted to this process comes back. (In the program
        // the observers are added on the main thread, and the main run loop delivers.)
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                int locks = 0, sleeps = 0;
                bool lockedBeforeSleepReturned = false;
                MacInstall installed = MacLockMonitor.Install(() => Interlocked.Increment(ref locks), () =>
                {
                    Thread.Sleep(200); // the work before sleep: the notification is not answered until it returns
                    Interlocked.Increment(ref sleeps);
                    lockedBeforeSleepReturned = true;
                }, requireMainThread: false);
                Assert.True(installed.Session, "the screen-locked observer was not added");
                Assert.True(installed.Sleep, "the will-sleep observer was not added");
                Assert.Null(MacLockMonitor.Describe(installed.Session, installed.Sleep));

                // com.apple.screenIsLocked, as loginwindow posts it.
                MacLockMonitor.PostScreenLocked();
                Assert.True(Wait.Until(() =>
                {
                    MacLockMonitor.PumpRunLoop(0.05);
                    return Volatile.Read(ref locks) >= 1;
                }, seconds: 10), "com.apple.screenIsLocked did not lock");

                // NSWorkspaceWillSleepNotification: the center runs the handler before the post returns, which is the
                // order the system relies on to wait for it.
                MacLockMonitor.PostWillSleep();
                Assert.True(lockedBeforeSleepReturned, "the sleep handler had not finished when the notification was answered");
                Assert.Equal(1, Volatile.Read(ref sleeps));
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(60)), "the macOS lock test did not finish");
        if (failure is not null)
        {
            throw new Xunit.Sdk.XunitException("macOS lock test failed: " + failure);
        }
    }

    [Fact]
    public void TheMessagesNameWhatDoesNotWorkAndStayPlain()
    {
        Assert.Null(MacLockMonitor.Describe(true, true));
        string?[] messages = [MacLockMonitor.Describe(false, true), MacLockMonitor.Describe(true, false), MacLockMonitor.Describe(false, false)];
        Assert.Equal(3, messages.Distinct().Count());
        foreach (string? message in messages)
        {
            Assert.NotNull(message);
            Assert.DoesNotContain('\u2014', message);
            Assert.Contains("idle lock still works", message, StringComparison.Ordinal);
        }

        Assert.Contains("when the session locks, so", messages[0], StringComparison.Ordinal);
        Assert.Contains("when the computer sleeps, so", messages[1], StringComparison.Ordinal);
    }
}
