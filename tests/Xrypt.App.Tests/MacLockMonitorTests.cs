using Xunit;

namespace Xrypt.App.Tests;

/// <summary>The macOS lock watch against the real notification centers. It runs on macOS only (the macOS job of CI and a Mac);
/// elsewhere the run lists it as skipped, because the Objective-C runtime is not there.</summary>
public sealed class MacLockMonitorTests
{
    /// <summary>Both observers are added through the Objective-C runtime, and NSWorkspaceWillSleepNotification runs the sleep
    /// handler to its end before the post returns, the order the system relies on. com.apple.screenIsLocked is checked as
    /// added only: loginwindow posts it to the session, and a CI runner does not deliver back a distributed notification
    /// the process posts itself (seen in the 1.0.8 release dry run), so a delivery test there says nothing about the program.</summary>
    [MacFact]
    public void TheObserversAreAddedAndWillSleepLocksBeforeItReturns()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                int sleeps = 0;
                bool lockedBeforeSleepReturned = false;
                MacInstall installed = MacLockMonitor.Install(() => { }, () =>
                {
                    Thread.Sleep(200); // the work before sleep: the notification is not answered until it returns
                    Interlocked.Increment(ref sleeps);
                    lockedBeforeSleepReturned = true;
                }, requireMainThread: false);
                Assert.True(installed.Session, "the screen-locked observer was not added");
                Assert.True(installed.Sleep, "the will-sleep observer was not added");
                Assert.Null(MacLockMonitor.Describe(installed.Session, installed.Sleep));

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
