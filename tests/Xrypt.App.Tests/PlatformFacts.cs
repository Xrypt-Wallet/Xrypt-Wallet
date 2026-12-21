using System.Diagnostics;
using Xunit;

namespace Xrypt.App.Tests;

/// <summary>A test that runs on Linux with <c>dbus-daemon</c> installed, and says why it did not run otherwise. Neither
/// xUnit 2 nor the reflection runner skips from inside a test, so the decision is made when the test is found. Where
/// the environment variable <c>XRYPT_REQUIRE_DBUS</c> is 1 (the Linux CI job sets it), a missing <c>dbus-daemon</c> is a
/// failure instead of a skip, so the test cannot go quiet there.</summary>
[AttributeUsage(AttributeTargets.Method)]
internal sealed class LinuxDBusFactAttribute : FactAttribute
{
    public LinuxDBusFactAttribute()
    {
        if (!OperatingSystem.IsLinux())
        {
            Skip = "Runs on Linux only (it starts a private dbus-daemon).";
        }
        else if (FindDaemon() is null && Environment.GetEnvironmentVariable("XRYPT_REQUIRE_DBUS") != "1")
        {
            Skip = "dbus-daemon is not installed here, so the Linux lock test did not run (sudo apt-get install dbus-daemon).";
        }
    }

    /// <summary>Returns the path of <c>dbus-daemon</c>, or null when it is not installed.</summary>
    public static string? FindDaemon()
    {
        foreach (string dir in (Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(':', StringSplitOptions.RemoveEmptyEntries).Concat(["/usr/bin", "/bin"]))
        {
            string candidate = Path.Combine(dir, "dbus-daemon");
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return null;
    }
}

/// <summary>A test that runs on macOS only (it talks to the Objective-C runtime and the notification centers). It runs in
/// the macOS job of CI and on a Mac; everywhere else the run lists it as skipped.</summary>
[AttributeUsage(AttributeTargets.Method)]
internal sealed class MacFactAttribute : FactAttribute
{
    public MacFactAttribute()
    {
        if (!OperatingSystem.IsMacOS())
        {
            Skip = "Runs on macOS only (it posts the real notifications).";
        }
    }
}

/// <summary>A test that starts Linux processes and lets the program read them through /proc.</summary>
[AttributeUsage(AttributeTargets.Method)]
internal sealed class LinuxFactAttribute : FactAttribute
{
    public LinuxFactAttribute()
    {
        if (!OperatingSystem.IsLinux())
        {
            Skip = "Runs on Linux only (it starts processes and reads them through /proc).";
        }
    }
}

/// <summary>A Linux test about what one program of a user may do to another. Root may do everything, so as root it would
/// prove nothing and is skipped. Where <c>XRYPT_REQUIRE_NORMAL_USER</c> is 1, running as root is a failure
/// instead.</summary>
[AttributeUsage(AttributeTargets.Method)]
internal sealed class LinuxUserFactAttribute : FactAttribute
{
    public LinuxUserFactAttribute()
    {
        if (!OperatingSystem.IsLinux())
        {
            Skip = "Runs on Linux only (it starts processes and reads them through /proc).";
        }
        else if (Environment.IsPrivilegedProcess && Environment.GetEnvironmentVariable("XRYPT_REQUIRE_NORMAL_USER") != "1")
        {
            Skip = "Runs as a normal user only: root reads every process, so nothing would be tested.";
        }
    }
}

/// <summary>Small waiting helpers for tests that watch something asynchronous. A test that talks to a real bus uses
/// <see cref="UntilAsync"/>: blocking the test thread starves the bus library, whose read loop continues on the context of
/// the test.</summary>
internal static class Wait
{
    /// <summary>Returns true once <paramref name="condition"/> holds, false after <paramref name="seconds"/>, without blocking the
    /// thread of the caller.</summary>
    public static async Task<bool> UntilAsync(Func<bool> condition, double seconds = 10)
    {
        var watch = Stopwatch.StartNew();
        while (!condition())
        {
            if (watch.Elapsed.TotalSeconds > seconds)
            {
                return false;
            }

            await Task.Delay(10);
        }

        return true;
    }

    /// <summary>Returns true once <paramref name="condition"/> holds, false after <paramref name="seconds"/>.</summary>
    public static bool Until(Func<bool> condition, double seconds = 10)
    {
        var watch = Stopwatch.StartNew();
        while (!condition())
        {
            if (watch.Elapsed.TotalSeconds > seconds)
            {
                return false;
            }

            Thread.Sleep(10);
        }

        return true;
    }
}
