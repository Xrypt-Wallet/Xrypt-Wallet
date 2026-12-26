using Avalonia.Threading;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>Text about the wait that follows wrong passwords typed inside an open profile. The lock screen and the
/// Settings gate show none of it, since there a wait only disables the field. No text reveals which profile a
/// password belongs to or that several exist.</summary>
public static class WrongPasswords
{
    public const string TooMany = "Too many wrong passwords in a row.";

    public static string TryAgainIn(TimeSpan wait) => "You can try again in " + Duration(wait) + ".";

    /// <summary>Formats whole seconds, rounded up: "40 s", "4 min 20 s", "15 min", "1 h".</summary>
    internal static string Duration(TimeSpan wait)
    {
        long seconds = Math.Max(1, (long)Math.Ceiling(wait.TotalSeconds));
        if (seconds < 60)
        {
            return $"{seconds} s";
        }

        long hours = seconds / 3600;
        long minutes = seconds % 3600 / 60;
        long rest = seconds % 60;
        if (hours > 0)
        {
            return minutes > 0 ? $"{hours} h {minutes} min" : $"{hours} h";
        }

        return rest > 0 ? $"{minutes} min {rest} s" : $"{minutes} min";
    }

    /// <summary>Returns the message for a refused password on a screen without a countdown: <paramref name="wrong"/>,
    /// followed by the wait when one applies. A password refused unchecked during a wait gets the wait alone.</summary>
    public static string Refusal(string wrong, PasswordCheck check) => check.Verdict == CheckVerdict.Waiting
        ? TooMany + " " + TryAgainIn(check.Wait)
        : check.Wait > TimeSpan.Zero ? wrong + " " + TryAgainIn(check.Wait) : wrong;

    /// <summary>Runs a password check inside an open profile. Returns null when the password is right, and otherwise what to
    /// say. A check that did not take place (the system refused the memory it needs, or the vault locked meanwhile) is a message
    /// as well: thrown out of a command it would end the program.</summary>
    internal static async Task<string?> ProblemAsync(Func<Task<PasswordCheck>> check)
    {
        try
        {
            PasswordCheck result = await check();
            return result.IsRight ? null : Refusal("Wrong password.", result);
        }
        catch (Exception ex)
        {
            Log.Error("Checking a password failed", ex);
            return "The password could not be checked: " + (ex switch
            {
                OutOfMemoryException => "there is not enough free memory. Close other programs and try again.",
                ObjectDisposedException => "the vault locked.",
                _ => ex.Message,
            });
        }
    }

    /// <summary>Returns the message for a refused password checked against the count the lock screen and the Settings
    /// gate share (Settings opened from the lock screen): <paramref name="wrong"/>, or <see cref="TooMany"/> during a
    /// wait, never the wait itself, which would show whoever passed the gate how many wrong passwords were typed
    /// recently and which slowdown is set.</summary>
    public static string SharedCountRefusal(string wrong, PasswordCheck check) =>
        check.Verdict == CheckVerdict.Waiting ? TooMany : wrong;
}

/// <summary>Tracks whether a password screen is in a wait after wrong passwords, refreshed every second while it is,
/// so the field is enabled again when the wait ends. The wait itself is never displayed.</summary>
internal sealed class WaitCountdown
{
    private readonly AttemptLimiter _guard;
    private readonly Action<bool> _show;
    private DispatcherTimer? _timer;
    private bool _left;

    public WaitCountdown(AttemptLimiter guard, Action<bool> show)
    {
        _guard = guard;
        _show = show;
    }

    /// <summary>Gets whether a wait is in progress, refreshed while it lasts.</summary>
    public void Refresh()
    {
        TimeSpan wait = _guard.WaitRemaining();
        _show(wait > TimeSpan.Zero);
        if (wait <= TimeSpan.Zero)
        {
            Stop();
            return;
        }

        if (_timer is null && !_left && Dispatcher.UIThread.CheckAccess())
        {
            _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _timer.Tick += (_, _) => Refresh();
            _timer.Start();
        }
    }

    public void Stop()
    {
        _timer?.Stop();
        _timer = null;
    }

    /// <summary>Stops the timer for good because the screen was left, even if a check is still
    /// finishing.</summary>
    public void Leave()
    {
        _left = true;
        Stop();
    }
}
