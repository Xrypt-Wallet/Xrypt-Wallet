using Avalonia.Input.Platform;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Money;

namespace Xrypt.App;

/// <summary>Copies wallet data (an address, a key, a transaction ID) the single way the app does it, both for
/// the Copy buttons and for an address handed to a browser. The copy is kept out of clipboard history and the
/// cloud clipboard (<see cref="GuardedClipboard"/>), cleared after <see cref="ClearDelay"/> if it is still
/// what the app placed there, and, for an address, watched for a few seconds in case it is swapped.</summary>
internal static class AddressClipboard
{
    // Identifies the latest copy; a timed clear runs only if no newer copy was made since.
    private static int _sequence;

    /// <summary>How long copied wallet data stays on the clipboard.</summary>
    public static readonly TimeSpan ClearDelay = TimeSpan.FromSeconds(30);

    /// <summary>How long the clipboard is watched for a swap after an address is copied. Swapping malware
    /// reacts to the clipboard change at once, while a person copying another address is slower.</summary>
    internal static readonly TimeSpan SwapWatchTime = TimeSpan.FromSeconds(4);

    /// <summary>Places <paramref name="text"/> on the clipboard and returns while the swap watch and the timed clear
    /// continue. The caller captures <paramref name="shell"/> now, because a lock in the next seconds removes the view
    /// from the window but not the shell warning. <paramref name="swapped"/> runs just before the warning when a swap
    /// is detected, so the caller can withdraw its copy message. Throws when the clipboard cannot be written.</summary>
    public static async Task CopyAsync(IClipboard clipboard, string text, MainWindowViewModel? shell, Action? swapped = null)
    {
        byte[] copied = await GuardedClipboard.SetAsync(clipboard, text);

        // Timed clear, so wallet data is not still there for a paste days later. It clears only
        // when no newer copy was made in the app and the clipboard still holds exactly this text,
        // so something copied elsewhere is never removed. It uses the clipboard captured at copy
        // time, because after a lock the view is detached and looking up TopLevel again would
        // return null and skip the clear. The window and its clipboard outlive this object.
        int seq = Interlocked.Increment(ref _sequence);
        if (MoneroAddress.AddressIn(text) is not null)
        {
            _ = WatchAsync(clipboard, text, seq, shell, swapped);
        }

        _ = ClearLaterAsync(copied, seq);
    }

    /// <summary>Lets the timed clear identify the copy by fingerprint only, so the text (a view key, for example)
    /// is not held during the <see cref="ClearDelay"/> wait.</summary>
    private static async Task ClearLaterAsync(byte[] copied, int seq)
    {
        await Task.Delay(ClearDelay);
        if (seq == Volatile.Read(ref _sequence))
        {
            await GuardedClipboard.ClearIfStillOursAsync(copied);
        }
    }

    /// <summary>Clipboard swapping malware replaces an address as soon as it is copied, so the address
    /// pasted into a chat or a wallet belongs to the attacker. For a few seconds after an address is
    /// copied the clipboard is checked repeatedly; another address in its place is cleared and the user
    /// is told plainly what is running on the computer.</summary>
    private static async Task WatchAsync(IClipboard clipboard, string copied, int seq, MainWindowViewModel? shell, Action? swapped)
    {
        bool told = false;
        await WatchForSwapAsync(() => clipboard.TryGetTextAsync(), clipboard.ClearAsync, copied, () => seq == Volatile.Read(ref _sequence), SwapWatchTime, TimeSpan.FromMilliseconds(100), cleared =>
        {
            if (!told)
            {
                told = true;
                Log.Warn("A different program swapped an address copied from Xrypt for another address.");
                swapped?.Invoke();
            }

            shell?.ClipboardSwapped(cleared);
        });
    }

    /// <summary>Runs the watch (a seam for the checks) and returns true when a different address replaced <paramref
    /// name="copied"/>. Each one is cleared, for the whole <paramref name="duration"/> or until <paramref name="current"/>
    /// reports a newer copy, because the program that swapped it can write its address again. <paramref name="swapped"/>
    /// is told at the first swap whether the clear worked, and again when that changes. A failed read, or a clipboard that is briefly empty or holds
    /// other text, does not end the watch, because malware may empty or lock the clipboard before writing its own
    /// address.</summary>
    internal static async Task<bool> WatchForSwapAsync(Func<Task<string?>> read, Func<Task> clear, string copied, Func<bool> current, TimeSpan duration, TimeSpan every, Action<bool>? swapped = null)
    {
        bool? last = null;
        var watch = System.Diagnostics.Stopwatch.StartNew();
        while (watch.Elapsed < duration && current())
        {
            await Task.Delay(every);
            string? now;
            try
            {
                now = await read();
            }
            catch
            {
                continue; // locked by another program or changing, so check again
            }

            if (!MoneroAddress.IsSwap(copied, now))
            {
                continue;
            }

            bool cleared = true;
            try
            {
                await clear();
            }
            catch
            {
                cleared = false; // held open by another program, so the next turn tries again
            }

            if (last != cleared)
            {
                last = cleared;
                swapped?.Invoke(cleared);
            }
        }

        return last is not null;
    }
}
