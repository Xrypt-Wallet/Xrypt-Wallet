using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Avalonia.Input;
using Avalonia.Input.Platform;

namespace Xrypt.App;

/// <summary>Writes wallet data (addresses, keys, transaction IDs) to the clipboard. It remembers the
/// last value it wrote as a SHA-256 hash, never as text, so lock and exit can clear it without
/// removing something copied elsewhere. On Windows the value is also marked for exclusion from
/// clipboard history and the cloud clipboard; on Linux and macOS it carries the hints that clipboard
/// managers there honor to keep a copy out of their history.</summary>
internal static class GuardedClipboard
{
    private static IClipboard? _last;
    private static byte[]? _lastFingerprint;

    /// <summary>Returns the fingerprint of a copy: the SHA-256 of its characters.</summary>
    internal static byte[] Fingerprint(string text) => SHA256.HashData(MemoryMarshal.AsBytes(text.AsSpan()));

    /// <summary>The documented Windows format that keeps a copy out of clipboard history and the
    /// cloud clipboard ("ExcludeClipboardContentFromMonitorProcessing"). Platform formats reach the
    /// OS by name and their values are written raw.</summary>
    private static readonly DataFormat<byte[]>[] WindowsExclusionFormats =
    [
        DataFormat.CreateBytesPlatformFormat("ExcludeClipboardContentFromMonitorProcessing"),
        DataFormat.CreateBytesPlatformFormat("CanIncludeInClipboardHistory"),
        DataFormat.CreateBytesPlatformFormat("CanUploadToCloudClipboard"),
    ];

    /// <summary>The hint that KDE's Klipper and other X11 and Wayland clipboard managers honor: a copy offered with
    /// "x-kde-passwordManagerHint" set to "secret" is not added to their history.</summary>
    private static readonly DataFormat<byte[]> LinuxSecretHint = DataFormat.CreateBytesPlatformFormat("x-kde-passwordManagerHint");

    /// <summary>The nspasteboard.org markers that macOS clipboard managers honor: a concealed, transient copy is not
    /// kept in their history.</summary>
    private static readonly DataFormat<byte[]>[] MacConcealedFormats =
    [
        DataFormat.CreateBytesPlatformFormat("org.nspasteboard.ConcealedType"),
        DataFormat.CreateBytesPlatformFormat("org.nspasteboard.TransientType"),
    ];

    /// <summary>Returns the formats, with their values, that mark a copy as not for history on this system.</summary>
    internal static IEnumerable<(DataFormat<byte[]> Format, byte[] Value)> ConcealmentFormats()
    {
        if (OperatingSystem.IsWindows())
        {
            return WindowsExclusionFormats.Select(f => (f, new byte[4])); // DWORD 0 means exclude
        }

        if (OperatingSystem.IsMacOS())
        {
            return MacConcealedFormats.Select(f => (f, Array.Empty<byte>()));
        }

        return [(LinuxSecretHint, "secret"u8.ToArray())];
    }

    /// <summary>Places <paramref name="text"/> on the clipboard and records it as the app's own. Returns its
    /// fingerprint for a later clear of this copy (<see cref="ClearIfStillOursAsync(byte[])"/>).</summary>
    public static async Task<byte[]> SetAsync(IClipboard clipboard, string text)
    {
        ArgumentNullException.ThrowIfNull(clipboard);
        ArgumentNullException.ThrowIfNull(text);

        var item = new DataTransferItem();
        item.SetText(text);
        foreach ((DataFormat<byte[]> format, byte[] value) in ConcealmentFormats())
        {
            item.Set(format, value);
        }

        var data = new DataTransfer();
        data.Add(item);
        if (OperatingSystem.IsWindows())
        {
            await clipboard.SetDataAsync(data).ConfigureAwait(true); // owned and disposed by the clipboard from here on
        }
        else
        {
            // The hints are best effort outside Windows. If the platform refuses them, or the text does not read back,
            // the copy is made as plain text, so the address still reaches the clipboard. Other content read back is
            // left alone: that is a swap, and the watch must see it.
            bool placed;
            try
            {
                await clipboard.SetDataAsync(data).ConfigureAwait(true);
                placed = !string.IsNullOrEmpty(await clipboard.TryGetTextAsync().ConfigureAwait(true));
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                placed = false;
            }

            if (!placed)
            {
                await clipboard.SetTextAsync(text).ConfigureAwait(true);
            }
        }

        byte[] fingerprint = Fingerprint(text);
        _last = clipboard;
        _lastFingerprint = fingerprint;
        return fingerprint;
    }

    /// <summary>Clears the clipboard if it still holds the last value written here. With <paramref
    /// name="expected"/> (the fingerprint from <see cref="SetAsync"/>) it clears that specific copy on a timer;
    /// without it, it clears the last copy (lock and exit). It never throws, so a missing clipboard cannot block
    /// a lock or a shutdown.</summary>
    public static async Task ClearIfStillOursAsync(byte[]? expected = null)
    {
        IClipboard? clipboard = _last;
        if (clipboard is null)
        {
            return;
        }

        await ClearIfStillOursAsync(() => clipboard.TryGetTextAsync(), clipboard.ClearAsync, expected, ClearRetryGap).ConfigureAwait(true);
    }

    /// <summary>The delay before a failed clear (for example, the clipboard locked by another program) is
    /// retried.</summary>
    private static readonly TimeSpan ClearRetryGap = TimeSpan.FromMilliseconds(250);

    private const int ClearTries = 3;

    /// <summary>Performs the clear (a seam for the checks). It reads, clears when the clipboard still holds the
    /// text, and forgets the text only once the clipboard no longer holds it, either after a successful clear or
    /// after a read shows other content. A failed read or clear is retried, then kept on record so the next lock,
    /// exit or timer tries again.</summary>
    internal static async Task ClearIfStillOursAsync(Func<Task<string?>> read, Func<Task> clear, byte[]? expected, TimeSpan retryGap)
    {
        byte[]? ours = expected ?? _lastFingerprint;
        if (ours is null)
        {
            return;
        }

        bool gone = false;
        for (int attempt = 0; attempt < ClearTries && !gone; attempt++)
        {
            try
            {
                if (await read().ConfigureAwait(true) is { } now && CryptographicOperations.FixedTimeEquals(Fingerprint(now), ours))
                {
                    await clear().ConfigureAwait(true);
                }

                gone = true;
            }
            catch
            {
                // Not available, or locked by another program, so check again shortly.
                if (attempt + 1 < ClearTries)
                {
                    await Task.Delay(retryGap).ConfigureAwait(true);
                }
            }
        }

        // Forgotten only while the record is still the copy this call looked for. Another copy made during the awaits
        // above is a new record, which the next lock, exit or timer must still clear.
        if (gone && _lastFingerprint is { } last && CryptographicOperations.FixedTimeEquals(ours, last))
        {
            _last = null;
            _lastFingerprint = null;
        }
    }

    /// <summary>Returns whether the app still intends to clear <paramref name="text"/> from the clipboard (for the
    /// checks).</summary>
    internal static bool Remembers(string text) =>
        _lastFingerprint is { } last && CryptographicOperations.FixedTimeEquals(Fingerprint(text), last);

    /// <summary>Returns whether the app still intends to clear something it placed on the clipboard (for
    /// the checks).</summary>
    internal static bool RemembersAny => _lastFingerprint is not null;

    /// <summary>Records a text as the last one written (for the checks, which have no real clipboard).</summary>
    internal static void RememberForCheck(string text) => _lastFingerprint = Fingerprint(text);
}
