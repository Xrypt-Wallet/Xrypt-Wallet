namespace Xrypt.Engine.Logging;

/// <summary>
/// Writes timestamped lines to a rolling file from any thread.
///
/// Callers pass events, not data: no seed words, passwords, private keys or RPC credentials. For an exception
/// only its type is written, because the message can carry outside text (wallet-rpc output, a node's reply)
/// that names a node, a height or a word list and so differs between the real profile and the decoy. Each
/// entry is flattened to a single line and capped in length.
///
/// The number of wallets in a profile is also kept out of the file. An event that happens per wallet (a
/// backend starting, a wallet failing) goes through the *Once methods, which write it at most once per run.
/// </summary>
public static class Log
{
    private const long MaxBytes = 5 * 1024 * 1024;
    private const int MaxLineChars = 400;

    private static readonly object Sync = new();
    private static readonly HashSet<string> SeenKeys = new(StringComparer.Ordinal);
    private static string? _path;

    /// <summary>Directs output to a file in <paramref name="directory"/>. Calling it again is harmless.</summary>
    public static void Initialize(string directory)
    {
        try
        {
            Files.RestrictedFiles.EnsureDirectory(directory);
            lock (Sync)
            {
                _path = Path.Combine(directory, "xrypt.log");
            }
        }
        catch
        {
            // A logger that cannot open its file turns itself off rather than stopping the app.
            lock (Sync)
            {
                _path = null;
            }
        }
    }

    public static void Info(string message) => Append("INFO", message);

    public static void Warn(string message) => Append("WARN", message);

    public static void Error(string message, Exception? ex = null) =>
        Append("ERROR", ex is null ? message : $"{message} :: {ex.GetType().Name}");

    /// <summary>Writes <see cref="Info"/> the first time <paramref name="key"/> is seen in this run.</summary>
    public static void InfoOnce(string key, string message)
    {
        if (IsFirstUse(key))
        {
            Info(message);
        }
    }

    /// <summary>Writes <see cref="Warn"/> the first time <paramref name="key"/> is seen in this run.</summary>
    public static void WarnOnce(string key, string message)
    {
        if (IsFirstUse(key))
        {
            Warn(message);
        }
    }

    /// <summary>Writes <see cref="Error"/> the first time <paramref name="key"/> is seen in this run.</summary>
    public static void ErrorOnce(string key, string message, Exception? ex = null)
    {
        if (IsFirstUse(key))
        {
            Error(message, ex);
        }
    }

    /// <summary>Forgets that <paramref name="key"/> was seen, so a test of a line written once per run does not depend
    /// on what ran before it.</summary>
    internal static void ForgetOnceForTesting(string key)
    {
        lock (Sync)
        {
            SeenKeys.Remove(key);
        }
    }

    /// <summary>
    /// Flattens <paramref name="message"/> to one line of at most <see cref="MaxLineChars"/> characters. Control
    /// characters (a line break could forge a second entry), the Unicode line and paragraph separators and the
    /// bidirectional marks and overrides, the Arabic letter mark among them, all become spaces.
    /// </summary>
    internal static string OneLine(string message)
    {
        if (message is null)
        {
            return string.Empty;
        }

        var sb = new System.Text.StringBuilder(Math.Min(message.Length, MaxLineChars + 1));
        foreach (char c in message)
        {
            if (sb.Length >= MaxLineChars)
            {
                sb.Append("...");
                break;
            }

            bool isLayoutMark = c is >= '\u202A' and <= '\u202E' or >= '\u2066' and <= '\u2069' or '\u200E' or '\u200F' or '\u061C' or '\u2028' or '\u2029';
            sb.Append(char.IsControl(c) || isLayoutMark ? ' ' : c);
        }

        return sb.ToString();
    }

    private static bool IsFirstUse(string key)
    {
        lock (Sync)
        {
            return SeenKeys.Add(key);
        }
    }

    private static void Append(string level, string message)
    {
        try
        {
            string line = $"{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss.fff}Z [{level}] {OneLine(message)}{Environment.NewLine}";
            lock (Sync)
            {
                if (_path is null)
                {
                    return;
                }

                RotateWhenFull();
                Files.RestrictedFiles.AppendAllText(_path, line); // owner-only file
            }
        }
        catch
        {
            // Logging is best effort and does not throw.
        }
    }

    private static void RotateWhenFull()
    {
        try
        {
            if (_path is null)
            {
                return;
            }

            var info = new FileInfo(_path);
            if (info.Exists && info.Length > MaxBytes)
            {
                string previous = _path + ".1";
                if (File.Exists(previous))
                {
                    File.Delete(previous);
                }

                File.Move(_path, previous);
            }
        }
        catch
        {
            // A failed rotation keeps appending to the current file.
        }
    }
}
