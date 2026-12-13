using System.Buffers.Text;
using System.Globalization;
using System.Text;

namespace Xrypt.Engine.Vault;

/// <summary>The words of a seed backup, as a plain text file holds them and as an encrypted backup holds them inside
/// (<see cref="EncryptedSeedBackup"/>). One text, so a backup restored from either reads the same.</summary>
public static class SeedBackupText
{
    private const string MnemonicHeading = "25-word mnemonic:";

    /// <summary>What a backup text says.</summary>
    /// <param name="Mnemonic">The seed words, separated by single spaces.</param>
    /// <param name="RestoreHeight">The block height to scan from, or 0 when the text gives none.</param>
    /// <param name="Network">The network named in the text, or null when it names none.</param>
    /// <param name="NeedsPassphrase">Whether the text says the words need a seed passphrase that is not part of it.</param>
    public sealed record Content(string Mnemonic, ulong RestoreHeight, MoneroNetwork? Network, bool NeedsPassphrase);

    /// <summary>Returns the text of a seed backup (CRLF line ends, as the plain file has always had).</summary>
    public static string Format(string mnemonic, ulong restoreHeight, MoneroNetwork network, bool needsPassphrase, DateTime utcNow) =>
        "Xrypt Monero seed backup\r\n" +
        "================================\r\n" +
        "WARNING: this file holds your seed as plain text. Whoever reads it can\r\n" +
        "spend your funds. Keep it offline (paper, steel or encrypted media) and delete\r\n" +
        "every copy that remains on this computer.\r\n\r\n" +
        $"Created: {utcNow:u}\r\n" +
        $"Network: {network}\r\n" +
        $"Restore height: {restoreHeight}\r\n" +
        (needsPassphrase
            ? "Seed passphrase: needed, and not part of this file. Restore with these words plus the\r\n" +
              "passphrase (Monero names it the seed offset); without it they open another wallet,\r\n" +
              "an empty one.\r\n"
            : string.Empty) +
        "\r\n" + MnemonicHeading + "\r\n" +
        mnemonic + "\r\n";

    /// <summary>Reads a backup text given as UTF-8, without making a string of the whole of it. Returns null when it has
    /// no line of words after the heading, or the line is not 12, 24 or 25 words of letters.</summary>
    public static Content? Parse(ReadOnlySpan<byte> utf8)
    {
        ulong height = 0;
        MoneroNetwork? network = null;
        bool needsPassphrase = false;
        string? mnemonic = null;
        bool wordsNext = false;

        ReadOnlySpan<byte> rest = utf8;
        while (!rest.IsEmpty)
        {
            int end = rest.IndexOf((byte)'\n');
            ReadOnlySpan<byte> line = end < 0 ? rest : rest[..end];
            rest = end < 0 ? default : rest[(end + 1)..];
            line = Trim(line);
            if (line.IsEmpty)
            {
                continue;
            }

            if (wordsNext)
            {
                mnemonic = WordsOf(line);
                break;
            }

            if (Starts(line, MnemonicHeading))
            {
                wordsNext = true;
            }
            else if (Starts(line, "Restore height:"))
            {
                ReadOnlySpan<byte> digits = Trim(line["Restore height:".Length..]);
                if (Utf8Parser.TryParse(digits, out ulong parsed, out int used) && used == digits.Length)
                {
                    height = parsed;
                }
            }
            else if (Starts(line, "Network:"))
            {
                string name = Encoding.ASCII.GetString(Trim(line["Network:".Length..]));
                if (Enum.TryParse(name, ignoreCase: true, out MoneroNetwork parsedNetwork) && Enum.IsDefined(parsedNetwork))
                {
                    network = parsedNetwork;
                }
            }
            else if (Starts(line, "Seed passphrase: needed"))
            {
                needsPassphrase = true;
            }
        }

        return mnemonic is null ? null : new Content(mnemonic, height, network, needsPassphrase);
    }

    /// <summary>Returns the words of a line lowercased and separated by single spaces, or null when the line is not 12, 24
    /// or 25 words made of letters.</summary>
    private static string? WordsOf(ReadOnlySpan<byte> line)
    {
        string text = Encoding.UTF8.GetString(line);
        string[] words = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (words.Length is not (12 or 24 or 25) || words.Any(w => w.Length > 30 || !w.All(char.IsLetter)))
        {
            return null;
        }

        return string.Join(' ', words).ToLower(CultureInfo.InvariantCulture);
    }

    private static bool Starts(ReadOnlySpan<byte> line, string prefix) =>
        line.Length >= prefix.Length && Encoding.ASCII.GetString(line[..prefix.Length]).Equals(prefix, StringComparison.OrdinalIgnoreCase);

    private static ReadOnlySpan<byte> Trim(ReadOnlySpan<byte> s)
    {
        while (!s.IsEmpty && s[0] is (byte)' ' or (byte)'\t' or (byte)'\r')
        {
            s = s[1..];
        }

        while (!s.IsEmpty && s[^1] is (byte)' ' or (byte)'\t' or (byte)'\r')
        {
            s = s[..^1];
        }

        return s;
    }
}
