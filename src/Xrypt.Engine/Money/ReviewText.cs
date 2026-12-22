using System.Globalization;
using System.Text;

namespace Xrypt.Engine.Money;

/// <summary>
/// Text for the payment form and the send review that is built from an address, a contact name or the words of a request:
/// how an address is read out to a screen reader, the accessible name of Send now, and which saved contacts a request's own
/// words name. Pure functions, so the rules are the same on every screen and testable without one.
/// </summary>
public static class ReviewText
{
    /// <summary>How many characters of an address are read as one group.</summary>
    private const int GroupSize = 4;

    /// <summary>How many characters at each end of an address a person compares.</summary>
    private const int EndLength = 6;

    /// <summary>Returns the address in groups of four characters separated by spaces ("5AbC dEfG ..."), the way a screen
    /// reader reads it out in full without running it together into one unreadable word. Empty text gives empty text.</summary>
    public static string InGroupsOfFour(string? address)
    {
        string text = (address ?? string.Empty).Trim();
        if (text.Length == 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder(text.Length + (text.Length / GroupSize));
        for (int i = 0; i < text.Length; i += GroupSize)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }

            sb.Append(text, i, Math.Min(GroupSize, text.Length - i));
        }

        return sb.ToString();
    }

    /// <summary>Returns the first six and the last six characters of an address, the ends a person compares; an address too
    /// short to have two separate ends comes back whole as both.</summary>
    public static (string First, string Last) Ends(string? address)
    {
        string text = (address ?? string.Empty).Trim();
        return text.Length >= 2 * EndLength ? (text[..EndLength], text[^EndLength..]) : (text, text);
    }

    /// <summary>Returns the accessible name of Send now: the amount and, for one recipient, the first and last six characters
    /// of the address, so a screen reader user hears what a press would pay and to whom. With several recipients it names
    /// their number, as each is read out in full above it.</summary>
    public static string SendNowName(string? amount, string? address, int recipients)
    {
        string how = (amount ?? string.Empty).Trim();
        if (how.Length == 0)
        {
            return "Send now";
        }

        if (recipients > 1)
        {
            return $"Send now. {how} to {recipients.ToString(CultureInfo.InvariantCulture)} recipients.";
        }

        (string first, string last) = Ends(address);
        return first.Length == 0
            ? $"Send now. {how}."
            : $"Send now. {how} to the address starting {first} and ending {last}.";
    }

    /// <summary>Returns the names, from <paramref name="names"/>, that <paramref name="words"/> contains as a whole word
    /// (case and accents ignored), each once, in the order of <paramref name="names"/>. A name that is only part of a longer
    /// word does not count ("Al" in "Alice").</summary>
    public static IReadOnlyList<string> NamesMentioned(string? words, IEnumerable<string> names)
    {
        string haystack = Fold(words);
        var found = new List<string>();
        if (haystack.Length == 0)
        {
            return found;
        }

        foreach (string name in names)
        {
            string needle = Fold(name);
            if (needle.Length == 0 || found.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            for (int at = haystack.IndexOf(needle, StringComparison.Ordinal); at >= 0; at = haystack.IndexOf(needle, at + 1, StringComparison.Ordinal))
            {
                bool startsWord = at == 0 || !char.IsLetterOrDigit(haystack[at - 1]);
                int end = at + needle.Length;
                bool endsWord = end >= haystack.Length || !char.IsLetterOrDigit(haystack[end]);
                if (startsWord && endsWord)
                {
                    found.Add(name);
                    break;
                }
            }
        }

        return found;
    }

    /// <summary>Returns the sentence the lookalike warning adds when the words of a request name saved contacts whose address
    /// the request does not pay: "This request mentions Alice, but the address is not the one saved for Alice."</summary>
    public static string MentionWarning(IReadOnlyList<string> contacts)
    {
        if (contacts.Count == 0)
        {
            return string.Empty;
        }

        string who = contacts.Count == 1 ? contacts[0] : string.Join(", ", contacts.Take(contacts.Count - 1)) + " and " + contacts[^1];
        string saved = contacts.Count switch
        {
            1 => contacts[0],
            2 => contacts[0] + " or " + contacts[1],
            _ => string.Join(", ", contacts.Take(contacts.Count - 1)) + " or " + contacts[^1],
        };
        return $"This request mentions {who}, but the address is not the one saved for {saved}.";
    }

    /// <summary>Lower-cases the text and removes accents, so "Álice" and "alice" read the same. Half a character (a name cut
    /// inside an emoji) counts as an unknown one, because <see cref="string.Normalize()"/> refuses it.</summary>
    private static string Fold(string? text)
    {
        string trimmed = (text ?? string.Empty).Trim();
        var sb = new StringBuilder(trimmed.Length);
        foreach (Rune rune in trimmed.EnumerateRunes()) // a lone half reads as U+FFFD
        {
            sb.Append(rune);
        }

        string whole = sb.ToString();
        sb.Clear();
        foreach (char c in whole.Normalize(NormalizationForm.FormD))
        {
            if (CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark)
            {
                sb.Append(char.ToLowerInvariant(c));
            }
        }

        return sb.ToString();
    }
}
