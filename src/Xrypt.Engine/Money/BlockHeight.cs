using System.Buffers;
using System.Globalization;

namespace Xrypt.Engine.Money;

/// <summary>Parses a block height typed by the user, independent of the current culture.</summary>
public static class BlockHeight
{
    // Group separators accepted in a typed height (comma, dot, apostrophe, underscore, space and the two
    // no-break spaces). A single number may use only one of them. SearchValues gives a vectorized lookup (CA1870).
    private static readonly SearchValues<char> GroupMarks = SearchValues.Create(",.'_ \u00A0\u202F");

    /// <summary>
    /// Accepts plain digits, or digits in groups of three that share one separator ("3,150,000", "3.150.000",
    /// "3 150 000"). Any other shape is rejected instead of guessed, because a height read too high (for example
    /// "3150000.0" collapsed to 31,500,000) would hide every payment below it.
    /// </summary>
    public static bool TryParse(string? text, out ulong height)
    {
        height = 0;
        string digits = (text ?? string.Empty).Trim();
        if (digits.Length == 0)
        {
            return false;
        }

        int markAt = digits.AsSpan().IndexOfAny(GroupMarks);
        if (markAt >= 0)
        {
            char mark = digits[markAt];
            string[] groups = digits.Split(mark);
            bool isGrouped = groups[0].Length is >= 1 and <= 3
                             && groups.Skip(1).All(g => g.Length == 3)
                             && groups.All(g => g.All(char.IsAsciiDigit));
            if (!isGrouped)
            {
                return false;
            }

            digits = string.Concat(groups);
        }

        return digits.Length <= 12
               && digits.All(char.IsAsciiDigit)
               && ulong.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out height);
    }
}
