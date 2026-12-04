using System.Buffers;
using System.Globalization;
using System.Text;

namespace Xrypt.Engine.Money;

/// <summary>
/// Prepares text that comes from outside the program (a payment link note, or a label or path sent by the browser)
/// for display, so that nothing in it can alter how the surrounding text reads. A character counts as hidden when it
/// is a control or format character (line breaks, bidirectional overrides, invisible joiners, tag characters), a line
/// or paragraph separator, a private-use or unassigned code point, part of malformed UTF-16 (a lone surrogate), or one
/// of the other code points that show as nothing (fillers, the Braille blank, variation selectors).
/// </summary>
public static class ForeignText
{
    /// <summary>Returns true when <paramref name="text"/> contains a hidden character as defined on the class.</summary>
    public static bool HasHiddenCharacters(string? text)
    {
        ReadOnlySpan<char> remaining = text;
        while (!remaining.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(remaining, out Rune rune, out int consumed) != OperationStatus.Done || IsHidden(rune))
            {
                return true;
            }

            remaining = remaining[consumed..];
        }

        return false;
    }

    /// <summary>
    /// Returns a displayable copy of <paramref name="text"/>. Hidden characters are removed, each run of whitespace
    /// (tabs and line breaks included) becomes one space, and the ends are trimmed. A result longer than
    /// <paramref name="maxLength"/> UTF-16 units is cut on a character boundary, never inside a surrogate pair, and
    /// ends in "...".
    /// </summary>
    public static string Clean(string? text, int maxLength)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxLength, 4);
        var output = new StringBuilder();
        bool isSpacePending = false;
        ReadOnlySpan<char> remaining = text;
        while (!remaining.IsEmpty)
        {
            OperationStatus status = Rune.DecodeFromUtf16(remaining, out Rune rune, out int consumed);
            remaining = remaining[consumed..];
            if (status != OperationStatus.Done)
            {
                continue; // lone surrogate
            }

            if (Rune.IsWhiteSpace(rune))
            {
                isSpacePending = output.Length > 0;
                continue;
            }

            if (IsHidden(rune))
            {
                continue;
            }

            if (isSpacePending)
            {
                output.Append(' ');
                isSpacePending = false;
            }

            output.Append(rune.ToString());
        }

        if (output.Length <= maxLength)
        {
            return output.ToString();
        }

        int cutAt = maxLength - 3;
        if (char.IsLowSurrogate(output[cutAt]))
        {
            cutAt--; // the pair stays together
        }

        return output.ToString(0, cutAt).TrimEnd() + "...";
    }

    /// <summary>
    /// Returns a file path from outside the program for a warning about where something leads. Unlike
    /// <see cref="Clean"/>, nothing is removed without a mark: each hidden character, and each whitespace character
    /// other than a plain space, is shown as [U+XXXX], so a path that differs from another only by an invisible
    /// character does not look the same. A result longer than <paramref name="maxLength"/> UTF-16 units is cut in the
    /// middle, never inside a surrogate pair, so the end of the path (the file name) stays visible.
    /// </summary>
    public static string ShowPath(string? text, int maxLength)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxLength, 12);
        var output = new StringBuilder();
        ReadOnlySpan<char> remaining = text;
        while (!remaining.IsEmpty)
        {
            OperationStatus status = Rune.DecodeFromUtf16(remaining, out Rune rune, out int consumed);
            if (status != OperationStatus.Done)
            {
                output.Append(CultureInfo.InvariantCulture, $"[U+{(int)remaining[0]:X4}]"); // lone surrogate
            }
            else if (IsHidden(rune) || (Rune.IsWhiteSpace(rune) && rune.Value != ' '))
            {
                output.Append(CultureInfo.InvariantCulture, $"[U+{rune.Value:X4}]");
            }
            else
            {
                output.Append(rune.ToString());
            }

            remaining = remaining[consumed..];
        }

        if (output.Length <= maxLength)
        {
            return output.ToString();
        }

        int head = (maxLength - 3) / 3;
        if (char.IsLowSurrogate(output[head]))
        {
            head--; // the pair stays together
        }

        int tailStart = output.Length - (maxLength - 3 - head);
        if (char.IsLowSurrogate(output[tailStart]))
        {
            tailStart++;
        }

        return output.ToString(0, head) + "..." + output.ToString(tailStart, output.Length - tailStart);
    }

    private static bool IsHidden(Rune rune) =>
        Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
            or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
            or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned or UnicodeCategory.Surrogate
        || IsBlank(rune.Value);

    /// <summary>Returns true for code points of other categories that show as nothing, so they could pad words onto
    /// another line or carry an invisible payload: the combining grapheme joiner, the Hangul and halfwidth fillers,
    /// the Khmer inherent vowels, the Braille blank, the Mongolian and other variation selectors, and the object
    /// replacement character.</summary>
    private static bool IsBlank(int c) =>
        c is 0x034F or 0x115F or 0x1160 or 0x17B4 or 0x17B5 or 0x2800 or 0x3164 or 0xFFA0 or 0xFFFC
            or (>= 0x180B and <= 0x180F) or (>= 0xFE00 and <= 0xFE0F) or (>= 0xE0100 and <= 0xE01EF);
}
