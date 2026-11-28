using System.Globalization;
using Xrypt.Engine.Rpc;

namespace Xrypt.Engine.Money;

/// <summary>
/// Parses and formats XMR amounts the user types or reads, with the same result under every OS culture.
/// <para>
/// A culture-aware numeric binding is not used because it accepts the culture's group separator as input: under
/// en-US, "0,25" binds as 25 XMR and "1,5" as 15, and under de-DE "0.5" binds as 5. The amount of an irreversible
/// send must not depend on the locale.
/// </para>
/// <para>
/// Here either '.' or ',' is the decimal point and grouping is not accepted. Input that was meant as grouped
/// thousands ("1,000") therefore reads as a smaller amount than intended, never a larger one, because a short send
/// can be topped up and an overpayment cannot be recalled. The UI shows the parsed value before a transaction is built.
/// </para>
/// </summary>
public static class XmrAmount
{
    /// <summary>The number of decimals in one piconero (1e-12 XMR), the smallest Monero unit.</summary>
    public const int MaxDecimals = 12;

    public static bool TryParse(string? text, out decimal xmr, out string? error)
    {
        xmr = 0m;
        error = null;
        string s = (text ?? string.Empty).Trim();
        if (s.EndsWith("xmr", StringComparison.OrdinalIgnoreCase))
        {
            s = s[..^3].TrimEnd(); // accepts a pasted "1.5 XMR"
        }

        if (s.Length == 0)
        {
            error = "Enter an amount.";
            return false;
        }

        int separators = 0, separatorAt = -1;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c is >= '0' and <= '9')
            {
                continue;
            }

            if (c is '.' or ',')
            {
                separators++;
                separatorAt = i;
                continue;
            }

            error = c is ' ' or ' ' or ' ' or '\'' or '_'
                ? "Leave out thousands separators and type the amount like 1234.5."
                : $"'{c}' is not allowed in an amount.";
            return false;
        }

        if (separators > 1)
        {
            error = "Use one decimal point and no thousands separators, for example 1234.5.";
            return false;
        }

        string whole = separatorAt < 0 ? s : s[..separatorAt];
        string fraction = separatorAt < 0 ? string.Empty : s[(separatorAt + 1)..];
        if (whole.Length == 0 && fraction.Length == 0)
        {
            error = "Enter an amount.";
            return false;
        }

        if (fraction.Length > MaxDecimals)
        {
            error = "Monero amounts have at most 12 decimal places.";
            return false;
        }

        if (whole.TrimStart('0').Length > 8)
        {
            error = "That amount is larger than the total Monero supply.";
            return false;
        }

        decimal value = decimal.Parse(
            (whole.Length == 0 ? "0" : whole) + (fraction.Length == 0 ? string.Empty : "." + fraction),
            NumberStyles.AllowDecimalPoint,
            CultureInfo.InvariantCulture);

        if (value <= 0m)
        {
            error = "Enter an amount greater than zero.";
            return false;
        }

        if (value > MoneroRpcClient.MaxXmrAmount)
        {
            error = "That amount is larger than the total Monero supply.";
            return false;
        }

        xmr = value;
        return true;
    }

    /// <summary>
    /// Returns true for input that may have been meant as grouped thousands: one to three leading digits other than
    /// a lone "0", a single separator and exactly three digits after it ("1,000", "12.500"). Such input still parses
    /// as a decimal; the UI uses this to tell the user how it was read.
    /// </summary>
    public static bool LooksThousandsGrouped(string? text)
    {
        string s = (text ?? string.Empty).Trim();
        if (s.EndsWith("xmr", StringComparison.OrdinalIgnoreCase))
        {
            s = s[..^3].TrimEnd(); // the unit suffix is accepted here as in TryParse ("1,000 XMR")
        }

        int markAt = s.IndexOfAny(['.', ',']);
        return markAt is >= 1 and <= 3
               && s[0] != '0'
               && s.Length - markAt - 1 == 3
               && s.LastIndexOfAny(['.', ',']) == markAt
               && s.Where((c, i) => i != markAt).All(char.IsAsciiDigit);
    }

    /// <summary>Formats an amount for display with a '.' decimal point, at most 12 decimals and no grouping, under any culture.</summary>
    public static string Format(decimal xmr) => xmr.ToString("0.############", CultureInfo.InvariantCulture);

    public static string Format(ulong atomic) => Format(MoneroRpcClient.AtomicToXmr(atomic));
}
