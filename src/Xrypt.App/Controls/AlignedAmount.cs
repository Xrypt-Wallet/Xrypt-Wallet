using System.Globalization;
using Avalonia.Data.Converters;

namespace Xrypt.App.Controls;

/// <summary>An amount in a column of figures set in a monospaced font ("0.25 XMR" above "0.00003066 XMR"). The space it
/// gives up, in characters, goes between the figure and its unit, so both the decimal points and the units line
/// up.</summary>
public sealed class AlignedAmount : IMultiValueConverter
{
    public static readonly AlignedAmount Instance = new();

    public object? Convert(IList<object?> values, Type targetType, object? parameter, CultureInfo culture)
    {
        string text = values.Count > 0 && values[0] is string s ? s : string.Empty;
        int pad = values.Count > 1 && values[1] is int n && n > 0 ? n : 0;
        int unit = text.LastIndexOf(' ');
        return unit < 0 ? text + new string(' ', pad) : text[..unit] + new string(' ', pad) + text[unit..];
    }
}
