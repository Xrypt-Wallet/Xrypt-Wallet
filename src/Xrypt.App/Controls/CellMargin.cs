using System.Globalization;
using Avalonia;
using Avalonia.Data.Converters;

namespace Xrypt.App.Controls;

/// <summary>Converts a number of character cells into a right margin; the cell width in pixels is the converter
/// parameter (all characters of a mono font share one width, 0.6 of its size). It aligns amounts on their decimal
/// point.</summary>
public sealed class CellMargin : IValueConverter
{
    public static readonly CellMargin Instance = new();

    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        double cell = parameter is string text && double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out double width) ? width : 0;
        return new Thickness(0, 0, (value is int cells ? cells : 0) * cell, 0);
    }

    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
