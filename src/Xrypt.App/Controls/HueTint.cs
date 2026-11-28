using System.Globalization;
using Avalonia.Data.Converters;
using Avalonia.Media;

namespace Xrypt.App.Controls;

/// <summary>Converts a hue in degrees into a translucent tint of that color; the converter parameter is the opacity
/// (0.2 for a faint fill, 0.55 for an edge). Being translucent, it works on both dark and light panes.</summary>
public sealed class HueTint : IValueConverter
{
    public static readonly HueTint Instance = new();

    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        double hue = value is double h ? h : 0;
        double alpha = parameter is string text && double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out double a) ? a : 0.2;
        return new SolidColorBrush(new HslColor(alpha, hue, 0.7, 0.55).ToRgb());
    }

    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
