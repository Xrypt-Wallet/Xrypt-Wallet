using System.Globalization;
using Avalonia.Data.Converters;
using Avalonia.Media;
using Xrypt.Engine.Rpc;

namespace Xrypt.App;

/// <summary>Converters from bool to brush in the theme colors (the brushes come from the App.axaml
/// tokens, so a new theme recolors them as well). OkWarn maps true to success and false to warning
/// (status text).</summary>
public sealed class BoolToBrushConverter : IValueConverter
{
    public static readonly BoolToBrushConverter OkWarn = new("SuccessBrush", "WarningBrush");

    /// <summary>Maps true (an error) to danger and false to secondary text.</summary>
    public static readonly BoolToBrushConverter ErrorMuted = new("DangerBrush", "TextSecondary");

    private readonly string _whenTrue;
    private readonly string _whenFalse;

    private BoolToBrushConverter(string whenTrue, string whenFalse)
    {
        _whenTrue = whenTrue;
        _whenFalse = whenFalse;
    }

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => Token(value is true ? _whenTrue : _whenFalse);

    private static IBrush Token(string key) =>
        Avalonia.Application.Current is { } app && app.TryGetResource(key, app.ActualThemeVariant, out object? found) && found is IBrush brush
            ? brush
            : Brushes.Gray; // no application (a unit test), so a visible neutral color rather than nothing

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

/// <summary>Formats an atomic-unit ulong as an XMR decimal string for the history grid.</summary>
public sealed class AtomicToXmrConverter : IValueConverter
{
    public static readonly AtomicToXmrConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is ulong atomic
            ? MoneroRpcClient.AtomicToXmr(atomic).ToString("0.############", culture)
            // A path that displays funds must fail visibly rather than render 0, because an
            // unexpected type would silently show every transaction as zero XMR.
            : Avalonia.AvaloniaProperty.UnsetValue;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

/// <summary>Returns true when an int property equals the parameter; checking the radio button sets
/// the property to it (the history filter chips).</summary>
public sealed class IntEqualsConverter : IValueConverter
{
    public static readonly IntEqualsConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is int i && TryParameter(parameter, out int p) && i == p;

    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is true && TryParameter(parameter, out int p) ? p : Avalonia.Data.BindingOperations.DoNothing;

    private static bool TryParameter(object? parameter, out int value) =>
        int.TryParse(parameter as string, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
}
