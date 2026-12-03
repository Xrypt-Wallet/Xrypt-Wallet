using Avalonia.Controls;

namespace Xrypt.App.Controls;

/// <summary>The number box of the whole-number settings. A plain NumericUpDown turns an emptied box into an empty
/// value, which the setting it is bound to cannot hold, and Avalonia then shows the conversion error under the box.
/// This one keeps the last number while the box is empty, so typing a new number works as before, and puts that
/// number back when the box loses the focus still empty. A typed fraction becomes the nearest whole number.</summary>
public sealed class WholeNumberBox : NumericUpDown
{
    protected override Type StyleKeyOverride => typeof(NumericUpDown);

    // During coercion Value still holds the number in force, which is what an empty box keeps.
    protected override decimal? OnCoerceValue(decimal? baseValue) =>
        baseValue is decimal value ? decimal.Round(value, MidpointRounding.AwayFromZero) : Value;
}
