using Avalonia;
using Avalonia.Styling;

namespace Xrypt.App;

/// <summary>The appearance of Xrypt (Settings, Appearance): the dark theme (the default), the light
/// theme, the Monero theme (black and orange, otherwise the dark theme), or whichever of dark and light
/// the operating system uses. It is a device setting stored in settings.json, so it is the same for
/// every password and reveals nothing about which one opened the vault.</summary>
public static class AppTheme
{
    public const string Dark = "Dark";
    public const string Light = "Light";
    public const string Monero = "Monero";
    public const string System = "System";

    /// <summary>The Monero theme's variant. It inherits from Dark, so a resource that its dictionary in
    /// App.axaml leaves out (the Fluent theme's own, for one) comes from the dark theme.</summary>
    public static readonly ThemeVariant MoneroVariant = new(Monero, ThemeVariant.Dark);

    /// <summary>Returns a saved choice as one of the four; anything else (an older or hand-edited
    /// settings.json) counts as Dark.</summary>
    public static string Normalize(string? choice) => choice is Light or Monero or System ? choice : Dark;

    /// <summary>Returns the theme variant for a saved choice; System follows the operating system and
    /// keeps following it when it changes.</summary>
    public static ThemeVariant VariantFor(string? choice) => Normalize(choice) switch
    {
        Light => ThemeVariant.Light,
        Monero => MoneroVariant,
        System => ThemeVariant.Default,
        _ => ThemeVariant.Dark,
    };

    /// <summary>Returns whether a control is drawn in the Monero theme, for the colors that controls
    /// draw in code (the backdrop, the dot clouds, the hover glow and the mark).</summary>
    public static bool IsMonero(ThemeVariant? actual) => actual == MoneroVariant;

    /// <summary>Recolors the whole app at once. Every color in the views is a DynamicResource from
    /// the theme dictionaries in App.axaml, and what is drawn in code follows the window
    /// theme.</summary>
    public static void Apply(string? choice)
    {
        if (Application.Current is { } app)
        {
            app.RequestedThemeVariant = VariantFor(choice);
        }
    }
}
