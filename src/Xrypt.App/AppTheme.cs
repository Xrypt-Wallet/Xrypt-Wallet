using Avalonia;
using Avalonia.Styling;

namespace Xrypt.App;

/// <summary>The appearance of Xrypt (Settings, Appearance): the dark theme (the default), the light
/// theme, or whichever the operating system uses. It is a device setting stored in settings.json, so
/// it is the same for every password and reveals nothing about which one opened the vault.</summary>
public static class AppTheme
{
    public const string Dark = "Dark";
    public const string Light = "Light";
    public const string System = "System";

    /// <summary>Returns a saved choice as one of the three; anything else (an older or hand-edited
    /// settings.json) counts as Dark.</summary>
    public static string Normalize(string? choice) => choice is Light or System ? choice : Dark;

    /// <summary>Returns the theme variant for a saved choice; System follows the operating system and
    /// keeps following it when it changes.</summary>
    public static ThemeVariant VariantFor(string? choice) => Normalize(choice) switch
    {
        Light => ThemeVariant.Light,
        System => ThemeVariant.Default,
        _ => ThemeVariant.Dark,
    };

    /// <summary>Recolors the whole app at once. Every color in the views is a DynamicResource from
    /// the theme dictionaries in App.axaml, and the drawn backdrop follows the window
    /// theme.</summary>
    public static void Apply(string? choice)
    {
        if (Application.Current is { } app)
        {
            app.RequestedThemeVariant = VariantFor(choice);
        }
    }
}
