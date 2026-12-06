using Avalonia;
using Avalonia.Styling;

namespace Xrypt.App;

/// <summary>The appearance of Xrypt (Settings, Appearance): the dark theme (the default), the light
/// theme, the Monero theme (black and orange), the Dreamland theme (twilight purple and blue), the
/// Regal theme (white and gold), the Sinister theme (black and gold), or whichever of dark and light
/// the operating system uses. It is a device setting stored in settings.json, so it is the same for
/// every password and reveals nothing about which one opened the vault.</summary>
public static class AppTheme
{
    public const string Dark = "Dark";
    public const string Light = "Light";
    public const string Monero = "Monero";
    public const string Dreamland = "Dreamland";
    public const string Regal = "Regal";
    public const string Sinister = "Sinister";
    public const string System = "System";

    /// <summary>The look a control draws in code (the backdrop, the dot clouds, the hover glow and the
    /// mark), one per theme.</summary>
    public enum Look
    {
        Dark,
        Light,
        Monero,
        Dreamland,
        Regal,
        Sinister,
    }

    /// <summary>The Monero theme's variant. It inherits from Dark, so a resource that its dictionary in
    /// App.axaml leaves out (the Fluent theme's own, for one) comes from the dark theme.</summary>
    public static readonly ThemeVariant MoneroVariant = new(Monero, ThemeVariant.Dark);

    /// <summary>The Dreamland theme's variant, inheriting from Dark.</summary>
    public static readonly ThemeVariant DreamlandVariant = new(Dreamland, ThemeVariant.Dark);

    /// <summary>The Regal theme's variant. It inherits from Light, so the Fluent theme draws its own parts
    /// as it does in the light theme.</summary>
    public static readonly ThemeVariant RegalVariant = new(Regal, ThemeVariant.Light);

    /// <summary>The Sinister theme's variant, inheriting from Dark.</summary>
    public static readonly ThemeVariant SinisterVariant = new(Sinister, ThemeVariant.Dark);

    /// <summary>Returns a saved choice as one of the seven; anything else (an older or hand-edited
    /// settings.json) counts as Dark.</summary>
    public static string Normalize(string? choice) =>
        choice is Light or Monero or Dreamland or Regal or Sinister or System ? choice : Dark;

    /// <summary>Returns the theme variant for a saved choice; System follows the operating system and
    /// keeps following it when it changes.</summary>
    public static ThemeVariant VariantFor(string? choice) => Normalize(choice) switch
    {
        Light => ThemeVariant.Light,
        Monero => MoneroVariant,
        Dreamland => DreamlandVariant,
        Regal => RegalVariant,
        Sinister => SinisterVariant,
        System => ThemeVariant.Default,
        _ => ThemeVariant.Dark,
    };

    /// <summary>Returns whether a control is drawn in the Monero theme.</summary>
    public static bool IsMonero(ThemeVariant? actual) => actual == MoneroVariant;

    /// <summary>Returns which look a control draws in code for its actual theme variant.</summary>
    public static Look LookOf(ThemeVariant? actual) =>
        actual == ThemeVariant.Light ? Look.Light
        : actual == MoneroVariant ? Look.Monero
        : actual == DreamlandVariant ? Look.Dreamland
        : actual == RegalVariant ? Look.Regal
        : actual == SinisterVariant ? Look.Sinister
        : Look.Dark;

    /// <summary>Returns whether a look draws on a light ground (dark dots, dark hairlines), as the
    /// light and Regal themes do.</summary>
    public static bool IsLightGround(Look look) => look is Look.Light or Look.Regal;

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

    /// <summary>Raised after a theme was changed in Settings, so the window can show it on its own for a moment.</summary>
    public static event Action? Switched;

    /// <summary>Gets or sets whether a change of theme in Settings shows the preview. The screen checks turn it off, so
    /// no overlay covers what they measure.</summary>
    public static bool PreviewEnabled { get; set; } = true;

    /// <summary>Applies a theme the user just chose and shows it in the preview (the logo on the pixel backdrop, as the
    /// lock screen draws it).</summary>
    public static void ApplyAndPreview(string? choice)
    {
        Apply(choice);
        if (PreviewEnabled)
        {
            Switched?.Invoke();
        }
    }
}
