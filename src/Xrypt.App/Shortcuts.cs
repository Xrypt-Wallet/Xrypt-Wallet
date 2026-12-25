namespace Xrypt.App;

/// <summary>How texts name the keyboard shortcuts of the wallet screen.</summary>
internal static class Shortcuts
{
    /// <summary>Gets or sets the key held for every shortcut, by the name on the keyboard: Cmd on macOS, Ctrl elsewhere. A
    /// check sets it to read the texts of the other system.</summary>
    internal static string Command { get; set; } = OperatingSystem.IsMacOS() ? "Cmd" : "Ctrl";
}
