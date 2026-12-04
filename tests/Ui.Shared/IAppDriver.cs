namespace Xrypt.Ui;

/// <summary>
/// Defines what an end-to-end scenario can do to the running app, the same actions a person has. Elements are found
/// by their UI Automation id (AutomationProperties.AutomationId in the XAML), which screen readers use as well. One
/// implementation runs headless in process on Linux; the other drives the published Xrypt.exe through Windows UI
/// Automation.
/// </summary>
public interface IAppDriver
{
    /// <summary>Waits until the element exists, is visible and, unless <paramref name="enabled"/> is false, is enabled.</summary>
    Task WaitForAsync(string id, TimeSpan timeout, bool enabled = true);

    /// <summary>Returns whether the element is visible now, without waiting.</summary>
    Task<bool> IsVisibleAsync(string id);

    /// <summary>Clicks as a user does, scrolling the element into view and clicking its center.</summary>
    Task ClickAsync(string id);

    /// <summary>Replaces the text of a text box by typing.</summary>
    Task TypeAsync(string id, string text);

    /// <summary>Picks the combo box item that reads <paramref name="item"/>. With <paramref name="navigates"/>, choosing it
    /// replaces the screen the combo box is on (the wallet switcher), so the box goes with it and is neither collapsed nor
    /// read back.</summary>
    Task SelectAsync(string id, string item, bool navigates = false);

    /// <summary>Sets a toggle switch, check box or radio button.</summary>
    Task SetCheckedAsync(string id, bool on);

    /// <summary>Returns what a screen reader gets for the element: the value of a text box or combo box, otherwise its
    /// accessible name, otherwise the text elements inside it joined by spaces. It waits a few seconds for the element to
    /// be shown, since a screen still coming in can show it, then move it, right after a wait found it.</summary>
    Task<string> ReadTextAsync(string id);

    /// <summary>Returns every text element inside a container (accessible names) in reading order, waiting for it to be
    /// shown as <see cref="ReadTextAsync"/> does.</summary>
    Task<IReadOnlyList<string>> ReadTextsAsync(string id);

    /// <summary>Saves a screenshot of the app window as &lt;name&gt;.png.</summary>
    Task ScreenshotAsync(string name);

    /// <summary>Returns the visible automation ids with their text, printed when a step fails.</summary>
    Task<string> DescribeScreenAsync();

    /// <summary>Returns the text on the system clipboard, or null where the driver cannot see it (the headless platform
    /// keeps a clipboard of its own, in process).</summary>
    Task<ClipboardContent?> ReadClipboardAsync();
}

/// <summary>Holds the text of the clipboard and whether it is marked to stay out of clipboard history and the cloud
/// clipboard; <paramref name="Marks"/> lists the marks found.</summary>
public sealed record ClipboardContent(string Text, bool KeptOutOfHistory, string Marks);
