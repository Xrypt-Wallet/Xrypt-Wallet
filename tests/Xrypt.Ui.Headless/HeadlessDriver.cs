using System.Diagnostics;
using System.Text;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Automation.Peers;
using Avalonia.Automation.Provider;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.VisualTree;

namespace Xrypt.Ui;

/// <summary>
/// Drives the real MainWindow in process through real input. Pointer clicks land at the center of an element, so
/// hit-testing applies and an overlay over a button fails the click as it would for a person, and text arrives as
/// keyboard input. It runs on the UI thread, and the host keeps the dispatcher pumped.
/// </summary>
internal sealed class HeadlessDriver : IAppDriver
{
    private static readonly TimeSpan DefaultWait = TimeSpan.FromSeconds(45);

    // A read follows a wait or an action, so it waits only for a screen still coming in, as the Windows driver does.
    private static readonly TimeSpan ReadWait = TimeSpan.FromSeconds(10);
    private readonly Window _window;
    private readonly string _screenshots;

    public HeadlessDriver(Window window, string screenshots)
    {
        _window = window;
        _screenshots = screenshots;
    }

    public async Task WaitForAsync(string id, TimeSpan timeout, bool enabled = true)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            Control? c = Find(id);
            if (c is not null && (!enabled || c.IsEffectivelyEnabled))
            {
                return;
            }

            if (sw.Elapsed > timeout)
            {
                throw new TimeoutException(c is null
                    ? $"'{id}' did not appear within {timeout.TotalSeconds:0}s."
                    : $"'{id}' stayed disabled for {timeout.TotalSeconds:0}s.");
            }

            await Task.Delay(50);
        }
    }

    public Task<bool> IsVisibleAsync(string id) => Task.FromResult(Find(id) is not null);

    public async Task ClickAsync(string id)
    {
        await WaitForAsync(id, DefaultWait);
        Find(id)!.BringIntoView();
        await SettleAsync();

        Control c = Find(id) ?? throw new InvalidOperationException($"'{id}' disappeared before it could be clicked.");
        Point center = c.TranslatePoint(new Point(c.Bounds.Width / 2, c.Bounds.Height / 2), _window)
                       ?? throw new InvalidOperationException($"'{id}' is not inside the window.");
        if (center.X < 0 || center.Y < 0 || center.X > _window.Bounds.Width || center.Y > _window.Bounds.Height)
        {
            throw new InvalidOperationException($"'{id}' is outside the visible window at {center}.");
        }

        _window.MouseMove(center, RawInputModifiers.None);
        _window.MouseDown(center, MouseButton.Left, RawInputModifiers.None);
        _window.MouseUp(center, MouseButton.Left, RawInputModifiers.None);
        await SettleAsync();
    }

    public async Task TypeAsync(string id, string text)
    {
        await ClickAsync(id); // focuses it the way a person does
        if (Find(id) is not TextBox box)
        {
            throw new InvalidOperationException($"'{id}' is not a text box.");
        }

        if (!box.IsFocused)
        {
            box.Focus();
        }

        _window.KeyPressQwerty(PhysicalKey.A, RawInputModifiers.Control); // selects all, then types over it
        _window.KeyReleaseQwerty(PhysicalKey.A, RawInputModifiers.Control);
        _window.KeyTextInput(text);
        await SettleAsync();

        // A vault password field keeps its characters out of Text, which holds the same number of mask characters.
        bool typed = box is Xrypt.App.Controls.SecretTextBox { Secret: not null }
            ? (box.Text?.Length ?? 0) == text.Length
            : (box.Text ?? string.Empty) == text;
        if (!typed)
        {
            throw new InvalidOperationException(
                $"typed into '{id}' but it holds \"{(box.PasswordChar == default ? box.Text : "(hidden)")}\".");
        }
    }

    public async Task SelectAsync(string id, string item, bool navigates = false)
    {
        await WaitForAsync(id, DefaultWait);
        if (Find(id) is not ComboBox combo)
        {
            throw new InvalidOperationException($"'{id}' is not a combo box.");
        }

        int index = combo.Items.Cast<object?>().ToList().FindIndex(i => (i is ContentControl cc ? cc.Content : i)?.ToString() == item);
        if (index < 0)
        {
            throw new InvalidOperationException($"'{id}' has no item \"{item}\".");
        }

        // The keyboard is used, as with Tab and the arrow keys. A closed combo box moves its selection with Up and Down,
        // except the wallet switcher, whose arrows open its list because choosing a wallet starts it; there the arrows
        // move through the list and Enter chooses.
        combo.Focus();
        await SettleAsync();
        for (int guard = 0; guard < 20; guard++)
        {
            if (navigates && TopLevel.GetTopLevel(combo) is null)
            {
                break; // the choice has replaced the screen
            }

            if (!combo.IsDropDownOpen && combo.SelectedIndex == index)
            {
                break;
            }

            int focused = combo.GetRealizedContainers().FirstOrDefault(c => c.IsFocused) is { } entry ? combo.IndexFromContainer(entry) : -1;
            PhysicalKey key = !combo.IsDropDownOpen
                ? (combo.SelectedIndex > index ? PhysicalKey.ArrowUp : PhysicalKey.ArrowDown)
                : focused == index ? PhysicalKey.Enter
                : focused > index ? PhysicalKey.ArrowUp : PhysicalKey.ArrowDown;
            _window.KeyPressQwerty(key, RawInputModifiers.None);
            _window.KeyReleaseQwerty(key, RawInputModifiers.None);
            await SettleAsync();
        }

        if (navigates && TopLevel.GetTopLevel(combo) is null)
        {
            return; // gone with its screen, so nothing is read back; the caller checks the new screen
        }

        if (combo.SelectedIndex != index)
        {
            throw new InvalidOperationException($"'{id}' stayed at item {combo.SelectedIndex}, wanted {index}.");
        }
    }

    public async Task SetCheckedAsync(string id, bool on)
    {
        await WaitForAsync(id, DefaultWait);
        if (Find(id) is not ToggleButton toggle)
        {
            throw new InvalidOperationException($"'{id}' is not a toggle.");
        }

        if (toggle.IsChecked != on)
        {
            await ClickAsync(id);
        }

        if (toggle.IsChecked != on)
        {
            throw new InvalidOperationException($"clicking '{id}' did not set it to {on}.");
        }
    }

    // Text is read through the automation peers of Avalonia, the tree its Windows UI Automation provider serves to screen
    // readers and to the Windows driver. Both drivers read the same thing, so text a screen reader cannot get (an empty
    // accessible name) fails here on Linux as well.

    public async Task<string> ReadTextAsync(string id) => AccessibleText(Peer(await FindShownAsync(id))).Trim();

    public async Task<IReadOnlyList<string>> ReadTextsAsync(string id) => TextElements(Peer(await FindShownAsync(id))).ToList();

    public async Task ScreenshotAsync(string name)
    {
        await SettleAsync(30); // lets the entrances finish, staggered up to about 0.6 s
        Directory.CreateDirectory(_screenshots);
        using var frame = _window.CaptureRenderedFrame();
        frame?.Save(Path.Combine(_screenshots, name + ".png"), Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
    }

    public Task<string> DescribeScreenAsync()
    {
        var sb = new StringBuilder("Visible elements:\n");
        foreach (Control c in _window.GetVisualDescendants().OfType<Control>().Where(IsShown))
        {
            string? id = AutomationProperties.GetAutomationId(c);
            if (!string.IsNullOrEmpty(id))
            {
                string text = AccessibleText(Peer(c)).Trim();
                sb.Append("  ").Append(id).Append(c.IsEffectivelyEnabled ? "" : " (disabled)")
                  .Append(text.Length > 0 ? ": " + (text.Length > 140 ? text[..140] + "…" : text) : "").Append('\n');
            }
        }

        return Task.FromResult(sb.ToString());
    }

    /// <summary>Returns null, because the clipboard of the headless platform lives in this process instead of the system;
    /// the Windows driver checks the real one.</summary>
    public Task<ClipboardContent?> ReadClipboardAsync() => Task.FromResult<ClipboardContent?>(null);

    // Lookup.

    private Control? Find(string id) =>
        _window.GetVisualDescendants().OfType<Control>()
            .FirstOrDefault(c => AutomationProperties.GetAutomationId(c) == id && IsShown(c));

    /// <summary>Returns the control once it is shown, waiting up to <see cref="ReadWait"/>.</summary>
    private async Task<Control> FindShownAsync(string id)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            if (Find(id) is { } c)
            {
                return c;
            }

            if (sw.Elapsed > ReadWait)
            {
                throw new InvalidOperationException($"'{id}' is not on screen.");
            }

            await Task.Delay(50);
        }
    }

    /// <summary>Returns whether a person would see the control: effectively visible, laid out and not faded out, since a
    /// screen leaving through a transition keeps its controls in the tree for a moment.</summary>
    private static bool IsShown(Control c) =>
        c.IsEffectivelyVisible
        && c.Bounds.Width > 0 && c.Bounds.Height > 0
        && c.GetSelfAndVisualAncestors().OfType<Visual>().All(v => v.Opacity > 0.01);

    private static AutomationPeer Peer(Control c) => ControlAutomationPeer.CreatePeerForElement(c);

    /// <summary>Returns the value (text box, combo box), otherwise the accessible name, otherwise the text elements inside.</summary>
    private static string AccessibleText(AutomationPeer peer)
    {
        if (peer.GetProvider<IValueProvider>() is { } value)
        {
            return value.Value ?? string.Empty;
        }

        string name = peer.GetName();
        return name.Length > 0 ? name : string.Join(" ", TextElements(peer));
    }

    /// <summary>Returns the names of the Text elements in the subtree in tree order; hidden parts are not in it.</summary>
    private static IEnumerable<string> TextElements(AutomationPeer peer)
    {
        if (peer.GetAutomationControlType() == AutomationControlType.Text && peer.GetName().Trim() is { Length: > 0 } name)
        {
            yield return name;
        }

        foreach (AutomationPeer child in peer.GetChildren())
        {
            foreach (string text in TextElements(child))
            {
                yield return text;
            }
        }
    }

    private static async Task SettleAsync(int frames = 4)
    {
        for (int i = 0; i < frames; i++)
        {
            await Task.Delay(30);
        }
    }
}
