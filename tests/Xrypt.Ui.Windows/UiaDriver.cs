using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Text;
using FlaUI.Core;
using FlaUI.Core.AutomationElements;
using FlaUI.Core.Capturing;
using FlaUI.Core.Conditions;
using FlaUI.Core.Definitions;
using FlaUI.Core.Exceptions;
using FlaUI.Core.Input;
using FlaUI.UIA3;

namespace Xrypt.Ui;

/// <summary>
/// Drives the real Xrypt.exe from outside its process through Windows UI Automation, which screen readers use as well.
/// Elements are found by AutomationId in the raw view of the tree, so containers (a Border with an id) and every text
/// element are visible to the test, beyond the control elements. Actions go through the automation pattern of each
/// control (Invoke, Value, Toggle, SelectionItem, ExpandCollapse), which Avalonia implements with the click or text
/// update of the control itself. The real pointer moves onto each control first, so hover states show in the
/// screenshots and the inactivity auto-lock sees a person at work. The title bar buttons (ids "Shell.*") get a real
/// click instead, because there the system decides whether a click reaches them.
/// </summary>
/// <remarks>
/// FlaUI keeps the active cache request in thread-static state, so an <c>Activate()</c> scope contains no <c>await</c>;
/// otherwise the continuation would run on another thread without it.
/// </remarks>
internal sealed class UiaDriver : IAppDriver
{
    private static readonly TimeSpan DefaultWait = TimeSpan.FromSeconds(90);

    // A read follows a wait or an action, so it waits only for a screen still coming in: its sections rise in one after
    // another (staggered up to about 0.6 s) and can show an element in one query and move or rebuild it under the next.
    private static readonly TimeSpan ReadWait = TimeSpan.FromSeconds(10);
    private readonly UIA3Automation _uia;
    private readonly Window _window;
    private readonly int _processId;
    private readonly string _screenshots;
    private readonly Action<string> _log;
    private readonly CacheRequest _raw;

    public UiaDriver(UIA3Automation uia, Window window, int processId, string screenshots, Action<string> log)
    {
        _uia = uia;
        _window = window;
        _processId = processId;
        _screenshots = screenshots;
        _log = log;

        // The raw view (TrueCondition) is needed because FlaUI searches with the TreeFilter of the active request, and
        // without a request the default is the control view, which leaves out containers and template text.
        _raw = new CacheRequest
        {
            TreeScope = TreeScope.Element,
            TreeFilter = TrueCondition.Default,
            AutomationElementMode = AutomationElementMode.Full,
        };
        var p = uia.PropertyLibrary.Element;
        foreach (var id in new[] { p.AutomationId, p.Name, p.ControlType, p.IsEnabled, p.IsOffscreen, p.BoundingRectangle })
        {
            _raw.Add(id);
        }
    }

    private ConditionFactory Cf => _uia.ConditionFactory;

    // IAppDriver.

    public async Task WaitForAsync(string id, TimeSpan timeout, bool enabled = true) =>
        await WaitForHitAsync(id, timeout, enabled);

    public Task<bool> IsVisibleAsync(string id) => Task.FromResult(Find(id) is not null);

    public async Task ClickAsync(string id)
    {
        // A button can be found enabled and then held again before the press lands: Send now holds for a moment each time
        // it moves or the window comes forward (WalletViewModel.SendNowMoved, WindowActivated), which a press that follows
        // the pointer being placed on it can trigger. The press is tried again once it is enabled again, a few times.
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                await ClickOnceAsync(id);
                return;
            }
            catch (InvalidOperationException ex) when (attempt < 4 && ex.InnerException is ElementNotEnabledException)
            {
                _log($"    click {id}: it was held again before the press, trying again ({attempt})");
            }
        }
    }

    private async Task ClickOnceAsync(string id)
    {
        Hit hit = await WaitForHitAsync(id, DefaultWait, enabled: true);
        PointAt(hit);
        string how = Act(id, () =>
        {
            AutomationElement e = hit.Element;

            // On the title bar the system decides what a click is for (moving the window or pressing the button under the
            // pointer), and only a real click shows that it reaches the button.
            if (id.StartsWith("Shell.", StringComparison.Ordinal))
            {
                Mouse.Click(Center(e.BoundingRectangle));
                return "mouse";
            }

            if (e.Patterns.Invoke.TryGetPattern(out var invoke))
            {
                invoke.Invoke();
                return "invoke";
            }

            if (e.Patterns.SelectionItem.TryGetPattern(out var item))
            {
                item.Select(); // for tab items and radio buttons
                return "select";
            }

            if (e.Patterns.Toggle.TryGetPattern(out var toggle))
            {
                toggle.Toggle();
                return "toggle";
            }

            Mouse.Click(Center(hit.Element.BoundingRectangle)); // no other route is available
            return "mouse";
        });
        _log($"    click {id} ({how})");
        await SettleAsync();
    }

    public async Task TypeAsync(string id, string text)
    {
        Hit hit = await WaitForHitAsync(id, DefaultWait, enabled: true);
        PointAt(hit);
        string now = Act(id, () =>
        {
            AutomationElement e = hit.Element;
            e.Focus(); // as a person clicks into the box first
            var value = e.Patterns.Value.Pattern;
            value.SetValue(text);
            return value.Value.Value ?? string.Empty;
        });
        await SettleAsync();

        // Password boxes (SecretTextBox) accept input through automation but never read it back, so the scenario checks
        // what typing achieved instead (the strength meter, the unlock).
        bool secret = id.Contains("Password", StringComparison.Ordinal);
        if (secret ? now.Length != 0 : now != text)
        {
            throw new InvalidOperationException(secret
                ? $"'{id}' hands its text to UI Automation; a password box must not."
                : $"typed into '{id}' but it holds \"{now}\".");
        }
    }

    public async Task SelectAsync(string id, string item, bool navigates = false)
    {
        Hit hit = await WaitForHitAsync(id, DefaultWait, enabled: true);
        PointAt(hit);
        string Current() => Act(id, () => hit.Element.Patterns.Value.Pattern.Value.Value ?? string.Empty);
        if (Current() == item)
        {
            _log($"    {id} already reads \"{item}\"");
            return;
        }

        // The drop-down is a top-level popup window in the process of the app.
        Act(id, () => hit.Element.Patterns.ExpandCollapse.Pattern.Expand());
        AutomationElement option = await PollAsync(() => FindPopupItem(item), TimeSpan.FromSeconds(15), $"\"{item}\" in the '{id}' drop-down");
        Act(id, () => option.Patterns.SelectionItem.Pattern.Select());
        if (navigates)
        {
            // The choice has replaced the screen, and the combo box and its drop-down went with it.
            try { hit.Element.Patterns.ExpandCollapse.Pattern.Collapse(); } catch (Exception ex) when (IsUiaFailure(ex)) { }
            await SettleAsync();
            return;
        }

        Act(id, () => hit.Element.Patterns.ExpandCollapse.Pattern.Collapse());
        await SettleAsync();
        if (Current() != item)
        {
            throw new InvalidOperationException($"'{id}' reads \"{Current()}\" after selecting \"{item}\".");
        }
    }

    public async Task SetCheckedAsync(string id, bool on)
    {
        Hit hit = await WaitForHitAsync(id, DefaultWait, enabled: true);
        PointAt(hit);
        bool IsOn() => Act(id, () => hit.Element.Patterns.Toggle.Pattern.ToggleState.Value == ToggleState.On);
        if (IsOn() != on)
        {
            Act(id, () => hit.Element.Patterns.Toggle.Pattern.Toggle());
            await SettleAsync();
        }

        if (IsOn() != on)
        {
            throw new InvalidOperationException($"toggling '{id}' did not set it to {on}.");
        }
    }

    public async Task<string> ReadTextAsync(string id) => (await ReadShownAsync(id, AccessibleText)).Trim();

    public async Task<IReadOnlyList<string>> ReadTextsAsync(string id) =>
        await ReadShownAsync<IReadOnlyList<string>>(id, hit => TextElements(hit.Element));

    public async Task ScreenshotAsync(string name)
    {
        await Task.Delay(900); // for the entrances, staggered up to about 0.6 s
        Directory.CreateDirectory(_screenshots);
        using CaptureImage image = Capture.Element(_window);
        image.ToFile(Path.Combine(_screenshots, name + ".png"));
    }

    public Task<string> DescribeScreenAsync()
    {
        var sb = new StringBuilder("Visible elements (UI Automation):\n");
        List<Hit> hits;
        using (_raw.Activate())
        {
            hits = _window.FindAll(TreeScope.Descendants, TrueCondition.Default)
                .Select(ToHit)
                .Where(h => h.Shown && h.Id.Length > 0)
                .ToList();
        }

        foreach (Hit h in hits)
        {
            string text;
            try
            {
                text = AccessibleText(h).Trim();
            }
            catch (Exception ex) when (IsUiaFailure(ex))
            {
                text = "(" + ex.GetType().Name + ")";
            }

            sb.Append("  ").Append(h.Id).Append(" [").Append(h.Type).Append(']')
              .Append(h.Enabled ? string.Empty : " (disabled)")
              .Append(text.Length > 0 ? ": " + (text.Length > 140 ? text[..140] + "…" : text) : string.Empty)
              .Append('\n');
        }

        return Task.FromResult(sb.ToString());
    }

    /// <summary>
    /// Reads the system clipboard through the Win32 API, as any other program sees it (the app renders its data on
    /// request). The marks are the documented clipboard formats of Windows that keep a copy out of clipboard history and
    /// the cloud clipboard.
    /// </summary>
    public async Task<ClipboardContent?> ReadClipboardAsync()
    {
        // Another program may hold the clipboard for a moment, so the read retries instead of failing. Nothing is awaited
        // once it is open, because it has to be closed on the thread that opened it.
        for (int attempt = 0; !OpenClipboard(IntPtr.Zero); attempt++)
        {
            if (attempt == 40)
            {
                throw new InvalidOperationException($"the clipboard stayed open in another program (error {Marshal.GetLastWin32Error()}).");
            }

            await Task.Delay(50);
        }

        try
        {
            string text = ReadClipboardText();
            bool excluded = IsClipboardFormatAvailable(RegisterClipboardFormat("ExcludeClipboardContentFromMonitorProcessing"));
            int? history = ReadClipboardDword("CanIncludeInClipboardHistory");
            int? cloud = ReadClipboardDword("CanUploadToCloudClipboard");
            string marks = $"ExcludeClipboardContentFromMonitorProcessing {(excluded ? "present" : "absent")}, "
                           + $"CanIncludeInClipboardHistory {history?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "absent"}, "
                           + $"CanUploadToCloudClipboard {cloud?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "absent"}";
            return new ClipboardContent(text, excluded && history == 0 && cloud == 0, marks);
        }
        finally
        {
            CloseClipboard();
        }
    }

    private const uint CfUnicodeText = 13;

    private static string ReadClipboardText()
    {
        IntPtr data = IsClipboardFormatAvailable(CfUnicodeText) ? GetClipboardData(CfUnicodeText) : IntPtr.Zero;
        IntPtr p = data == IntPtr.Zero ? IntPtr.Zero : GlobalLock(data);
        if (p == IntPtr.Zero)
        {
            return string.Empty;
        }

        try
        {
            return Marshal.PtrToStringUni(p) ?? string.Empty;
        }
        finally
        {
            GlobalUnlock(data);
        }
    }

    /// <summary>Reads a DWORD-valued clipboard format, or returns null when the clipboard does not carry it.</summary>
    private static int? ReadClipboardDword(string format)
    {
        uint id = RegisterClipboardFormat(format);
        IntPtr data = id != 0 && IsClipboardFormatAvailable(id) ? GetClipboardData(id) : IntPtr.Zero;
        IntPtr p = data == IntPtr.Zero || GlobalSize(data) < 4 ? IntPtr.Zero : GlobalLock(data);
        if (p == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            return Marshal.ReadInt32(p);
        }
        finally
        {
            GlobalUnlock(data);
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool OpenClipboard(IntPtr owner);

    [DllImport("user32.dll")]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll")]
    private static extern bool IsClipboardFormatAvailable(uint format);

    [DllImport("user32.dll")]
    private static extern IntPtr GetClipboardData(uint format);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "RegisterClipboardFormatW")]
    private static extern uint RegisterClipboardFormat(string name);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalLock(IntPtr memory);

    [DllImport("kernel32.dll")]
    private static extern bool GlobalUnlock(IntPtr memory);

    [DllImport("kernel32.dll")]
    private static extern nuint GlobalSize(IntPtr memory);

    // Lookup.

    /// <summary>Holds one element with the properties read in the same round trip, from the cache.</summary>
    private sealed record Hit(AutomationElement Element, string Id, string Name, ControlType Type, bool Enabled, bool Shown);

    private static Hit ToHit(AutomationElement e)
    {
        Rectangle r = e.Properties.BoundingRectangle.ValueOrDefault;
        return new Hit(
            e,
            e.Properties.AutomationId.ValueOrDefault ?? string.Empty,
            e.Properties.Name.ValueOrDefault ?? string.Empty,
            e.Properties.ControlType.ValueOrDefault,
            e.Properties.IsEnabled.ValueOrDefault,
            !e.Properties.IsOffscreen.ValueOrDefault && r.Width > 0 && r.Height > 0);
    }

    /// <summary>Returns the first shown element with this id. Hidden controls are absent from the tree (Avalonia leaves out
    /// subtrees with IsVisible=false), and IsOffscreen and an empty box rule out the rest.</summary>
    private Hit? Find(string id)
    {
        try
        {
            using (_raw.Activate())
            {
                return _window.FindAll(TreeScope.Descendants, Cf.ByAutomationId(id)).Select(ToHit).FirstOrDefault(h => h.Shown);
            }
        }
        catch (Exception ex) when (IsUiaFailure(ex))
        {
            return null; // the element went away mid-query on a screen change, so it counts as absent
        }
    }

    /// <summary>Reads an element once it is shown. An element that is not shown yet, or that UI Automation reports as
    /// changed or gone under the read, is looked up again until <see cref="ReadWait"/> runs out.</summary>
    private async Task<T> ReadShownAsync<T>(string id, Func<Hit, T> read)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            if (Find(id) is { } hit)
            {
                try
                {
                    return read(hit);
                }
                catch (Exception ex) when (IsUiaFailure(ex) && sw.Elapsed <= ReadWait)
                {
                    // the element went away under the read; look it up again
                }
                catch (Exception ex) when (IsUiaFailure(ex))
                {
                    throw new InvalidOperationException($"'{id}': {ex.GetType().Name}: {ex.Message}", ex);
                }
            }
            else if (sw.Elapsed > ReadWait)
            {
                throw new InvalidOperationException($"'{id}' is not on screen.");
            }

            await Task.Delay(150);
        }
    }

    private async Task<Hit> WaitForHitAsync(string id, TimeSpan timeout, bool enabled)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            Hit? hit = Find(id);
            if (hit is not null && (!enabled || hit.Enabled))
            {
                return hit;
            }

            if (sw.Elapsed > timeout)
            {
                throw new TimeoutException(hit is null
                    ? $"'{id}' did not appear within {timeout.TotalSeconds:0}s."
                    : $"'{id}' stayed disabled for {timeout.TotalSeconds:0}s.");
            }

            await Task.Delay(150);
        }
    }

    private AutomationElement? FindPopupItem(string name)
    {
        using (_raw.Activate())
        {
            foreach (AutomationElement top in _uia.GetDesktop().FindAllChildren(Cf.ByProcessId(_processId)))
            {
                AutomationElement? item = top.FindFirst(TreeScope.Descendants, Cf.ByControlType(ControlType.ListItem).And(Cf.ByName(name)));
                if (item is not null)
                {
                    return item;
                }
            }
        }

        return null;
    }

    /// <summary>Returns the value of a text box or combo box, otherwise the accessible name, otherwise the text elements
    /// inside, the same rule the headless driver applies to the automation peers of Avalonia.</summary>
    private string AccessibleText(Hit hit)
    {
        if (hit.Type is ControlType.Edit or ControlType.ComboBox && hit.Element.Patterns.Value.TryGetPattern(out var value))
        {
            return value.Value.Value ?? string.Empty;
        }

        string name = hit.Element.Properties.Name.ValueOrDefault ?? string.Empty; // read live instead of from the cache
        return name.Length > 0 ? name : string.Join(" ", TextElements(hit.Element));
    }

    /// <summary>Returns the names of the Text elements in the subtree (raw view) in tree order.</summary>
    private List<string> TextElements(AutomationElement root)
    {
        using (_raw.Activate())
        {
            return root.FindAll(TreeScope.Subtree, Cf.ByControlType(ControlType.Text))
                .Select(ToHit)
                .Where(h => h.Shown)
                .Select(h => h.Name.Trim())
                .Where(s => s.Length > 0)
                .ToList();
        }
    }

    // Helpers.

    /// <summary>Scrolls the element into view and puts the real pointer on it, on a best-effort basis.</summary>
    private static void PointAt(Hit hit)
    {
        try
        {
            if (hit.Element.Patterns.ScrollItem.TryGetPattern(out var scroll))
            {
                scroll.ScrollIntoView();
            }

            Mouse.MoveTo(Center(hit.Element.BoundingRectangle));
        }
        catch (Exception ex) when (IsUiaFailure(ex))
        {
            // The move is cosmetic.
        }
    }

    private static Point Center(Rectangle r) => new(r.Left + (r.Width / 2), r.Top + (r.Height / 2));

    /// <summary>Runs a UI Automation call. Failures surface as InvalidOperationException naming the element, the type the
    /// retry loops of the scenario expect.</summary>
    private static T Act<T>(string id, Func<T> call)
    {
        try
        {
            return call();
        }
        catch (Exception ex) when (IsUiaFailure(ex))
        {
            throw new InvalidOperationException($"'{id}': {ex.GetType().Name}: {ex.Message}", ex);
        }
    }

    private static void Act(string id, Action call) => Act(id, () =>
    {
        call();
        return true;
    });

    /// <summary>Returns whether this is what UI Automation throws when an element changed or went away under a call (the
    /// "not supported" exceptions of FlaUI derive from FlaUIException).</summary>
    private static bool IsUiaFailure(Exception ex) =>
        ex is COMException or FlaUIException or System.NotSupportedException or TimeoutException or ArgumentException;

    private static async Task<T> PollAsync<T>(Func<T?> probe, TimeSpan timeout, string what)
        where T : class
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            if (probe() is { } found)
            {
                return found;
            }

            await Task.Delay(150);
        }

        throw new TimeoutException($"{what} did not appear within {timeout.TotalSeconds:0}s.");
    }

    private static Task SettleAsync() => Task.Delay(250);
}
