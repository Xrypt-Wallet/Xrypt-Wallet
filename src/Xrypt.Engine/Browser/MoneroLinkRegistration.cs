using Xrypt.Engine.Files;

namespace Xrypt.Engine.Browser;

/// <summary>
/// Makes this copy of Xrypt the handler for monero: links, for the current user only. Windows gets a URL
/// protocol under HKCU\Software\Classes; Linux gets a desktop entry and a mimeapps.list default. A link
/// then starts Xrypt with the link as its argument, or passes it to the running copy, and the payment
/// request waits in the Send tab for review. macOS is not covered, because the release there is a plain
/// executable rather than an app bundle.
/// </summary>
public static class MoneroLinkRegistration
{
    public const string Scheme = "monero";

    private const string ClassKey = @"Software\Classes\monero";
    private const string CommandKey = ClassKey + @"\shell\open\command";
    private const string UserChoiceKey = @"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\monero\UserChoice";
    private const string UserChoiceLatestKey = @"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\monero\UserChoiceLatest\ProgId";
    private const string DesktopFileName = "xrypt-monero.desktop";
    private const string MimeType = "x-scheme-handler/monero";
    private const int MaxListBytes = 1024 * 1024;

    public static bool IsSupported => OperatingSystem.IsWindows() || OperatingSystem.IsLinux();

    /// <summary>Returns the command Windows runs for a link: the quoted executable with the link as its only argument.</summary>
    public static string WindowsCommand(string executable) => "\"" + executable + "\" \"%1\"";

    /// <summary>Reports whether this copy opens monero: links. The method does not throw; anything unreadable
    /// counts as belonging to another program.</summary>
    public static RegistrationState Status(string executable, BrowserPaths paths, IUserRegistry? registry)
    {
        ArgumentNullException.ThrowIfNull(paths);
        try
        {
            if (OperatingSystem.IsWindows())
            {
                if (registry is null)
                {
                    return RegistrationState.Unsupported;
                }

                string? command = registry.GetValue(CommandKey, string.Empty);
                if (command is null)
                {
                    return RegistrationState.NotRegistered;
                }

                if (!string.Equals(command, WindowsCommand(executable), StringComparison.OrdinalIgnoreCase))
                {
                    return RegistrationState.Elsewhere;
                }

                // Each of these lets the shell run something else for the same links: a missing URL Protocol
                // marker, a COM handler, an MSI Darwin "command" value, DDE, or a different default verb.
                return registry.GetValue(ClassKey, "URL Protocol") is null
                       || registry.GetValue(CommandKey, "command") is not null
                       || registry.GetValue(CommandKey, "DelegateExecute") is not null
                       || registry.GetValue(ClassKey + @"\shell\open\ddeexec", string.Empty) is not null
                       || (registry.GetValue(ClassKey + @"\shell", string.Empty) is { Length: > 0 } verb && !string.Equals(verb, "open", StringComparison.OrdinalIgnoreCase))
                    ? RegistrationState.Elsewhere
                    : RegistrationState.Registered;
            }

            if (OperatingSystem.IsLinux())
            {
                string? handler = DefaultHandler(paths);
                if (handler is null)
                {
                    return RegistrationState.NotRegistered;
                }

                return handler == DesktopFileName && IsOurDesktopFile(paths, executable) ? RegistrationState.Registered : RegistrationState.Elsewhere;
            }

            return RegistrationState.Unsupported;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return RegistrationState.Elsewhere;
        }
    }

    /// <summary>Returns the current monero: link handler as registered (the command on Windows, the desktop
    /// file on Linux), so the app can say what a change replaces. Returns null when there is none or it cannot
    /// be read. The value comes from whoever registered it, so callers clean it before display.</summary>
    public static string? CurrentHandler(BrowserPaths paths, IUserRegistry? registry)
    {
        ArgumentNullException.ThrowIfNull(paths);
        try
        {
            return OperatingSystem.IsWindows() ? registry?.GetValue(CommandKey, string.Empty)
                : OperatingSystem.IsLinux() ? DefaultHandler(paths)
                : null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return null;
        }
    }

    /// <summary>Returns true on Windows when the user chose another app for monero: links in the system
    /// "default apps" settings, which take precedence over the registration made here. An unreadable choice
    /// also returns true.</summary>
    public static bool WindowsUserChoiceOverrides(IUserRegistry? registry)
    {
        if (!OperatingSystem.IsWindows() || registry is null)
        {
            return false;
        }

        try
        {
            return ProgIdOverrides(registry, UserChoiceKey) || ProgIdOverrides(registry, UserChoiceLatestKey);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return true;
        }
    }

    private static bool ProgIdOverrides(IUserRegistry registry, string subKey) =>
        registry.GetValue(subKey, "ProgId") is { Length: > 0 } progId
        && !string.Equals(progId, Scheme, StringComparison.OrdinalIgnoreCase);

    public static void Register(string executable, BrowserPaths paths, IUserRegistry? registry)
    {
        ArgumentNullException.ThrowIfNull(paths);
        if (!BrowserRegistration.IsLocalFullPath(executable))
        {
            throw new ArgumentException("The executable must be a local full path.", nameof(executable));
        }

        if (OperatingSystem.IsWindows())
        {
            if (registry is null)
            {
                throw new PlatformNotSupportedException("Opening monero: links requires the registry on Windows.");
            }

            // "%1" in the command stands for the link, so a path containing % or a quote could be altered by it.
            if (executable.IndexOfAny(['%', '"']) >= 0)
            {
                throw new ArgumentException("The Xrypt folder path contains % or \", which a link command cannot hold. Move Xrypt to a folder with a simpler name.", nameof(executable));
            }

            // The user asked for this change, so a protocol another program registered for this user is replaced.
            registry.DeleteTree(ClassKey);
            registry.SetValue(ClassKey, string.Empty, "URL:Monero payment link");
            registry.SetValue(ClassKey, "URL Protocol", string.Empty);
            registry.SetValue(ClassKey + @"\DefaultIcon", string.Empty, "\"" + executable + "\",0");
            registry.SetValue(CommandKey, string.Empty, WindowsCommand(executable));
            return;
        }

        if (!OperatingSystem.IsLinux())
        {
            throw new PlatformNotSupportedException("Opening monero: links with Xrypt is not available on this system.");
        }

        string desktop = DesktopFilePath(paths);
        OwnerOnlyFolders.CreateMissing(Path.GetDirectoryName(desktop)!, paths.Home); // an existing folder keeps its mode
        string entry = "[Desktop Entry]\nType=Application\nName=Xrypt\nComment=Pay monero: links with Xrypt\n" +
                       "Exec=" + DesktopExec(executable) + "\nTerminal=false\nNoDisplay=true\nMimeType=" + MimeType + ";\n";
        WriteAtomically(desktop, entry, followLink: false);

        // The entry goes in the shared list. A desktop-specific list naming another handler would take
        // precedence, so that line is removed as well; the user asked for the change, as on Windows.
        EditList(MimeAppsPath(paths), _ => true, DesktopFileName);
        foreach (string list in DesktopLists(paths))
        {
            EditList(list, _ => true, null);
        }
    }

    /// <summary>Reverses <see cref="Register"/>. A registration that belongs to another program or another copy
    /// of Xrypt stays in place.</summary>
    public static void Unregister(string executable, BrowserPaths paths, IUserRegistry? registry)
    {
        ArgumentNullException.ThrowIfNull(paths);
        if (OperatingSystem.IsWindows())
        {
            if (registry is not null && Status(executable, paths, registry) == RegistrationState.Registered)
            {
                registry.DeleteTree(ClassKey);
            }

            return;
        }

        // The desktop file belongs to this copy only when it runs this executable; the default that names it goes too.
        if (!OperatingSystem.IsLinux() || !IsOurDesktopFile(paths, executable))
        {
            return;
        }

        // Every line naming the file is removed from every list the default is read from, so none points at a deleted file.
        foreach (string list in DesktopLists(paths).Append(MimeAppsPath(paths)))
        {
            EditList(list, handler => handler == DesktopFileName, null);
        }

        File.Delete(DesktopFilePath(paths));
    }

    internal static string DesktopFilePath(BrowserPaths paths) => Path.Combine(paths.DataHome, "applications", DesktopFileName);

    internal static string MimeAppsPath(BrowserPaths paths) => Path.Combine(paths.ConfigHome, "mimeapps.list");

    /// <summary>Returns the Exec command: the executable quoted as the desktop entry format requires, followed
    /// by the link. A path with characters that would need escaping inside quotes is refused.</summary>
    internal static string DesktopExec(string executable)
    {
        if (executable.IndexOfAny(['"', '`', '$', '\\', '%', '\n', '\r']) >= 0)
        {
            throw new ArgumentException("The Xrypt folder path contains a character a desktop entry cannot hold (\" ` $ \\ %). Move Xrypt to a folder with a simpler name.", nameof(executable));
        }

        return "\"" + executable + "\" %u";
    }

    /// <summary>Returns whether the desktop file this app writes exists as a plain file whose [Desktop Entry]
    /// runs <paramref name="executable"/>, with exactly one Exec key holding this app's command.</summary>
    private static bool IsOurDesktopFile(BrowserPaths paths, string executable)
    {
        string expected;
        try
        {
            expected = DesktopExec(executable);
        }
        catch (ArgumentException)
        {
            return false; // the app writes no desktop file for such a path
        }

        var info = new FileInfo(DesktopFilePath(paths));
        if (!info.Exists || SecureDelete.IsLink(info) || info.Length is 0 or > 64 * 1024)
        {
            return false;
        }

        var execs = new List<string>();
        string? entryType = null;
        bool hiddenOrDbus = false;
        bool inEntry = false;
        foreach (string raw in File.ReadLines(info.FullName))
        {
            string line = raw.Trim();
            if (line.StartsWith('['))
            {
                inEntry = line == "[Desktop Entry]";
                continue;
            }

            if (!inEntry)
            {
                continue;
            }

            switch (KeyOf(line))
            {
                case "Exec":
                    execs.Add(ValueOf(line));
                    break;
                case "Type":
                    entryType = ValueOf(line);
                    break;
                case "Hidden":
                case "DBusActivatable":
                    if (string.Equals(ValueOf(line), "true", StringComparison.OrdinalIgnoreCase) || ValueOf(line) == "1") // GLib also reads "1" as true
                    {
                        hiddenOrDbus = true;
                    }

                    break;
            }
        }

        return execs.Count == 1
               && execs[0] == expected
               && string.Equals(entryType, "Application", StringComparison.Ordinal)
               && !hiddenOrDbus;
    }

    /// <summary>Returns the desktop file that the user's mimeapps.list, or a desktop-specific override, names for monero: links.</summary>
    internal static string? DefaultHandler(BrowserPaths paths)
    {
        foreach (string list in DesktopLists(paths))
        {
            if (ReadDefaultFromMimeApps(list) is { } overridden)
            {
                return overridden;
            }
        }

        return ReadDefaultFromMimeApps(MimeAppsPath(paths));
    }

    /// <summary>Lists the desktop-specific lists in $XDG_CURRENT_DESKTOP order; they are read before the shared one.</summary>
    internal static IEnumerable<string> DesktopLists(BrowserPaths paths)
    {
        if (paths.CurrentDesktop is not { Length: > 0 } desktops)
        {
            yield break;
        }

        foreach (string rawDesktop in desktops.Split(':', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            string fileName = rawDesktop.ToLowerInvariant() + "-mimeapps.list";
            if (fileName.IndexOfAny([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar]) < 0)
            {
                yield return Path.Combine(paths.ConfigHome, fileName);
            }
        }
    }

    private static string? ReadDefaultFromMimeApps(string path)
    {
        var list = new FileInfo(path);
        if (!list.Exists || list.Length is 0 or > MaxListBytes)
        {
            return null; // missing or empty; a pipe or device reports no size and is not opened
        }

        bool inDefaults = false;
        string? lastMatch = null;
        foreach (string raw in File.ReadLines(list.FullName))
        {
            string line = raw.Trim();
            if (line.StartsWith('['))
            {
                inDefaults = line == "[Default Applications]";
                continue;
            }

            if (inDefaults && KeyOf(line) == MimeType)
            {
                lastMatch = FirstHandler(line);
            }
        }

        return lastMatch is { Length: > 0 } ? lastMatch : null;
    }

    private static string FirstHandler(string line) =>
        ValueOf(line).Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? string.Empty;

    /// <summary>
    /// Edits one mimeapps list and leaves all other lines untouched. Each monero: line in any [Default
    /// Applications] group (with or without spaces around "=") whose first handler matches <paramref name="drop"/>
    /// is removed. With <paramref name="desktopFile"/> set, one line naming it goes at the top of the first such
    /// group, which is created when missing. An unchanged list is not rewritten, and a missing list is created
    /// only to hold that line.
    /// </summary>
    private static void EditList(string list, Func<string, bool> drop, string? desktopFile)
    {
        var info = new FileInfo(list);
        if (info.Exists && info.Length > MaxListBytes)
        {
            throw new IOException("mimeapps.list exceeds the size limit for editing.");
        }

        List<string> lines = info.Exists && info.Length > 0 ? File.ReadAllLines(list).ToList() : new List<string>();
        bool changed = false;
        bool inDefaults = false;
        int firstGroup = -1;
        for (int i = 0; i < lines.Count; i++)
        {
            string line = lines[i].Trim();
            if (line.StartsWith('['))
            {
                inDefaults = line == "[Default Applications]";
                if (inDefaults && firstGroup < 0)
                {
                    firstGroup = i;
                }

                continue;
            }

            if (inDefaults && KeyOf(line) == MimeType && drop(FirstHandler(line)))
            {
                lines.RemoveAt(i--);
                changed = true;
            }
        }

        if (desktopFile is not null)
        {
            if (firstGroup < 0)
            {
                if (lines.Count > 0 && lines[^1].Trim().Length > 0)
                {
                    lines.Add(string.Empty);
                }

                lines.Add("[Default Applications]");
                firstGroup = lines.Count - 1;
            }

            lines.Insert(firstGroup + 1, MimeType + "=" + desktopFile + ";");
            changed = true;
        }

        if (!changed)
        {
            return;
        }

        Directory.CreateDirectory(Path.GetDirectoryName(list)!);
        WriteAtomically(list, string.Join('\n', lines) + "\n");
    }

    private static string? KeyOf(string line)
    {
        int eq = line.IndexOf('=');
        return eq > 0 ? line[..eq].Trim() : null;
    }

    private static string ValueOf(string line) => line[(line.IndexOf('=') + 1)..].Trim();

    /// <summary>Replaces a file in one step, readable by this user only. With <paramref name="followLink"/> set
    /// (for example a mimeapps.list linked from a dotfiles folder) the write goes through the link; otherwise a
    /// planted link is deleted first.</summary>
    private static void WriteAtomically(string path, string text, bool followLink = true)
    {
        var info = new FileInfo(path);
        string target;
        if (followLink && info.LinkTarget is not null)
        {
            target = info.ResolveLinkTarget(returnFinalTarget: true)?.FullName ?? path;
        }
        else
        {
            if (!followLink && SecureDelete.IsLink(info))
            {
                File.Delete(path);
            }

            target = path;
        }

        string tmp = target + ".xrypt.tmp";
        RestrictedFiles.WriteAllText(tmp, text);
        File.Move(tmp, target, overwrite: true);
    }
}
