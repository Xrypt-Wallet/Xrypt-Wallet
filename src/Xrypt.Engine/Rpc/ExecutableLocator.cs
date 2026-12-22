namespace Xrypt.Engine.Rpc;

/// <summary>
/// Turns a bare executable name into an absolute path as a shell would, and guards the launch so that wallet-rpc
/// starts only from an existing fully qualified path. Given a bare or relative name, Process.Start would search the
/// current directory and other places the user never picked.
/// </summary>
public static class ExecutableLocator
{
    /// <summary>Gets the wallet-rpc file name for the current platform.</summary>
    public static string WalletRpcFileName => OperatingSystem.IsWindows() ? "monero-wallet-rpc.exe" : "monero-wallet-rpc";

    /// <summary>
    /// Returns the first existing <paramref name="fileName"/> in the directories listed in
    /// <paramref name="pathVariable"/> (PATH syntax), or null. Empty and relative entries are skipped, since a relative
    /// entry resolves against the current directory, the very lookup this method avoids.
    /// </summary>
    public static string? FindOnPath(string fileName, string? pathVariable)
    {
        if (string.IsNullOrWhiteSpace(fileName) || string.IsNullOrEmpty(pathVariable))
        {
            return null;
        }

        foreach (string entry in pathVariable.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            string folder = entry.Trim().Trim('"');
            if (folder.Length == 0 || !Path.IsPathFullyQualified(folder))
            {
                continue;
            }

            folder = Path.GetFullPath(folder); // without "..", which the check of a program's location refuses

            // Path.Combine returns fileName unchanged when it is rooted ("C:x.exe" on Windows), so the result is
            // checked again and only a fully qualified match is returned.
            string candidate = Path.Combine(folder, fileName);
            if (Path.IsPathFullyQualified(candidate) && File.Exists(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    /// <summary>
    /// Returns the executable location the user entered, in the form the launcher uses. A fully qualified path is
    /// kept, and a bare file name ("monero-wallet-rpc") is looked up on PATH as a shell would. Anything else, such as a
    /// relative path or a name not found on PATH, is returned unchanged so that <see cref="EnsureLaunchable"/> rejects
    /// it and quotes the user's own text.
    /// </summary>
    public static string ResolveConfigured(string? configured, string? pathVariable)
    {
        string location = (configured ?? string.Empty).Trim().Trim('"');
        if (location.Length == 0 || Path.IsPathFullyQualified(location))
        {
            return location;
        }

        bool isBareName = location.IndexOf('/') < 0 && location.IndexOf(Path.DirectorySeparatorChar) < 0;
        return (isBareName ? FindOnPath(location, pathVariable) : null) ?? location;
    }

    /// <summary>
    /// Throws <see cref="FileNotFoundException"/> unless <paramref name="path"/> is a fully qualified path to an
    /// existing file. Process.Start resolves any other value by searching the program folder, the current directory
    /// and PATH in turn, so a relative name could launch a planted file from wherever the program was started and hand
    /// it the seed.
    /// </summary>
    public static void EnsureLaunchable(string? path)
    {
        // The example points into the user's own profile, because a folder created directly under C:\ is writable by
        // every account on the computer.
        string example = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "monero", "monero-wallet-rpc.exe")
            : "/usr/bin/monero-wallet-rpc";
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new FileNotFoundException(
                "monero-wallet-rpc is not installed by Xrypt and not on PATH. Install the official Monero CLI tools, then enter its full path in Settings.");
        }

        if (!Path.IsPathFullyQualified(path))
        {
            throw new FileNotFoundException(
                $"'{path}' is not a full path. Enter the full path to monero-wallet-rpc in Settings (for example {example}).", path);
        }

        if (!File.Exists(path))
        {
            throw new FileNotFoundException(
                $"There is no monero-wallet-rpc at '{path}'. Download the official Monero CLI tools, then enter its path in Settings.", path);
        }
    }
}
