using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Xrypt.Engine.Provisioning;

/// <summary>Describes one CLI archive named in the signed hash list.</summary>
/// <param name="FileName">For example "monero-win-x64-v0.18.5.1.zip".</param>
/// <param name="Platform">For example "win-x64", "linux-armv8", "mac-armv8".</param>
/// <param name="Version">For example "0.18.5.1".</param>
/// <param name="Sha256">The lowercase hex SHA-256 of the archive.</param>
public sealed record MoneroCliArchive(string FileName, string Platform, string Version, string Sha256);

/// <summary>
/// Reads the CLI entries of Monero's signed hash list (getmonero.org/downloads/hashes.txt), whose lines have
/// the form "&lt;sha256&gt;  monero-&lt;platform&gt;-v&lt;version&gt;.(zip|tar.bz2)". Pass only text returned by
/// <see cref="OpenPgp.VerifyClearSigned"/>, since the hashes are as trustworthy as the signature over them and
/// no more. Platforms begin with an OS name Monero builds for, so GUI and source entries ("monero-gui-...",
/// "monero-source-...") do not match and are skipped.
/// </summary>
public static partial class MoneroReleaseList
{
    [GeneratedRegex(@"^(?<sha>[0-9a-f]{64})\s+(?<file>monero-(?<platform>(?:android|freebsd|linux|mac|win)-[a-z0-9]+)-v(?<version>[0-9]+(?:\.[0-9]+){2,3})\.(?:zip|tar\.bz2))$",
        RegexOptions.CultureInvariant)]
    private static partial Regex Entry();

    /// <summary>Returns every CLI archive listed in the verified text.</summary>
    public static IReadOnlyList<MoneroCliArchive> Parse(IEnumerable<string> signedLines)
    {
        ArgumentNullException.ThrowIfNull(signedLines);
        var archives = new List<MoneroCliArchive>();
        foreach (string line in signedLines)
        {
            Match m = Entry().Match(line.Trim());
            if (m.Success)
            {
                archives.Add(new MoneroCliArchive(
                    m.Groups["file"].Value, m.Groups["platform"].Value, m.Groups["version"].Value, m.Groups["sha"].Value));
            }
        }

        return archives;
    }

    /// <summary>Returns the archive for <paramref name="platform"/>.</summary>
    /// <exception cref="InvalidOperationException">The list holds no archive for the platform, or several.</exception>
    public static MoneroCliArchive Select(IEnumerable<string> signedLines, string platform)
    {
        List<MoneroCliArchive> matches = Parse(signedLines).Where(a => a.Platform == platform).ToList();
        return matches.Count switch
        {
            1 => matches[0],
            0 => throw new InvalidOperationException(
                $"Monero's signed release list has no command-line build for this system ({platform})."),
            _ => throw new InvalidOperationException(
                $"Monero's signed release list names more than one build for {platform}. Install monero-wallet-rpc by hand."),
        };
    }

    /// <summary>Returns Monero's name for the platform this app runs on, or null when Monero publishes no
    /// command-line build for it. Windows on ARM uses the x64 build, which Windows runs under emulation.</summary>
    public static string? CurrentPlatform() =>
        PlatformName(
            OperatingSystem.IsWindows() ? OSPlatform.Windows
            : OperatingSystem.IsMacOS() ? OSPlatform.OSX
            : OperatingSystem.IsLinux() ? OSPlatform.Linux
            : OperatingSystem.IsFreeBSD() ? OSPlatform.FreeBSD
            : OSPlatform.Create("other"),
            RuntimeInformation.OSArchitecture);

    /// <summary>Returns Monero's platform name for an OS and CPU, or null when no CLI build exists for them.</summary>
    public static string? PlatformName(OSPlatform os, Architecture arch)
    {
        if (os == OSPlatform.Windows)
        {
            return arch switch
            {
                Architecture.X64 or Architecture.Arm64 => "win-x64",
                Architecture.X86 => "win-x86",
                _ => null,
            };
        }

        if (os == OSPlatform.OSX)
        {
            return arch switch
            {
                Architecture.Arm64 => "mac-armv8",
                Architecture.X64 => "mac-x64",
                _ => null,
            };
        }

        if (os == OSPlatform.Linux)
        {
            return arch switch
            {
                Architecture.X64 => "linux-x64",
                Architecture.Arm64 => "linux-armv8",
                Architecture.Arm => "linux-armv7",
                Architecture.X86 => "linux-x86",
                _ => null,
            };
        }

        if (os == OSPlatform.FreeBSD)
        {
            return arch == Architecture.X64 ? "freebsd-x64" : null;
        }

        return null;
    }

    /// <summary>Returns the wallet-rpc file name inside an archive for <paramref name="platform"/>.</summary>
    public static string WalletRpcFileName(string platform) =>
        platform.StartsWith("win-", StringComparison.Ordinal) ? "monero-wallet-rpc.exe" : "monero-wallet-rpc";
}
