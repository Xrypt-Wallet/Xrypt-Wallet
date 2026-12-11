using System.Text;
using Xrypt.Engine.Provisioning;

namespace Xrypt.Engine.Tor;

/// <summary>
/// The bridges one start of tor uses, resolved from the user's choice and the installed Tor (<see cref="Resolve"/>), and
/// the torrc text that carries them (<see cref="Torrc"/>). <see cref="TorProcess"/> writes that text to the file it
/// passes as <c>-f</c>, never to the command line, where another account could read it.
/// </summary>
public sealed class TorBridgeConfig
{
    /// <summary>The bridge choices kept in the settings (TorBridgeMode).</summary>
    public const string None = "";

    public const string Obfs4 = "obfs4";
    public const string Snowflake = "snowflake";
    public const string Meek = "meek";

    /// <summary>The lines the user pasted (TorBridges).</summary>
    public const string Custom = "custom";

    /// <summary>Every choice, in the order the bridge panel lists them.</summary>
    public static readonly IReadOnlyList<string> Modes = [None, Obfs4, Snowflake, Meek, Custom];

    /// <summary>The refusal of a transport for a tor Xrypt did not install, which it cannot verify.</summary>
    public const string OwnTorRefused =
        "Bridges with a transport need the Tor that Xrypt installs. Press Download & install, or use bridges without a transport.";

    /// <summary>The refusal of bridges with a transport for a Tor installed before the transports were.</summary>
    public const string NoTransports = "This install of Tor has no bridge transports. Press Download & install to add them.";

    /// <summary>The refusal of an install whose transports no longer match its record (the text a changed tor gets).</summary>
    public const string InstallChanged =
        "The installed tor no longer matches what Xrypt installed and verified, so it was not started. Reinstall Tor from Settings.";

    /// <summary>The transports the bundle runs with one ClientTransportPlugin line; snowflake has a line of its own.</summary>
    private static readonly string[] LyrebirdGroup = ["obfs4", "meek_lite", "webtunnel"];

    internal TorBridgeConfig(IReadOnlyList<TorBridgeLine> bridges) => Bridges = bridges;

    /// <summary>Gets the bridges, at least one.</summary>
    public IReadOnlyList<TorBridgeLine> Bridges { get; }

    /// <summary>Gets whether a bridge needs a transport, which runs lyrebird from tor's own folder.</summary>
    public bool UsesTransports => Bridges.Any(b => b.Transport.Length > 0);

    /// <summary>Returns the name the panel and the messages use for a built-in choice ("obfs4", "Snowflake",
    /// "meek").</summary>
    public static string DisplayName(string mode) => mode switch
    {
        Snowflake => "Snowflake",
        _ => mode,
    };

    /// <summary>
    /// Returns the torrc text: <c>UseBridges 1</c>, a <c>ClientTransportPlugin</c> line for the transports in use, grouped
    /// as the bundle groups them (obfs4, meek_lite and webtunnel in one, snowflake in another), <c>ClientUseIPv6 1</c> only
    /// with an IPv6 bridge, and one <c>Bridge</c> line per bridge. tor splits an <c>exec</c> line on spaces and has no
    /// quoting, so lyrebird is named by a path relative to tor's own folder, which is tor's working directory while a
    /// transport is in use: <c>./pluggable_transports/lyrebird</c>, or <c>pluggable_transports\lyrebird.exe</c> on
    /// Windows.
    /// </summary>
    /// <param name="windows">Whether the text is for Windows; given so that a test on any system can check both.</param>
    public string Torrc(bool windows)
    {
        string lyrebird = windows
            ? TorTransports.FolderName + "\\lyrebird.exe"
            : "./" + TorTransports.FolderName + "/lyrebird";
        var used = Bridges.Select(b => b.Transport).Where(t => t.Length > 0).ToHashSet(StringComparer.Ordinal);
        var text = new StringBuilder("UseBridges 1\n");
        string[] lyrebirdGroup = LyrebirdGroup.Where(used.Contains).ToArray();
        if (lyrebirdGroup.Length > 0)
        {
            text.Append("ClientTransportPlugin ").Append(string.Join(',', lyrebirdGroup)).Append(" exec ").Append(lyrebird).Append('\n');
        }

        if (used.Contains("snowflake"))
        {
            text.Append("ClientTransportPlugin snowflake exec ").Append(lyrebird).Append('\n');
        }

        if (Bridges.Any(b => b.IsIPv6))
        {
            text.Append("ClientUseIPv6 1\n");
        }

        foreach (TorBridgeLine bridge in Bridges)
        {
            text.Append("Bridge ").Append(bridge.Line).Append('\n');
        }

        return text.ToString();
    }

    /// <summary>
    /// Returns the bridges for a start of <paramref name="torBinary"/>, or null when none are chosen. Built-in bridges are
    /// read from the verified <c>pt_config.json</c> of the installed Tor at every start; pasted lines are checked again.
    /// Bridges with a transport need the Tor that Xrypt installs, with its transports present and unchanged. Nothing
    /// falls back: a choice that cannot be served throws, and tor is not started.
    /// </summary>
    /// <param name="mode">One of <see cref="Modes"/>; any other value means none.</param>
    /// <param name="pasted">The pasted lines, used for <see cref="Custom"/>.</param>
    /// <exception cref="InvalidOperationException">The choice cannot be served; the message says why and is meant for the
    /// user.</exception>
    public static TorBridgeConfig? Resolve(string? mode, IReadOnlyList<string>? pasted, string torBinary) =>
        Resolve(mode, pasted, TorInstaller.IsInstallerManaged(torBinary),
            () => TorInstaller.TransportsFor(torBinary), () => TorInstaller.RecordsTransports(torBinary));

    /// <summary>Works like <see cref="Resolve(string?, IReadOnlyList{string}?, string)"/> with the facts about the tor
    /// given (tests).</summary>
    internal static TorBridgeConfig? Resolve(string? mode, IReadOnlyList<string>? pasted, bool installed,
        Func<TorTransportSet?> transports, Func<bool> recordsTransports)
    {
        TorTransportSet Transports()
        {
            if (!installed)
            {
                throw new InvalidOperationException(OwnTorRefused);
            }

            return transports() ?? throw new InvalidOperationException(recordsTransports() ? InstallChanged : NoTransports);
        }

        switch (mode)
        {
            case Obfs4 or Snowflake or Meek:
            {
                TorTransportSet set = Transports();
                string transport = TorTransports.TransportOf(mode);
                var lines = new List<TorBridgeLine>();
                if (set.Available.Contains(transport) && set.BuiltIn.TryGetValue(mode, out IReadOnlyList<string>? builtIn))
                {
                    foreach (string line in builtIn)
                    {
                        if (TorBridgeLines.ParseLine(line, out _) is { } bridge && bridge.Transport == transport
                            && !lines.Exists(l => l.Line == bridge.Line))
                        {
                            lines.Add(bridge);
                        }
                    }
                }

                return lines.Count > 0
                    ? new TorBridgeConfig(lines)
                    : throw new InvalidOperationException($"{DisplayName(mode)} is not in this install of Tor. Pick another type or install a newer Tor.");
            }

            case Custom:
            {
                TorBridgeLinesResult parsed = TorBridgeLines.Parse(string.Join('\n', pasted ?? []));
                if (!parsed.Ok)
                {
                    throw new InvalidOperationException(parsed.Errors.Count > 0 ? parsed.Errors[0] : "Paste at least one bridge.");
                }

                string[] needed = parsed.Lines.Select(l => l.Transport).Where(t => t.Length > 0).Distinct(StringComparer.Ordinal).ToArray();
                if (needed.Length > 0)
                {
                    TorTransportSet set = Transports();
                    if (needed.FirstOrDefault(t => !set.Available.Contains(t)) is { } missing)
                    {
                        throw new InvalidOperationException($"{missing} is not in this install of Tor. Pick another type or install a newer Tor.");
                    }
                }

                return new TorBridgeConfig(parsed.Lines);
            }

            default:
                return null;
        }
    }
}
