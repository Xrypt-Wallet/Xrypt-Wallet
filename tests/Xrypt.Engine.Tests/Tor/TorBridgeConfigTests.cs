using System.Text;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Tor;
using Xunit;

namespace Xrypt.Engine.Tests.Tor;

/// <summary>Covers how a choice of bridges becomes the torrc of a start: the bridges built into the installed Tor or the
/// pasted lines, the transports they need, and the refusals when the tor in use cannot serve them.</summary>
public sealed class TorBridgeConfigTests
{
    private const string Fp = "D9A82D2F9C2F65A18407B1D2B764F130847F8B5D";
    private const string Cert = "bjRaMrr1BRiAW8IE9U5z27fQaYgOhX1UCmOpg2pFpoMvo6ZgQMzLsaTzzQNTlm7hNcb+Sg";
    private const string Obfs4 = "obfs4 192.0.2.10:443 " + Fp + " cert=" + Cert + " iat-mode=0";
    private const string Webtunnel = "webtunnel [2001:db8::5]:443 " + Fp + " url=https://bridge.example.org/abc ver=0.0.1";
    private const string Snowflake = "snowflake 192.0.2.3:80 " + Fp;

    private static TorTransportSet RealSet(string json = RealPtConfig.Linux)
    {
        (HashSet<string> available, Dictionary<string, IReadOnlyList<string>> builtIn) = TorTransports.Parse(Encoding.UTF8.GetBytes(json));
        return new TorTransportSet("/opt/xrypt/tor/v16.0.4/pluggable_transports/lyrebird", available, builtIn);
    }

    private static TorBridgeConfig? Installed(string mode, params string[] pasted) =>
        TorBridgeConfig.Resolve(mode, pasted, installed: true, () => RealSet(), () => true);

    [Fact]
    public void TheRealBundleOffersFourTransportsAndThreeBuiltInTypes()
    {
        foreach (string json in new[] { RealPtConfig.Linux, RealPtConfig.Windows })
        {
            TorTransportSet set = RealSet(json);
            Assert.Equal(["meek_lite", "obfs4", "snowflake", "webtunnel"], set.Available.Order(StringComparer.Ordinal));
            Assert.Equal(7, set.BuiltIn["obfs4"].Count);
            Assert.Equal(2, set.BuiltIn["snowflake"].Count);
            Assert.Single(set.BuiltIn["meek"]);
        }
    }

    [Fact]
    public void ObfsFourBuiltInWritesItsBridgesAndOnePluginLine()
    {
        TorBridgeConfig config = Installed(TorBridgeConfig.Obfs4)!;
        Assert.Equal(7, config.Bridges.Count);
        Assert.True(config.UsesTransports);

        string linux = config.Torrc(windows: false);
        string[] lines = linux.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal("UseBridges 1", lines[0]);
        Assert.Equal("ClientTransportPlugin obfs4 exec ./pluggable_transports/lyrebird", lines[1]);
        Assert.All(lines[2..], l => Assert.StartsWith("Bridge obfs4 ", l, StringComparison.Ordinal));
        Assert.Equal(9, lines.Length);
        Assert.DoesNotContain("ClientUseIPv6", linux, StringComparison.Ordinal);
        Assert.EndsWith("\n", linux, StringComparison.Ordinal);

        Assert.Contains("ClientTransportPlugin obfs4 exec pluggable_transports\\lyrebird.exe\n", config.Torrc(windows: true), StringComparison.Ordinal);
    }

    [Fact]
    public void SnowflakeAndMeekUseTheirOwnLines()
    {
        string snowflake = Installed(TorBridgeConfig.Snowflake)!.Torrc(false);
        Assert.Contains("ClientTransportPlugin snowflake exec ./pluggable_transports/lyrebird\n", snowflake, StringComparison.Ordinal);
        Assert.DoesNotContain("obfs4", snowflake, StringComparison.Ordinal);
        Assert.Equal(2, snowflake.Split('\n').Count(l => l.StartsWith("Bridge snowflake ", StringComparison.Ordinal)));

        string meek = Installed(TorBridgeConfig.Meek)!.Torrc(true);
        Assert.Contains("ClientTransportPlugin meek_lite exec pluggable_transports\\lyrebird.exe\n", meek, StringComparison.Ordinal);
        Assert.Contains("Bridge meek_lite 192.0.2.20:80 url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net utls=HelloRandomizedALPN\n", meek, StringComparison.Ordinal);
    }

    [Fact]
    public void PastedLinesGetPluginLinesOnlyForTheTransportsInUse()
    {
        string torrc = Installed(TorBridgeConfig.Custom, Obfs4, Webtunnel, Snowflake, "192.0.2.31:9001")!.Torrc(false);
        Assert.Equal(
            "UseBridges 1\n" +
            "ClientTransportPlugin obfs4,webtunnel exec ./pluggable_transports/lyrebird\n" +
            "ClientTransportPlugin snowflake exec ./pluggable_transports/lyrebird\n" +
            "ClientUseIPv6 1\n" +
            "Bridge " + Obfs4 + "\n" +
            "Bridge " + Webtunnel + "\n" +
            "Bridge " + Snowflake + "\n" +
            "Bridge 192.0.2.31:9001\n",
            torrc);
    }

    [Fact]
    public void BridgesWithoutATransportWorkWithAnyTorAndNeedNoPlugin()
    {
        TorBridgeConfig config = TorBridgeConfig.Resolve(TorBridgeConfig.Custom, ["192.0.2.31:9001 " + Fp, "[2001:db8::7]:443"],
            installed: false, () => throw new InvalidOperationException("not asked"), () => false)!;
        Assert.False(config.UsesTransports);
        Assert.Equal("UseBridges 1\nClientUseIPv6 1\nBridge 192.0.2.31:9001 " + Fp + "\nBridge [2001:db8::7]:443\n", config.Torrc(false));

        string ipv4Only = TorBridgeConfig.Resolve(TorBridgeConfig.Custom, ["192.0.2.31:9001"], false, () => null, () => false)!.Torrc(false);
        Assert.DoesNotContain("ClientUseIPv6", ipv4Only, StringComparison.Ordinal);
        Assert.DoesNotContain("ClientTransportPlugin", ipv4Only, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(TorBridgeConfig.Obfs4)]
    [InlineData(TorBridgeConfig.Snowflake)]
    [InlineData(TorBridgeConfig.Meek)]
    public void TheUsersOwnTorGetsNoTransport(string mode)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => TorBridgeConfig.Resolve(mode, [], false, () => RealSet(), () => true));
        Assert.Equal("Bridges with a transport need the Tor that Xrypt installs. Press Download & install, or use bridges without a transport.", ex.Message);

        ex = Assert.Throws<InvalidOperationException>(() => TorBridgeConfig.Resolve(TorBridgeConfig.Custom, ["192.0.2.31:9001", Obfs4], false, () => RealSet(), () => true));
        Assert.Equal(TorBridgeConfig.OwnTorRefused, ex.Message);
    }

    [Fact]
    public void AnInstallWithoutTransportsOrWithChangedOnesIsRefused()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => TorBridgeConfig.Resolve(TorBridgeConfig.Obfs4, [], true, () => null, () => false));
        Assert.Equal("This install of Tor has no bridge transports. Press Download & install to add them.", ex.Message);

        ex = Assert.Throws<InvalidOperationException>(() => TorBridgeConfig.Resolve(TorBridgeConfig.Custom, [Snowflake], true, () => null, () => true));
        Assert.Equal(TorBridgeConfig.InstallChanged, ex.Message);
    }

    [Fact]
    public void ATypeTheBundleLacksIsRefusedByName()
    {
        // An older bundle that ran Snowflake with a program of its own, and lists no meek bridge.
        string older = RealPtConfig.Linux
            .Replace("\"snowflake\": \"ClientTransportPlugin snowflake exec ${pt_path}lyrebird\"", "\"snowflake\": \"ClientTransportPlugin snowflake exec ${pt_path}snowflake-client\"", StringComparison.Ordinal)
            .Replace("\"meek\" : [", "\"meek-azure\" : [", StringComparison.Ordinal);
        TorTransportSet set = RealSet(older);
        Assert.DoesNotContain("snowflake", set.Available);

        var ex = Assert.Throws<InvalidOperationException>(() => TorBridgeConfig.Resolve(TorBridgeConfig.Snowflake, [], true, () => set, () => true));
        Assert.Equal("Snowflake is not in this install of Tor. Pick another type or install a newer Tor.", ex.Message);
        ex = Assert.Throws<InvalidOperationException>(() => TorBridgeConfig.Resolve(TorBridgeConfig.Meek, [], true, () => set, () => true));
        Assert.Equal("meek is not in this install of Tor. Pick another type or install a newer Tor.", ex.Message);
        ex = Assert.Throws<InvalidOperationException>(() => TorBridgeConfig.Resolve(TorBridgeConfig.Custom, [Snowflake], true, () => set, () => true));
        Assert.Equal("snowflake is not in this install of Tor. Pick another type or install a newer Tor.", ex.Message);
        Assert.NotNull(TorBridgeConfig.Resolve(TorBridgeConfig.Obfs4, [], true, () => set, () => true));
    }

    [Fact]
    public void BuiltInLinesThatFailTheCheckAreSkipped()
    {
        var set = new TorTransportSet("/x/lyrebird", new HashSet<string> { "obfs4" }, new Dictionary<string, IReadOnlyList<string>>
        {
            ["obfs4"] = [Obfs4, "obfs4 192.0.2.11:443 " + Fp + " cert=" + Cert + "\nUseBridges 0", Snowflake, "obfs4 192.0.2.12:443"],
        });
        TorBridgeConfig config = TorBridgeConfig.Resolve(TorBridgeConfig.Obfs4, [], true, () => set, () => true)!;
        Assert.Equal([Obfs4], config.Bridges.Select(b => b.Line));

        var none = new TorTransportSet("/x/lyrebird", new HashSet<string> { "obfs4" }, new Dictionary<string, IReadOnlyList<string>>
        {
            ["obfs4"] = ["obfs4 192.0.2.12:443"],
        });
        var ex = Assert.Throws<InvalidOperationException>(() => TorBridgeConfig.Resolve(TorBridgeConfig.Obfs4, [], true, () => none, () => true));
        Assert.StartsWith("obfs4 is not in this install of Tor.", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("obfs5")]
    public void NoChoiceMeansNoBridges(string? mode) =>
        Assert.Null(TorBridgeConfig.Resolve(mode, [Obfs4], true, () => throw new InvalidOperationException("not asked"), () => true));

    [Fact]
    public void StoredLinesAreCheckedAgainAtEveryStart()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => Installed(TorBridgeConfig.Custom, Obfs4, "obfs4 192.0.2.10:443\nUseBridges 0"));
        Assert.StartsWith("Line 2: ", ex.Message, StringComparison.Ordinal);
        ex = Assert.Throws<InvalidOperationException>(() => Installed(TorBridgeConfig.Custom));
        Assert.Equal("Paste at least one bridge.", ex.Message);
    }

    [Fact]
    public void ABadOrHugeConfigGivesNoTransportsAndNoBridges()
    {
        foreach (string json in new[] { "{not json", "[]", "null", "{\"pluggableTransports\":\"x\",\"bridges\":[]}",
                     "{\"pluggableTransports\":{\"lyrebird\":\"ClientTransportPlugin obfs4 exec ${pt_path}lyrebird -enableLogging\"}}",
                     "{\"pluggableTransports\":{\"lyrebird\":\"ClientTransportPlugin obfs4 exec /usr/bin/lyrebird\"}}" })
        {
            (HashSet<string> available, Dictionary<string, IReadOnlyList<string>> builtIn) = TorTransports.Parse(Encoding.UTF8.GetBytes(json));
            Assert.Empty(available);
            Assert.Empty(builtIn);
        }

        byte[] huge = Encoding.UTF8.GetBytes(RealPtConfig.Linux + new string(' ', TorTransports.MaxConfigBytes));
        Assert.Empty(TorTransports.Parse(huge).Available);
    }
}
