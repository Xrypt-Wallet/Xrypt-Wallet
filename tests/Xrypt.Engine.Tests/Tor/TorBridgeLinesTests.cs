using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Tor;
using Xunit;

namespace Xrypt.Engine.Tests.Tor;

/// <summary>Covers the bridge-line check: what tor's Bridge option takes as one bridge passes, normalized, and nothing that
/// could add an option, a line, a comment or an escape to the torrc does.</summary>
public sealed class TorBridgeLinesTests
{
    private const string Fp = "D9A82D2F9C2F65A18407B1D2B764F130847F8B5D";
    private const string Cert = "bjRaMrr1BRiAW8IE9U5z27fQaYgOhX1UCmOpg2pFpoMvo6ZgQMzLsaTzzQNTlm7hNcb+Sg";
    private const string Obfs4 = "obfs4 192.0.2.10:443 " + Fp + " cert=" + Cert + " iat-mode=0";

    private static IEnumerable<string> BuiltInLines(string json)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        foreach (JsonProperty type in doc.RootElement.GetProperty("bridges").EnumerateObject())
        {
            foreach (JsonElement line in type.Value.EnumerateArray())
            {
                yield return line.GetString()!;
            }
        }
    }

    [Fact]
    public void TheFixturesAreTheFilesOfTheSignedBundle()
    {
        Assert.Equal("2f7cf039710e96b70ea7d45473b905f9a6ce9a8b65e9f03e2507135ae8c75407",
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(RealPtConfig.Linux))).ToLowerInvariant());
        Assert.Equal("3f11d303c30191b3b1d382b9badd882d87fd87550d061f7d25a1b31226fc9b75",
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(RealPtConfig.Windows))).ToLowerInvariant());
    }

    [Fact]
    public void EveryBuiltInLineOfTheRealBundleIsAcceptedAsItIs()
    {
        string[] lines = [.. BuiltInLines(RealPtConfig.Linux)];
        Assert.Equal(10, lines.Length); // 7 obfs4, 1 meek, 2 Snowflake
        foreach (string line in lines)
        {
            TorBridgeLine? bridge = TorBridgeLines.ParseLine(line, out string? error);
            Assert.True(bridge is not null, line + ": " + error);
            Assert.Equal(line, bridge.Line);
            Assert.False(bridge.IsIPv6);
        }

        Assert.Equal(["meek_lite", "obfs4", "snowflake"], lines.Select(l => TorBridgeLines.ParseLine(l, out _)!.Transport).Distinct().Order());
        TorBridgeLinesResult all = TorBridgeLines.Parse(string.Join('\n', lines));
        Assert.True(all.Ok, string.Join("; ", all.Errors));
        Assert.Equal(10, all.Lines.Count);
    }

    [Theory]
    [InlineData(Obfs4, "obfs4")]
    [InlineData("webtunnel [2001:db8::5]:443 " + Fp + " url=https://bridge.example.org/abc ver=0.0.1", "webtunnel")]
    [InlineData("meek_lite 192.0.2.20:80 url=https://cdn.example.org front=www.example.com utls=HelloRandomizedALPN", "meek_lite")]
    [InlineData("snowflake 192.0.2.3:80 " + Fp, "snowflake")]
    [InlineData("192.0.2.30:9001", "")]
    [InlineData("192.0.2.31:9001 " + Fp, "")]
    [InlineData("[2001:db8::7]:443 " + Fp, "")]
    public void EachTransportAndBridgesWithoutOneAreAccepted(string line, string transport)
    {
        TorBridgeLine? bridge = TorBridgeLines.ParseLine(line, out string? error);
        Assert.True(bridge is not null, error);
        Assert.Equal(transport, bridge.Transport);
        Assert.Equal(line, bridge.Line);
        Assert.Equal(line.Contains('['), bridge.IsIPv6);
    }

    [Fact]
    public void ThePrefixSpacesAndTheFingerprintAreNormalized()
    {
        TorBridgeLinesResult result = TorBridgeLines.Parse(
            "# from the bridge page\r\n\r\nBridge   obfs4   192.0.2.10:443  " + Fp.ToLowerInvariant() + "  cert=" + Cert + " iat-mode=0  \r\n" +
            "bridge " + Obfs4 + "\n" + // the same bridge again, collapsed
            "BRIDGE 192.0.2.31:9001\n");

        Assert.True(result.Ok, string.Join("; ", result.Errors));
        Assert.Equal([Obfs4, "192.0.2.31:9001"], result.Lines.Select(l => l.Line));
    }

    [Theory]
    [InlineData("obfs4 bridge.example.org:443 " + Fp + " cert=" + Cert, "an address and port such as 192.0.2.1:443 is expected.")]
    [InlineData("bridge.example.org:443", "an address and port such as 192.0.2.1:443 is expected.")]
    [InlineData("192.0.2.10:0", "an address and port")]
    [InlineData("192.0.2.10:65536", "an address and port")]
    [InlineData("192.0.2.10", "an address and port")]
    [InlineData("01.2.3.4:443", "an address and port")]
    [InlineData("[fe80::1%eth0]:443", "an address and port")]
    [InlineData("obfs4 192.0.2.10:443 " + Fp + " iat-mode=0", "obfs4 needs cert=")]
    [InlineData("obfs4 192.0.2.10:443 " + Fp + " cert=short", "obfs4 needs cert=")]
    [InlineData("obfs4 192.0.2.10:443 " + Fp + " cert=" + Cert + " iat-mode=3", "iat-mode is 0, 1 or 2.")]
    [InlineData("webtunnel 192.0.2.10:443 " + Fp + " url=http://bridge.example.org/abc", "webtunnel needs url=https://")]
    [InlineData("meek_lite 192.0.2.20:80 url=https://cdn.example.org", "meek_lite needs url=https://... and front=")]
    [InlineData("obfs3 192.0.2.10:443", "the transport \"obfs3\" is not supported. Xrypt carries obfs4, webtunnel, meek_lite and snowflake.")]
    [InlineData("conjure 192.0.2.10:443", "the transport \"conjure\" is not supported.")]
    [InlineData("scramblesuit 192.0.2.10:443", "is not supported")]
    [InlineData("ClientTransportPlugin obfs4 exec /tmp/x", "this is not a bridge line.")]
    [InlineData(Obfs4 + " exec /bin/sh", "every part after the address and fingerprint has the form key=value.")]
    [InlineData(Obfs4 + " ExecStart=/bin/sh ExecStart=/bin/true", "the option ExecStart appears twice.")]
    [InlineData("192.0.2.31:9001 " + Fp + " cert=" + Cert, "a bridge without a transport holds only an address and port")]
    [InlineData(Obfs4 + " note=\"x\"", "without a quote, a backslash, # or a backtick.")]
    [InlineData(Obfs4 + " note=a\\b", "without a quote")]
    [InlineData(Obfs4 + " #comment", "without a quote")]
    [InlineData(Obfs4 + " note=`id`", "without a quote")]
    [InlineData(Obfs4 + " note=a\u0000b", "without a quote")]
    [InlineData(Obfs4 + " note=a\u0007b", "without a quote")]
    [InlineData("obfs4\t192.0.2.10:443 " + Fp + " cert=" + Cert, "without a quote")]
    [InlineData(Obfs4 + " note=caf\u00e9", "without a quote")]
    public void WhatTorWouldNotTakeOrCouldAbuseIsRefused(string line, string message)
    {
        Assert.Null(TorBridgeLines.ParseLine(line, out string? error));
        Assert.Contains(message, error, StringComparison.Ordinal);
        Assert.False(TorBridgeLines.Parse(line).Ok);
    }

    [Fact]
    public void ASecondLineInsideALineIsRefused()
    {
        Assert.Null(TorBridgeLines.ParseLine(Obfs4 + "\nUseBridges 0", out _));
        Assert.Null(TorBridgeLines.ParseLine(Obfs4 + "\rSocksPort 0.0.0.0:9050", out _));

        // In the box a newline starts the next line, which is checked on its own and refused.
        TorBridgeLinesResult result = TorBridgeLines.Parse(Obfs4 + "\nSocksPort 0.0.0.0:9050");
        Assert.False(result.Ok);
        Assert.Empty(result.Lines);
        Assert.Equal(["Line 2: the transport \"SocksPort\" is not supported. Xrypt carries obfs4, webtunnel, meek_lite and snowflake."], result.Errors);
    }

    [Fact]
    public void ALineOverTheLimitIsRefused()
    {
        string longLine = Obfs4 + " pad=" + new string('a', TorBridgeLines.MaxLineLength - Obfs4.Length);
        Assert.True(longLine.Length > TorBridgeLines.MaxLineLength);
        Assert.Null(TorBridgeLines.ParseLine(longLine, out string? error));
        Assert.Equal("a bridge line has at most 1024 characters.", error);
    }

    [Fact]
    public void ErrorsNameTheLineOfTheBoxAndNothingIsKept()
    {
        TorBridgeLinesResult result = TorBridgeLines.Parse("# mine\n" + Obfs4 + "\n\nobfs4 192.0.2.10:443\n192.0.2.31:0\n");
        Assert.Empty(result.Lines);
        Assert.Equal(["Line 4: obfs4 needs cert=... as Tor Project gives it.", "Line 5: an address and port such as 192.0.2.1:443 is expected."], result.Errors);
    }

    [Fact]
    public void TenBridgesAtMost()
    {
        string ten = string.Join('\n', Enumerable.Range(1, 10).Select(i => $"192.0.2.{i}:443"));
        Assert.True(TorBridgeLines.Parse(ten).Ok);
        Assert.True(TorBridgeLines.Parse(ten + "\n192.0.2.1:443\n").Ok); // a duplicate counts once

        TorBridgeLinesResult eleven = TorBridgeLines.Parse(ten + "\n192.0.2.11:443");
        Assert.Equal(["At most 10 bridges."], eleven.Errors);
        Assert.Empty(eleven.Lines);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("  \n# only a comment\r\n\n")]
    public void NothingPastedIsRefused(string? text) =>
        Assert.Equal(["Paste at least one bridge."], TorBridgeLines.Parse(text).Errors);
}
