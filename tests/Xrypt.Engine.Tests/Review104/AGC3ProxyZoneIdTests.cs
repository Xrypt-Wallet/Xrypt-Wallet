using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>AntiGravity C3: an IPv6 proxy with a zone id passed the proxy check and then failed as the URI of the
/// program's own SOCKS connections. The check that Settings and the settings load use now refuses it.</summary>
public class AGC3ProxyZoneIdTests
{
    [Theory]
    [InlineData("[::1%1]:9050")]
    [InlineData("[fe80::1%eth0]:1080")]
    [InlineData("[fe80::1%25eth0]:1080")]
    public void AZoneIdIsRefused(string proxy) => Assert.False(NodeProbe.IsSocksHostPort(proxy));

    [Theory]
    [InlineData("[::1]:9050")]
    [InlineData("[fe80::1]:1080")]
    [InlineData("127.0.0.1:9050")]
    public void AnAddressWithoutZoneStillPasses(string proxy) => Assert.True(NodeProbe.IsSocksHostPort(proxy));

    [Theory]
    [InlineData("--trusted-daemon")]
    [InlineData("127.0.0.1:9050@evil.example:1080")]
    [InlineData("localhost:9050")]
    public void WhatAHandEditCouldLeaveIsRefused(string proxy) => Assert.False(NodeProbe.IsSocksHostPort(proxy));
}
