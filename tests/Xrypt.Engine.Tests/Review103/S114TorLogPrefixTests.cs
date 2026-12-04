using Xrypt.Engine.Tor;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>
/// S1-14: tor quotes text from relays and directory servers in some warn lines, so progress and errors are read only
/// from tor's own log prefix, never from anywhere in a line.
/// </summary>
public sealed class S114TorLogPrefixTests
{
    [Theory]
    [InlineData("Oct 08 00:46:09.000 [warn] Received http status code 503 (\"Bootstrapped 100% (done): Done\") from server 1.2.3.4:80")]
    [InlineData("Bootstrapped 100% (done): Done")]
    [InlineData("Oct 08 00:46:09.000 [notice] Something else. Bootstrapped 100% (done): Done")]
    public void QuotedProgressIsNotProgress(string line) => Assert.Null(TorProcess.ParseBootstrap(line));

    [Theory]
    [InlineData("Oct 08 00:46:09.000 [warn] Received http status code 503 (\"[err] fake\") from server 1.2.3.4:80", false)]
    [InlineData("[err] Could not bind to 127.0.0.1:9050", false)]
    [InlineData("Oct 08 00:46:09.000 [err] Reading config failed--see warnings above.", true)]
    public void OnlyTorsOwnErrorLinesAreErrors(string line, bool isError) => Assert.Equal(isError, TorProcess.IsErrorLine(line));

    [Fact]
    public void TorsOwnProgressLineStillCounts() =>
        Assert.Equal(100, TorProcess.ParseBootstrap("Oct 08 00:46:09.000 [notice] Bootstrapped 100% (done): Done")!.Percent);
}
