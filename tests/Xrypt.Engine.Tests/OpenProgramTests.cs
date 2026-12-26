using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Enhanced Security on Linux in a program that could not be closed: no wallet backend starts at all, because an
/// open one in its place would hold the seed where other programs can read it.</summary>
[Collection(LiveBackendsCollection.Name)]
public sealed class OpenProgramTests : IDisposable
{
    private readonly (bool, bool, bool) _before = (ProcessHardening.Enabled, ProcessHardening.SelfProtected, ProcessHardening.InsideAccountNamespace);
    private readonly string _dir = Directory.CreateTempSubdirectory("xrtopen_").FullName;

    public void Dispose()
    {
        (ProcessHardening.Enabled, ProcessHardening.SelfProtected, ProcessHardening.InsideAccountNamespace) = _before;
        Directory.Delete(_dir, recursive: true);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NoBackendStartsAndTheMessageSaysHowToGoOn(bool contained)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        string ran = Path.Combine(_dir, "ran"), program = Path.Combine(_dir, "monero-wallet-rpc");
        await File.WriteAllTextAsync(program, $"#!/bin/sh\ntouch '{ran}'\nexit 1\n");
        File.SetUnixFileMode(program, UnixFileMode.UserRead | UnixFileMode.UserExecute);

        // Without Enhanced Security the program is started, so the check below does look at the right file.
        (ProcessHardening.Enabled, ProcessHardening.SelfProtected, ProcessHardening.InsideAccountNamespace) = (false, false, contained);
        Assert.IsNotType<MoneroProcessManager.BackendNotClosedException>(await StartAsync(program));
        Assert.True(File.Exists(ran));
        File.Delete(ran);

        ProcessHardening.Enabled = true;
        string said = Assert.IsType<MoneroProcessManager.BackendNotClosedException>(await StartAsync(program)).Message;
        Assert.False(File.Exists(ran));
        Assert.Contains("no wallet opens", said, StringComparison.Ordinal);
        Assert.Contains("turn Enhanced Security off in Settings and restart Xrypt", said, StringComparison.Ordinal);
        Assert.Contains("--no-enhanced-security", said, StringComparison.Ordinal);
        Assert.Equal(contained, said.Contains("container or sandbox", StringComparison.Ordinal));
    }

    private static async Task<Exception> StartAsync(string program)
    {
        await using var backend = new MoneroProcessManager(program, new WalletRpcOptions { Offline = true });
        return await Assert.ThrowsAnyAsync<Exception>(() => backend.StartServerAsync(MoneroNetwork.Stagenet, "http://127.0.0.1:38081"));
    }
}
