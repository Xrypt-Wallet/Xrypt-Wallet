using System.Diagnostics;
using System.Reflection;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that the backend is ended without waiting before sleep, at the same moment the key is zeroed.</summary>
public sealed class BackendKillNowTests
{
    private static Process Idle() =>
        Process.Start(OperatingSystem.IsWindows()
            ? new ProcessStartInfo("ping", "-n 120 127.0.0.1") { CreateNoWindow = true, RedirectStandardOutput = true }
            : new ProcessStartInfo("sleep", "120"))!;

    [Fact]
    public void KillNowEndsChildImmediatelyAndIsRepeatable()
    {
        var manager = new MoneroProcessManager("monero-wallet-rpc");
        using Process child = Idle();
        typeof(MoneroProcessManager).GetField("_process", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(manager, child);

        manager.KillNow();
        Assert.True(child.WaitForExit(5000), "the child should be gone");
        manager.KillNow();
        Assert.True(manager.HasProcessExited);
    }

    [Fact]
    public void KillNowWithoutChildIsNoOp()
    {
        new MoneroProcessManager("monero-wallet-rpc").KillNow();
    }

    [Fact]
    public void KillBackendNowWithoutBackendIsNoOp()
    {
        new MoneroWalletService("monero-wallet-rpc").KillBackendNow();
    }
}
