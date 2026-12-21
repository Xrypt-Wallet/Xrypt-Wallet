using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>Runs the tests that close this process to other programs alone, since a process is closed as a
/// whole.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ClosedProcessCollection
{
    public const string Name = "Closed process";
}

/// <summary>
/// Enhanced Security on Linux with the real monero-wallet-rpc: this process closes itself as the app does at start, and
/// the backend then has to run closed, to work, and to answer nobody else. Root reads every process, so the tests do
/// their work as a normal user only.
/// </summary>
[Collection(ClosedProcessCollection.Name)]
public sealed class ClosedBackendTests : IDisposable
{
    private readonly ITestOutputHelper _out;
    private readonly bool _wasClosed = ProcessHardening.SelfProtected; // the whole suite can run closed (IntegrationEnv)

    public ClosedBackendTests(ITestOutputHelper output)
    {
        _out = output;
        if (OperatingSystem.IsLinux())
        {
            ProcessHardening.SelfProtected = LinuxHardening.CloseSelf();
        }
    }

    public void Dispose()
    {
        if (OperatingSystem.IsLinux() && !_wasClosed)
        {
            _ = prctl(4 /* PR_SET_DUMPABLE */, 1, 0, 0, 0);
            ProcessHardening.SelfProtected = false;
        }
    }

    private bool Skip()
    {
        string? reason = !IntegrationEnv.Configured ? IntegrationEnv.SkipReason
            : !OperatingSystem.IsLinux() ? "SKIPPED: Linux only."
            : Environment.IsPrivilegedProcess ? "SKIPPED: root reads every process, so run this as a normal user."
            : null;
        if (reason is not null)
        {
            _out.WriteLine(reason);
        }

        return reason is not null;
    }

    [Fact]
    public async Task TheBackendIsClosedAndAnswersNobodyElse()
    {
        if (Skip()) { return; }

        await using var backend = new MoneroProcessManager(IntegrationEnv.WalletRpc!, IntegrationEnv.Options);
        using MoneroRpcClient client = await backend.StartServerAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        Assert.True((await client.GetVersionAsync()).Version > 0);
        backend.EnsureBackendIsOurs();
        int pid = backend.ProcessId!.Value;

        // This process started the backend, so the kernel would let it read an open one under any ptrace_scope.
        Assert.True(LinuxHardening.IsClosed(pid));
        Assert.Throws<UnauthorizedAccessException>(() => File.OpenRead($"/proc/{pid}/mem").Dispose());
        Assert.Throws<UnauthorizedAccessException>(() => Directory.GetFileSystemEntries($"/proc/{pid}/fd"));

        // The key came through the pipe and not from a file, and the copies that ran are gone.
        Assert.Contains("--rpc-ssl-private-key\0/dev/stdin\0", await File.ReadAllTextAsync($"/proc/{pid}/cmdline"), StringComparison.Ordinal);
        Assert.False(Directory.Exists(Path.Combine(backend.SessionDirectory!, "bin")));

        // A program that read the login from rpc.conf in time still gets no answer, not even the request for the login.
        using var other = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false,
            SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
        });
        using var body = new StringContent("{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"get_version\"}");
        await Assert.ThrowsAsync<HttpRequestException>(() => other.PostAsync(new Uri(backend.Endpoint!, "/json_rpc"), body));

        await backend.StopAsync();
        Assert.False(Directory.Exists($"/proc/{pid}"));
        Assert.Throws<InvalidOperationException>(backend.EnsureBackendIsOurs);
    }

    [Fact]
    public async Task AWalletIsMadeAndOpenedOnClosedBackends()
    {
        if (Skip()) { return; }

        await using MoneroWalletService service = IntegrationEnv.NewService();
        GeneratedSeed made = await service.GenerateNewWalletAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        string opened = await service.ValidateSeedOpensAsync(MoneroIntegrationTests.Secrets(made.Mnemonic, made.RestoreHeight));
        Assert.Equal(made.PrimaryAddress, opened);
        Assert.False(ProcessHardening.ChildRefused);
    }

    [Fact]
    public async Task APortHeldByAnotherProgramIsRefused()
    {
        if (Skip()) { return; }

        using var squatter = new TcpListener(IPAddress.Loopback, 0);
        squatter.Start();
        int port = ((IPEndPoint)squatter.LocalEndpoint).Port;
        await using var backend = new MoneroProcessManager(IntegrationEnv.WalletRpc!, new WalletRpcOptions { FixedPortForTesting = port });
        await Assert.ThrowsAsync<BackendPortTakenException>(() => backend.StartServerAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!));
        Assert.Null(backend.ProcessId);
    }

    /// <summary>A backend that cannot be closed (here a script, which its interpreter has to read) still runs, as on Windows,
    /// and the app is told.</summary>
    [Fact]
    public async Task ABackendThatCannotBeClosedRunsAndIsReported()
    {
        if (Skip()) { return; }

        string dir = Directory.CreateTempSubdirectory("xrtclosed_").FullName;
        bool told = false;
        void Tell() => told = true;
        ProcessHardening.ChildProtectionRefused += Tell;
        try
        {
            string script = Path.Combine(dir, "monero-wallet-rpc");
            await File.WriteAllTextAsync(script, $"#!/bin/sh\nexec '{IntegrationEnv.WalletRpc}' \"$@\"\n");
            if (!OperatingSystem.IsWindows()) // for the compiler: Skip has returned there
            {
                File.SetUnixFileMode(script, UnixFileMode.UserRead | UnixFileMode.UserExecute);
            }

            await using var backend = new MoneroProcessManager(script, IntegrationEnv.Options);
            using MoneroRpcClient client = await backend.StartServerAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
            Assert.True((await client.GetVersionAsync()).Version > 0);
            backend.EnsureBackendIsOurs();
            Assert.False(LinuxHardening.IsClosed(backend.ProcessId!.Value));
            Assert.True(told && ProcessHardening.ChildRefused);
        }
        finally
        {
            ProcessHardening.ChildProtectionRefused -= Tell;
            ProcessHardening.ForgetChildRefusedForTesting();
            Directory.Delete(dir, recursive: true);
        }
    }

    [DllImport("libc")]
    private static extern int prctl(int option, nuint arg2, nuint arg3, nuint arg4, nuint arg5);
}
