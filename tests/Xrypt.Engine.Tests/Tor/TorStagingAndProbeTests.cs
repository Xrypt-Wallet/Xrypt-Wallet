using System.Diagnostics;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Tests.Provisioning;
using Xrypt.Engine.Tor;
using Xunit;

namespace Xrypt.Engine.Tests.Tor;

[Collection(PinPolicyCollection.Name)]
public sealed class TorStagingAndProbeTests
{
    [Fact]
    public void LibraryPathIsSetOnlyForAVerifiedBundleOnUnix()
    {
        string dir = Path.Combine(Path.GetTempPath(), "xrt-tor-staged-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string tor = Path.Combine(dir, TorInstaller.TorFileName);
            File.WriteAllText(tor, "tor");
            File.WriteAllText(Path.Combine(dir, OperatingSystem.IsMacOS() ? "libevent.dylib" : "libevent-2.1.so.7"), "lib");

            var unverified = new ProcessStartInfo("tor");
            TorProcess.AddLibraryPath(unverified, tor, stagedVerifiedBundle: false);
            Assert.DoesNotContain(unverified.Environment, e => e.Key.EndsWith("LIBRARY_PATH", StringComparison.Ordinal));

            var staged = new ProcessStartInfo("tor");
            TorProcess.AddLibraryPath(staged, tor, stagedVerifiedBundle: true);
            if (OperatingSystem.IsWindows())
            {
                Assert.DoesNotContain(staged.Environment, e => e.Key.EndsWith("LIBRARY_PATH", StringComparison.Ordinal));
            }
            else
            {
                string expectedKey = OperatingSystem.IsMacOS() ? "DYLD_LIBRARY_PATH" : "LD_LIBRARY_PATH";
                Assert.True(staged.Environment.TryGetValue(expectedKey, out string? value));
                Assert.Equal(dir, value);
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task TorProcessStartAsyncFailsPromptlyWhenProcessExitsImmediately()
    {
        string? exe = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exe) || ReleaseVerifier.UnsafeLocationReason(exe) is not null)
        {
            return;
        }

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        ReleaseVerifier.Policy = null;
        string data = Path.Combine(Path.GetTempPath(), "xrt-tor-exit-" + Guid.NewGuid().ToString("N"));
        try
        {
            await using var proc = new TorProcess(exe, data);
            var sw = Stopwatch.StartNew();
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                proc.StartAsync(null, TimeSpan.FromSeconds(15), default));
            sw.Stop();

            Assert.Contains("Tor exited before it connected", ex.Message, StringComparison.Ordinal);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"Expected immediate exit failure, took {sw.Elapsed}");
            Assert.True(proc.HasExited);
        }
        finally
        {
            ReleaseVerifier.Policy = before;
            try { Directory.Delete(data, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task ProbesKillTheChildWhenTheCallerCancels()
    {
        if (OperatingSystem.IsWindows())
        {
            // A cancellation before launch or right after it ends cleanly without hanging.
            string? exe = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exe) || ReleaseVerifier.UnsafeLocationReason(exe) is not null)
            {
                return;
            }

            BinaryTrustPolicy? beforeWin = ReleaseVerifier.Policy;
            ReleaseVerifier.Policy = null;
            try
            {
                using var canceled = new CancellationTokenSource();
                canceled.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                    TorDiagnostics.ProbeTorAsync(exe, verifyOwnCopy: false, canceled.Token));
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                    MoneroDiagnostics.ProbeWalletRpcAsync(exe, verifyOwnCopy: false, canceled.Token));
            }
            finally
            {
                ReleaseVerifier.Policy = beforeWin;
            }

            return;
        }

        string dir = Path.Combine(Path.GetTempPath(), "xrt-probe-cancel-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        string script = Path.Combine(dir, "slow-bin");
        File.WriteAllText(script, "#!/bin/sh\nsleep 30\n");
        File.SetUnixFileMode(script, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        ReleaseVerifier.Policy = null;
        try
        {
            using var cts1 = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
            var sw1 = Stopwatch.StartNew();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                TorDiagnostics.ProbeTorAsync(script, verifyOwnCopy: false, cts1.Token));
            sw1.Stop();
            Assert.True(sw1.Elapsed < TimeSpan.FromSeconds(5), $"ProbeTorAsync waited too long: {sw1.Elapsed}");

            using var cts2 = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
            var sw2 = Stopwatch.StartNew();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                MoneroDiagnostics.ProbeWalletRpcAsync(script, verifyOwnCopy: false, cts2.Token));
            sw2.Stop();
            Assert.True(sw2.Elapsed < TimeSpan.FromSeconds(5), $"ProbeWalletRpcAsync waited too long: {sw2.Elapsed}");
        }
        finally
        {
            ReleaseVerifier.Policy = before;
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }
}
