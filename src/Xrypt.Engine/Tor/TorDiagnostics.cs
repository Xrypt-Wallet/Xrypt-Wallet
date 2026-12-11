using System.Diagnostics;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;

namespace Xrypt.Engine.Tor;

/// <summary>Checks a tor binary before the app relies on it, without touching the network.</summary>
public static class TorDiagnostics
{
    /// <summary>Runs "&lt;tor&gt; --version" and returns its version line, which starts with "Tor version ".</summary>
    /// <exception cref="InvalidOperationException">The program did not run, or is not tor.</exception>
    /// <exception cref="TimeoutException">The program did not answer in time.</exception>
    public static Task<string> ProbeTorAsync(string binaryPath, CancellationToken ct = default) =>
        ProbeTorAsync(binaryPath, verifyOwnCopy: true, ct);

    /// <inheritdoc cref="ProbeTorAsync(string, CancellationToken)"/>
    public static Task<string> ProbeTorAsync(string binaryPath, bool verifyOwnCopy, CancellationToken ct = default) =>
        ProbeTorAsync(binaryPath, verifyOwnCopy, stagedVerifiedBundle: false, ct);

    internal static async Task<string> ProbeTorAsync(string binaryPath, bool verifyOwnCopy, bool stagedVerifiedBundle, CancellationToken ct = default)
    {
        ExecutableLocator.EnsureLaunchable(binaryPath); // full paths only, as for every launch
        TorInstaller.EnsureMatchesManifest(binaryPath, verifyOwnCopy); // the same checks a launch applies

        var psi = new ProcessStartInfo
        {
            FileName = binaryPath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("--version");
        TorProcess.AddLibraryPath(psi, binaryPath, stagedVerifiedBundle);

        Process proc;
        try
        {
            proc = Process.Start(psi) ?? throw new InvalidOperationException("The process did not start.");
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"'{binaryPath}' could not be run. Check that the path is correct and the file is executable. ({ex.Message})", ex);
        }

        string line = await FirstLineStartingWithAsync(proc, "Tor version ", "tor did not respond to --version in time.", ct).ConfigureAwait(false)
                      ?? throw new InvalidOperationException("The program ran but reported no Tor version, so it may not be tor.");
        return line;
    }

    /// <summary>Runs a staged lyrebird, the bridge transport of the Tor Expert Bundle, with -version and returns the line
    /// it prints ("lyrebird 0.10.0"). Only the installer calls it, for a file it has just checked against the signed
    /// bundle.</summary>
    /// <exception cref="InvalidOperationException">The program did not run, or printed no version.</exception>
    /// <exception cref="TimeoutException">The program did not answer in time.</exception>
    internal static async Task<string> ProbeLyrebirdAsync(string binaryPath, CancellationToken ct = default)
    {
        ExecutableLocator.EnsureLaunchable(binaryPath);
        var psi = new ProcessStartInfo
        {
            FileName = binaryPath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("-version");

        Process proc;
        try
        {
            proc = Process.Start(psi) ?? throw new InvalidOperationException("The process did not start.");
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"it could not be run ({ex.Message}).", ex);
        }

        return await FirstLineStartingWithAsync(proc, "lyrebird ", "lyrebird did not respond to -version in time.", ct).ConfigureAwait(false)
               ?? throw new InvalidOperationException("it ran but reported no lyrebird version.");
    }

    /// <summary>Waits up to 15 seconds for <paramref name="proc"/> to exit and returns the first line of its output that
    /// starts with <paramref name="prefix"/>, or null. The process is killed when the time runs out or the caller
    /// cancels.</summary>
    private static async Task<string?> FirstLineStartingWithAsync(Process proc, string prefix, string timeoutMessage, CancellationToken ct)
    {
        using (proc)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            try
            {
                Task<string> stdoutTask = proc.StandardOutput.ReadToEndAsync(timeout.Token);
                Task<string> stderrTask = proc.StandardError.ReadToEndAsync(timeout.Token);
                await proc.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
                string stdout = await stdoutTask.ConfigureAwait(false);
                _ = await stderrTask.ConfigureAwait(false);

                return stdout
                    .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .FirstOrDefault(l => l.StartsWith(prefix, StringComparison.Ordinal));
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                try { if (!proc.HasExited) { proc.Kill(true); proc.WaitForExit(2000); } } catch { /* cleanup is best effort */ }
                throw new TimeoutException(timeoutMessage);
            }
            catch (OperationCanceledException)
            {
                try { if (!proc.HasExited) { proc.Kill(true); proc.WaitForExit(2000); } } catch { /* cleanup is best effort */ }
                throw;
            }
        }
    }
}
