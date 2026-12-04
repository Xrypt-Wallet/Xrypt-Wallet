using System.Diagnostics;
using System.Text.Json;
using Xrypt.Engine.Money;

namespace Xrypt.Engine.Rpc;

/// <summary>
/// Provides the quick checks behind the Settings screen, which let the user confirm the monero-wallet-rpc binary and
/// the node before a wallet is created or opened. None of them reads the vault or any secret.
/// </summary>
public static class MoneroDiagnostics
{
    /// <summary>Runs "&lt;binary&gt; --version" and returns the version line, or throws. The launch checks run first: an
    /// installed copy has to match its recorded hashes, and with <paramref name="verifyOwnCopy"/> a user-supplied copy
    /// has to be the chosen file in a location other accounts cannot modify. Callers pass false for a file that was
    /// just picked and is not saved yet.</summary>
    public static Task<string> ProbeWalletRpcAsync(string binaryPath, CancellationToken ct = default) =>
        ProbeWalletRpcAsync(binaryPath, verifyOwnCopy: true, ct);

    /// <inheritdoc cref="ProbeWalletRpcAsync(string, CancellationToken)"/>
    public static async Task<string> ProbeWalletRpcAsync(string binaryPath, bool verifyOwnCopy, CancellationToken ct = default)
    {
        ExecutableLocator.EnsureLaunchable(binaryPath); // the launch rule applies here too, so only full paths pass
        Xrypt.Engine.Provisioning.WalletRpcInstaller.EnsureMatchesManifest(binaryPath, verifyOwnCopy);

        var psi = new ProcessStartInfo
        {
            FileName = binaryPath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("--version");

        Process child;
        try
        {
            child = Process.Start(psi) ?? throw new InvalidOperationException("The process did not start.");
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"'{binaryPath}' could not be run. Check that the path is right and the file is executable. ({ex.Message})", ex);
        }

        using (child)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(10));

            try
            {
                // Both pipes are read at the same time, because a binary that writes a lot to stderr could fill that
                // buffer and block before it exits.
                Task<string> stdoutTask = child.StandardOutput.ReadToEndAsync(deadline.Token);
                Task<string> stderrTask = child.StandardError.ReadToEndAsync(deadline.Token);
                await child.WaitForExitAsync(deadline.Token).ConfigureAwait(false);
                string stdout = await stdoutTask.ConfigureAwait(false);
                _ = await stderrTask.ConfigureAwait(false); // drained only; the text is not used

                string? line = stdout
                    .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .FirstOrDefault();

                if (string.IsNullOrWhiteSpace(line))
                {
                    throw new InvalidOperationException("The program ran without printing a version. Check that it is monero-wallet-rpc.");
                }

                if (!line.Contains("Monero", StringComparison.OrdinalIgnoreCase) &&
                    !line.Contains("wallet-rpc", StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException($"The program printed \"{line}\", which is not what monero-wallet-rpc prints. Check that it is monero-wallet-rpc.");
                }

                // A line such as "Monero 'Name' (vA.B.C.D-release)". A copy placed by the built-in
                // installer (with an install.json next to it) may not be older than the oldest release the installer
                // provides, whereas a user-supplied copy may be any version. A line without a parsable version is
                // accepted, because forks and custom builds format it differently.
                if (Xrypt.Engine.Provisioning.WalletRpcInstaller.IsInstallerManaged(binaryPath)
                    && TryParseVersion(line) is { } found
                    && found < Xrypt.Engine.Provisioning.WalletRpcInstaller.MinimumVersion)
                {
                    throw new InvalidOperationException(
                        $"monero-wallet-rpc v{found} is older than the oldest version Xrypt supports " +
                        $"(v{Xrypt.Engine.Provisioning.WalletRpcInstaller.MinimumVersion}). Install a current release.");
                }

                return line;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                try { if (!child.HasExited) { child.Kill(true); child.WaitForExit(2000); } } catch { /* best effort */ }
                throw new TimeoutException("The binary did not answer --version within the time limit.");
            }
            catch (OperationCanceledException)
            {
                try { if (!child.HasExited) { child.Kill(true); child.WaitForExit(2000); } } catch { /* best effort */ }
                throw;
            }
        }
    }

    /// <summary>Returns the version (the "vA.B.C.D" part) in a wallet-rpc --version line, or null.</summary>
    internal static Version? TryParseVersion(string line)
    {
        System.Text.RegularExpressions.Match match = System.Text.RegularExpressions.Regex.Match(line, @"\bv(\d+(?:\.\d+){1,3})");
        return match.Success && Version.TryParse(match.Groups[1].Value, out Version? version) ? version : null;
    }

    /// <summary>Returns the node's own block height (see <see cref="ProbeDaemonInfoAsync"/>), or throws.</summary>
    public static async Task<ulong> ProbeDaemonAsync(string daemonAddress, string? proxyAddress, CancellationToken ct = default) =>
        (await ProbeDaemonInfoAsync(daemonAddress, proxyAddress, ct).ConfigureAwait(false)).Height;

    /// <summary>Calls GET {daemon}/get_info and returns the node's own height and whether it has caught up with the
    /// network, or throws. With <paramref name="proxyAddress"/> ("IP address:port") the probe goes through that proxy as SOCKS4a.
    /// It has to follow the same route as the wallet backend, or a Tor user's real IP would reach the node on every
    /// probe while the wallet itself syncs over Tor.</summary>
    /// <summary>Returns whether <paramref name="ex"/>, from <see cref="ProbeDaemonInfoAsync"/>, means the node answered
    /// over TLS with a certificate this check does not accept (self-signed, or not for that name). The wallet backend
    /// accepts any certificate (see <see cref="MoneroProcessManager.DaemonSslMode"/>), so such a node may sync well,
    /// and its silence is not to be read from this.</summary>
    public static bool IsUnverifiedTls(Exception ex)
    {
        for (Exception? e = ex; e is not null; e = e.InnerException)
        {
            if (e is System.Security.Authentication.AuthenticationException)
            {
                return true;
            }
        }

        return false;
    }

    public static async Task<DaemonProbe> ProbeDaemonInfoAsync(string daemonAddress, string? proxyAddress, CancellationToken ct = default)
    {
        if (!DaemonAddress.TryParse(daemonAddress, out Uri baseUri))
        {
            throw new ArgumentException("Daemon address must be a valid http(s) URL.", nameof(daemonAddress));
        }

        using HttpClient http = DaemonClient(proxyAddress);
        Uri probeUri = DaemonEndpoint(baseUri, "get_info");

        HttpResponseMessage response;
        try
        {
            response = await http.GetAsync(probeUri, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException ex) when (ex.InnerException is System.Security.Authentication.AuthenticationException authEx)
        {
            throw new InvalidOperationException(
                $"The TLS connection to the node at {baseUri} could not be verified ({authEx.Message}). " +
                "The wallet backend connects to https:// nodes without checking their certificate, so the node may still sync, " +
                "but nothing proves who is answering. Use a node you run or trust, preferably over Tor.", ex);
        }
        catch (HttpRequestException ex)
        {
            throw new InvalidOperationException($"The daemon at {baseUri} could not be reached. Check that it is running. ({ex.Message})", ex);
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                string body = "";
                try { body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false); } catch { }

                // Both values come from the node and reach the screen, so they are cleaned like any outside text.
                string reason = ForeignText.Clean(response.ReasonPhrase, 80);
                string excerpt = ForeignText.Clean(body, 200);
                throw new InvalidOperationException(
                    $"The daemon returned HTTP {(int)response.StatusCode}: {reason}. " +
                    $"Check that monerod is running and synced. Response: {(excerpt.Length == 0 ? "(empty)" : excerpt)}");
            }

            await using Stream stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using JsonDocument doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
            JsonElement root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("height", out JsonElement heightElement) && heightElement.TryGetUInt64(out ulong height))
            {
                ulong target = root.TryGetProperty("target_height", out JsonElement targetElement) && targetElement.TryGetUInt64(out ulong targetValue) ? targetValue : 0;
                bool isSyncKnown = root.TryGetProperty("synchronized", out JsonElement syncElement) && syncElement.ValueKind is JsonValueKind.True or JsonValueKind.False;
                string? netType = root.TryGetProperty("nettype", out JsonElement netElement) && netElement.ValueKind == JsonValueKind.String ? netElement.GetString() : null;
                return new DaemonProbe(height, target, !isSyncKnown || syncElement.GetBoolean(), isSyncKnown) { NetType = netType };
            }

            throw new InvalidOperationException("The endpoint answered, but it is not a Monero daemon (no height field).");
        }
    }

    /// <summary>
    /// Returns true only for the user's own private test chain: a loopback node run by the user's own account
    /// (<see cref="IsOwnLocalNode"/>) that reports <c>"nettype": "fakechain"</c>, as <c>monerod --regtest</c> does.
    /// Such a chain requires the wallet-rpc option <c>--allow-mismatched-daemon-version</c>, because its blocks carry
    /// the latest hard-fork version from height 1 and wallet2's per-height fork check would reject them. A public
    /// network reports mainnet, stagenet or testnet, and remote nodes are not even asked. A listener of another
    /// account on the node's port never qualifies, since it could otherwise label a mainnet wallet a test chain and
    /// disable the fork check. Any failure (unreachable, not JSON, an unexpected answer) returns false.
    /// </summary>
    public static async Task<bool> IsLocalTestChainAsync(string daemonAddress, string? proxyAddress, CancellationToken ct = default) =>
        await ProbeLocalTestChainAsync(daemonAddress, proxyAddress, ct).ConfigureAwait(false) == LocalTestChain.Yes;

    /// <summary>
    /// Works like <see cref="IsLocalTestChainAsync"/> but separates a negative answer from an unknown one. The result
    /// is <see cref="LocalTestChain.No"/> for a remote node (which is not asked) and for a local node that answered as
    /// anything other than the user's test chain, and <see cref="LocalTestChain.Unknown"/> when the request failed or
    /// the body was not JSON. A wallet moved to another node is restarted when a definite answer differs from the one
    /// it started with, and never because of an unknown.
    /// </summary>
    public static async Task<LocalTestChain> ProbeLocalTestChainAsync(string daemonAddress, string? proxyAddress, CancellationToken ct = default)
    {
        if (!DaemonAddress.IsLoopback(daemonAddress) || !DaemonAddress.TryParse(daemonAddress, out Uri baseUri))
        {
            return LocalTestChain.No;
        }

        try
        {
            // A local node is reached directly, as the wallet reaches it, because Tor refuses loopback addresses and a
            // proxied request could only ever return unknown. The proxyAddress parameter is kept for callers and ignored.
            using HttpClient http = DaemonClient(proxyAddress: null, TimeSpan.FromSeconds(5));
            using HttpResponseMessage response = await http.GetAsync(DaemonEndpoint(baseUri, "get_info"), ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return LocalTestChain.Unknown;
            }

            await using Stream stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using JsonDocument doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
            return doc.RootElement.ValueKind == JsonValueKind.Object
                   && doc.RootElement.TryGetProperty("nettype", out JsonElement nettype)
                   && nettype.ValueKind == JsonValueKind.String
                   && nettype.GetString() == "fakechain"
                   && IsOwnLocalNode(daemonAddress) // the port must still be held by the user's own account alone
                ? LocalTestChain.Yes
                : LocalTestChain.No;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return LocalTestChain.Unknown;
        }
    }

    /// <summary>
    /// Returns true when <paramref name="daemonAddress"/> is a local node run by the program's own account, meaning
    /// every process listening on its port (on a loopback address or all addresses) runs as this user. Another
    /// account could listen on the port while the user's monerod is stopped and answer in its place. Such a node is
    /// still reached directly like any local node (Tor cannot reach it), but it does not get what only the user's own
    /// node may have: the test-chain label, trusted-daemon mode and the full key image set (Re-check spent outputs).
    /// An address without an explicit port, or a platform that cannot report listener owners, never counts.
    /// </summary>
    internal static bool IsOwnLocalNode(string? daemonAddress) =>
        DaemonAddress.IsLoopback(daemonAddress)
        && DaemonAddress.TryParse(daemonAddress, out Uri uri)
        && !uri.IsDefaultPort
        && PortOwnerCheck.ListenerOwner(uri.Port) == PortOwnerCheck.Listener.CurrentUser;

    /// <summary>
    /// Creates an HTTP client that reaches the node by the same route as wallet-rpc: through the user's SOCKS proxy
    /// when one is set, and directly otherwise. Wallet-rpc ignores system and environment proxies, so these clients do
    /// as well; otherwise a probe could take another path and leave from another IP. A monerod never redirects and
    /// answers in a few KiB, so redirects are not followed (one could send the probe to any host, off the route) and
    /// at most 64 KiB of a body is read.
    /// </summary>
    internal static HttpClient DaemonClient(string? proxyAddress, TimeSpan? timeout = null)
    {
        var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false };
        if (!string.IsNullOrWhiteSpace(proxyAddress))
        {
            // SOCKS4a, the only SOCKS version wallet-rpc speaks, so a proxy that passes the program's checks also
            // carries the wallet's traffic. The node's name still goes to the proxy, not to a local lookup.
            handler.Proxy = new System.Net.WebProxy("socks4a://" + proxyAddress.Trim());
            handler.UseProxy = true;
        }

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = timeout ?? TimeSpan.FromSeconds(10),
            MaxResponseContentBufferSize = MaxProbeResponseBytes,
        };
    }

    internal const int MaxProbeResponseBytes = 64 * 1024;

    /// <summary>Builds the endpoint below the base address. <see cref="DaemonAddress"/> accepts no path other than
    /// '/', so this is the node's root, where wallet-rpc sends its requests too.</summary>
    private static Uri DaemonEndpoint(Uri baseUri, string path) =>
        baseUri.AbsolutePath.EndsWith('/') ? new Uri(baseUri, path) : new Uri(baseUri + "/" + path);
}

/// <summary>Describes what a node reports about its chain (<see cref="MoneroDiagnostics.ProbeDaemonInfoAsync"/>).</summary>
/// <param name="Height">The node's own height, the number of blocks it holds, which lags the network tip while it catches up.</param>
/// <param name="TargetHeight">The network height reported by the node's peers, or 0 when the node omits it.</param>
/// <param name="Synchronized">Whether the node has caught up; true when the node omits the field, as an older node may.</param>
/// <param name="SynchronizedKnown">Whether the node reported its sync state at all.</param>
public readonly record struct DaemonProbe(ulong Height, ulong TargetHeight, bool Synchronized, bool SynchronizedKnown)
{
    /// <summary>Gets whether the node reports that it is still downloading the chain, so its height is not the network tip.</summary>
    public bool StillSyncing => SynchronizedKnown && !Synchronized;

    /// <summary>Gets the chain the node reports ("mainnet", "stagenet", "testnet", or "fakechain" for a private test
    /// chain), or null when it does not report one.</summary>
    public string? NetType { get; init; }
}

/// <summary>The result of <see cref="MoneroDiagnostics.ProbeLocalTestChainAsync"/>.</summary>
public enum LocalTestChain
{
    /// <summary>The node is the user's own private test chain on this computer.</summary>
    Yes,

    /// <summary>The node answered as something else, or it is not on this computer.</summary>
    No,

    /// <summary>The node could not be asked, or its answer was not a node's.</summary>
    Unknown,
}
