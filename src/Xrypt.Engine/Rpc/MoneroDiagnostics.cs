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

    /// <summary>Returns the node's own block height (see <see cref="ProbeDaemonInfoAsync(string, string?, string?, CancellationToken)"/>), or throws.</summary>
    public static Task<ulong> ProbeDaemonAsync(string daemonAddress, string? proxyAddress, CancellationToken ct = default) =>
        ProbeDaemonAsync(daemonAddress, proxyAddress, pin: null, ct);

    /// <inheritdoc cref="ProbeDaemonAsync(string, string?, CancellationToken)"/>
    public static async Task<ulong> ProbeDaemonAsync(string daemonAddress, string? proxyAddress, string? pin, CancellationToken ct = default) =>
        (await ProbeDaemonInfoAsync(daemonAddress, proxyAddress, pin, ct).ConfigureAwait(false)).Height;

    /// <summary>Works like <see cref="ProbeDaemonAsync(string, string?, CancellationToken)"/> under <paramref name="trust"/>
    /// (see <see cref="ProbeDaemonInfoAsync(string, string?, NodeTrust, CancellationToken)"/>).</summary>
    public static async Task<ulong> ProbeDaemonAsync(string daemonAddress, string? proxyAddress, NodeTrust trust, CancellationToken ct = default) =>
        (await ProbeDaemonInfoAsync(daemonAddress, proxyAddress, trust, ct).ConfigureAwait(false)).Height;

    /// <summary>Returns whether <paramref name="ex"/>, from <see cref="ProbeDaemonInfoAsync(string, string?, string?, CancellationToken)"/>,
    /// means a node checked without a pin answered over TLS with a certificate this check does not accept (self-signed,
    /// or not for that name), or ended the handshake in another way (<see cref="ShowsItsOwnCertificateAsync"/> tells these
    /// apart). That happens to a node not pinned yet, which only the two Test buttons and the startup screen ask this way. A wallet that meets it anyway takes it for no sign that the node is silent. A pinned node that shows another certificate is refused by the backend too, so that case
    /// (<see cref="NodeCertificateChangedException"/>) never counts here.</summary>
    public static bool IsUnverifiedTls(Exception ex)
    {
        for (Exception? e = ex; e is not null; e = e.InnerException)
        {
            if (e is NodeCertificateChangedException)
            {
                return false;
            }

            if (e is System.Security.Authentication.AuthenticationException)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Returns whether a probe that failed with <paramref name="failure"/> met a node that shows a certificate no
    /// authority confirms. Any failed TLS handshake raises the same exception (a plain-HTTP port or a server that ends the
    /// handshake, for example), so the certificate is read by the same route: only a node that shows one can be used by a
    /// wallet. Never throws.</summary>
    public static async Task<bool> ShowsItsOwnCertificateAsync(Exception failure, string daemonAddress, string? proxyAddress, CancellationToken ct = default)
    {
        if (!IsUnverifiedTls(failure))
        {
            return false;
        }

        try
        {
            return !(await ReadCertificateAsync(daemonAddress, proxyAddress, ct).ConfigureAwait(false)).Vouched;
        }
        catch (Exception)
        {
            return false; // none was read, whatever stopped it
        }
    }

    /// <summary>Works like <see cref="ProbeDaemonInfoAsync(string, string?, string?, CancellationToken)"/> for a node
    /// without a pin.</summary>
    public static Task<DaemonProbe> ProbeDaemonInfoAsync(string daemonAddress, string? proxyAddress, CancellationToken ct = default) =>
        ProbeDaemonInfoAsync(daemonAddress, proxyAddress, pin: null, ct);

    /// <summary>Calls GET {daemon}/get_info and returns the node's own height and whether it has caught up with the
    /// network, or throws. With <paramref name="proxyAddress"/> ("IP address:port") the probe goes through that proxy as
    /// SOCKS4a. It has to follow the same route as the wallet backend, or a Tor user's real IP would reach the node on
    /// every probe while the wallet itself syncs over Tor. With <paramref name="pin"/> (see <see cref="NodePin"/>) the
    /// node is accepted only when its leaf certificate is the pinned one, whatever the chain or the name, which is the
    /// rule wallet-rpc applies to a pinned node, and any other certificate raises
    /// <see cref="NodeCertificateChangedException"/>. Without one the address decides (<see cref="NodeTrust.For"/>): an
    /// .onion or .i2p node and a node on this computer may show any certificate, as the backend takes it.</summary>
    public static async Task<DaemonProbe> ProbeDaemonInfoAsync(string daemonAddress, string? proxyAddress, string? pin, CancellationToken ct = default) =>
        await ProbeDaemonInfoAsync(daemonAddress, proxyAddress, NodeTrust.For(daemonAddress, pin, skipped: false), ct).ConfigureAwait(false);

    /// <summary>Works like <see cref="ProbeDaemonInfoAsync(string, string?, string?, CancellationToken)"/> under
    /// <paramref name="trust"/>, the way the wallet backend treats the node. <see cref="NodeTrustKind.Pinned"/> accepts
    /// only the pinned leaf. <see cref="NodeTrustKind.NotChecked"/> accepts any certificate, as the backend does with
    /// <c>--daemon-ssl-allow-any-cert</c>, so a node the backend reaches unchecked is not taken for a silent one and its
    /// height is known. An .onion or .i2p node is one of them: its name authenticates it. <see
    /// cref="NodeTrustKind.ReadFirst"/>, a node not decided yet, uses the system's certificate authorities and the node's
    /// name, as an unpinned node did in 1.0.6.</summary>
    public static async Task<DaemonProbe> ProbeDaemonInfoAsync(string daemonAddress, string? proxyAddress, NodeTrust trust, CancellationToken ct = default)
    {
        if (!DaemonAddress.TryParse(daemonAddress, out Uri baseUri))
        {
            throw new ArgumentException("Daemon address must be a valid http(s) URL.", nameof(daemonAddress));
        }

        PinCheck? check = trust.Kind == NodeTrustKind.Pinned ? PinCheckFor(daemonAddress, trust.Pin ?? string.Empty) : null;
        using HttpClient http = trust.Kind == NodeTrustKind.NotChecked
            ? DaemonClient(proxyAddress, timeout: null, accept: AcceptAnyCheck.Accept)
            : DaemonClient(proxyAddress, timeout: null, check);
        Uri probeUri = DaemonEndpoint(baseUri, "get_info");

        HttpResponseMessage response;
        try
        {
            response = await http.GetAsync(probeUri, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException) when (check?.Refused is { } shown)
        {
            throw new NodeCertificateChangedException(shown);
        }
        catch (HttpRequestException ex) when (ex.InnerException is System.Security.Authentication.AuthenticationException authEx)
        {
            throw new InvalidOperationException(
                $"The TLS connection to the node at {baseUri} could not be verified ({authEx.Message}), " +
                "so nothing proves who is answering. Pin its certificate in Manage wallet, Name & node, or choose Use without checking.", ex);
        }
        catch (HttpRequestException ex)
        {
            // .NET quotes the answer in some of its messages (a status line or a header it cannot read).
            throw new InvalidOperationException($"The daemon at {baseUri} could not be reached. Check that it is running. ({ForeignText.Clean(ex.Message, 200)})", ex);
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
    public static Task<bool> IsLocalTestChainAsync(string daemonAddress, string? proxyAddress, CancellationToken ct = default) =>
        IsLocalTestChainAsync(daemonAddress, proxyAddress, pin: null, ct);

    /// <summary>Works like <see cref="IsLocalTestChainAsync(string, string?, CancellationToken)"/> for a node whose
    /// certificate is pinned (<see cref="NodePin"/>), which is asked under the same pin as the backend.</summary>
    public static async Task<bool> IsLocalTestChainAsync(string daemonAddress, string? proxyAddress, string? pin, CancellationToken ct = default) =>
        await ProbeLocalTestChainAsync(daemonAddress, proxyAddress, pin, ct).ConfigureAwait(false) == LocalTestChain.Yes;

    /// <summary>
    /// Works like <see cref="IsLocalTestChainAsync"/> but separates a negative answer from an unknown one. The result
    /// is <see cref="LocalTestChain.No"/> for a remote node (which is not asked) and for a local node that answered as
    /// anything other than the user's test chain, and <see cref="LocalTestChain.Unknown"/> when the request failed or
    /// the body was not JSON. A wallet moved to another node is restarted when a definite answer differs from the one
    /// it started with, and never because of an unknown.
    /// </summary>
    public static Task<LocalTestChain> ProbeLocalTestChainAsync(string daemonAddress, string? proxyAddress, CancellationToken ct = default) =>
        ProbeLocalTestChainAsync(daemonAddress, proxyAddress, pin: null, ct);

    /// <summary>Works like <see cref="ProbeLocalTestChainAsync(string, string?, CancellationToken)"/> for a node whose
    /// certificate is pinned (<see cref="NodePin"/>). A node that shows another certificate answers as unknown.</summary>
    public static async Task<LocalTestChain> ProbeLocalTestChainAsync(string daemonAddress, string? proxyAddress, string? pin, CancellationToken ct = default)
    {
        if (!DaemonAddress.IsLoopback(daemonAddress) || !DaemonAddress.TryParse(daemonAddress, out Uri baseUri))
        {
            return LocalTestChain.No;
        }

        try
        {
            // A local node is reached directly, as the wallet reaches it, because Tor refuses loopback addresses and a
            // proxied request could only ever return unknown. The proxyAddress parameter is kept for callers and ignored.
            using HttpClient http = DaemonClient(proxyAddress: null, TimeSpan.FromSeconds(5), PinCheckFor(daemonAddress, pin));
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
    /// Returns the program file of the monerod behind <paramref name="daemonAddress"/> when it is the user's own local
    /// node (<see cref="IsOwnLocalNode"/>) and every process listening on its port runs one program named monerod
    /// (monerod.exe on Windows), and null otherwise. Any other program of the user's account on the node's port (a
    /// development server, another wallet, a tool left running) is refused, so the key images of
    /// <see cref="MoneroWalletService.RescanSpentAsync"/> go to a monerod only. A renamed program of the same account
    /// still passes: that account can already read the wallet's session.
    /// </summary>
    internal static string? OwnLocalNodeProgram(string? daemonAddress)
    {
        if (!IsOwnLocalNode(daemonAddress) || !DaemonAddress.TryParse(daemonAddress, out Uri uri)
            || PortOwnerCheck.ListenerProcessIds(uri.Port) is not { Count: > 0 } pids)
        {
            return null;
        }

        string?[] images = pids.Select(ProgramOf).Distinct(StringComparer.Ordinal).ToArray();
        return images.Length == 1 && IsMonerodProgram(images[0]) && IsOwnLocalNode(daemonAddress) ? images[0] : null;
    }

    /// <summary>Returns whether <paramref name="path"/> names a program file called monerod (monerod.exe on Windows,
    /// in any case there).</summary>
    internal static bool IsMonerodProgram(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return false;
        }

        string name = Path.GetFileName(path);
        return OperatingSystem.IsWindows()
            ? string.Equals(name, "monerod.exe", StringComparison.OrdinalIgnoreCase)
            : string.Equals(name, "monerod", StringComparison.Ordinal);
    }

    /// <summary>Returns the program file of process <paramref name="pid"/>, or null when it cannot be read.</summary>
    private static string? ProgramOf(int pid)
    {
        try
        {
            if (OperatingSystem.IsLinux())
            {
                return new FileInfo($"/proc/{pid}/exe").LinkTarget;
            }

            using var process = System.Diagnostics.Process.GetProcessById(pid);
            return process.MainModule?.FileName;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Creates an HTTP client that reaches the node by the same route as wallet-rpc: through the user's SOCKS proxy
    /// when one is set, and directly otherwise. Wallet-rpc ignores system and environment proxies, so these clients do
    /// as well; otherwise a probe could take another path and leave from another IP. A monerod never redirects and
    /// answers in a few KiB, so redirects are not followed (one could send the probe to any host, off the route) and
    /// at most 64 KiB of a body is read.
    /// </summary>
    internal static HttpClient DaemonClient(string? proxyAddress, TimeSpan? timeout = null) =>
        DaemonClient(proxyAddress, timeout, check: null);

    /// <summary>Creates the client of <see cref="DaemonClient(string?, TimeSpan?)"/>. With <paramref name="check"/>, the
    /// TLS handshake accepts the node only when its leaf certificate is the pinned one, whatever the chain or the name
    /// (the rule wallet-rpc applies to a pinned node), and system certificate authorities play no part.</summary>
    internal static HttpClient DaemonClient(string? proxyAddress, TimeSpan? timeout, PinCheck? check) =>
        DaemonClient(proxyAddress, timeout, accept: check is null ? null : check.Accept);

    /// <summary>Creates the client of <see cref="DaemonClient(string?, TimeSpan?)"/>, whose TLS handshake accepts the node
    /// exactly when <paramref name="accept"/> accepts its leaf certificate (a <see cref="PinCheck"/>, or
    /// <see cref="AcceptAnyCheck"/> for a node the backend does not check), or by the system's rules without one.</summary>
    private static HttpClient DaemonClient(string? proxyAddress, TimeSpan? timeout, Func<System.Security.Cryptography.X509Certificates.X509Certificate?, bool>? accept)
    {
        SocketsHttpHandler handler = NodeHandler(proxyAddress);
        if (accept is not null)
        {
            handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, _, _) => accept(certificate);
        }

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = timeout ?? ProbeTimeout,
            MaxResponseContentBufferSize = MaxProbeResponseBytes,
        };
    }

    /// <summary>Creates the handler behind every node request: no system or environment proxy, no redirects, the
    /// user's SOCKS proxy when one is set, and TLS kept on that route (<see cref="KeepTlsOnRoute"/>).</summary>
    private static SocketsHttpHandler NodeHandler(string? proxyAddress)
    {
        var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false };
        KeepTlsOnRoute(handler);
        ConnectOnlyWhileWanted(handler);
        if (!string.IsNullOrWhiteSpace(proxyAddress))
        {
            // SOCKS4a, the only SOCKS version wallet-rpc speaks, so a proxy that passes the program's checks also
            // carries the wallet's traffic. The node's name still goes to the proxy, not to a local lookup.
            handler.Proxy = new System.Net.WebProxy("socks4a://" + proxyAddress.Trim());
            handler.UseProxy = true;
        }

        return handler;
    }

    /// <summary>
    /// Keeps the TLS handshakes of <paramref name="handler"/> to the route its requests take. The certificate chain is
    /// built only from what the server sends and the certificates on this computer: otherwise .NET fetches a missing
    /// issuer, or revocation data, from an address the certificate names, with a client of its own that knows nothing
    /// of the SOCKS proxy, so whoever answers the handshake (the node, or a Tor exit relay in its place) would get a
    /// direct connection from the user's IP address. No TLS session is resumed either: .NET keeps client sessions per
    /// host name for the whole process, and a session offered again on another wallet's Tor port, or after a lock,
    /// would show the server that both connections come from one program.
    /// </summary>
    internal static void KeepTlsOnRoute(SocketsHttpHandler handler)
    {
        handler.SslOptions.CertificateChainPolicy = new System.Security.Cryptography.X509Certificates.X509ChainPolicy
        {
            DisableCertificateDownloads = true,
            RevocationMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck,
        };
        handler.SslOptions.AllowTlsResume = false;
    }

    /// <summary>Makes the connections of <paramref name="handler"/> as .NET does, except that a request canceled while a name is
    /// looked up connects to nothing. The lookup itself cannot be canceled on Linux, and .NET would still send the first
    /// packet to the address it gets, after the user chose another route or none.</summary>
    internal static void ConnectOnlyWhileWanted(SocketsHttpHandler handler) => handler.ConnectCallback = async (context, ct) =>
        new System.Net.Sockets.NetworkStream(await ConnectAsync(context.DnsEndPoint, System.Net.Dns.GetHostAddressesAsync, ct).ConfigureAwait(false), ownsSocket: true);

    /// <summary>Looks the host up with <paramref name="lookUp"/> and connects to it, unless <paramref name="ct"/> was canceled
    /// by then.</summary>
    internal static async Task<System.Net.Sockets.Socket> ConnectAsync(System.Net.DnsEndPoint host,
        Func<string, CancellationToken, Task<System.Net.IPAddress[]>> lookUp, CancellationToken ct)
    {
        System.Net.IPAddress[] addresses = await lookUp(host.Host, ct).ConfigureAwait(false);
        var socket = new System.Net.Sockets.Socket(System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(addresses, host.Port, ct).ConfigureAwait(false);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(10);

    internal const int MaxProbeResponseBytes = 64 * 1024;

    /// <summary>Returns the check for <paramref name="pin"/>, or null without one. A pin is refused for a node that
    /// cannot be pinned (<see cref="NodePin.CanPin"/>) and in any form other than the stored one, so a malformed value
    /// never turns into a check that accepts nothing or anything.</summary>
    private static PinCheck? PinCheckFor(string daemonAddress, string? pin)
    {
        if (pin is null)
        {
            return null;
        }

        if (!NodePin.IsPin(pin) || !NodePin.CanPin(daemonAddress))
        {
            throw new ArgumentException("A certificate pin applies to an https:// node only and has 64 lower-case hex digits.", nameof(pin));
        }

        return new PinCheck(pin);
    }

    /// <summary>
    /// Reads the certificate the node at <paramref name="daemonAddress"/> shows, by the given route, so the user can
    /// compare it and pin it. Only the TLS handshake runs: the leaf certificate is recorded and then refused, so no
    /// HTTP request reaches the node. It has the same timeout and route rules as the node checks.
    /// </summary>
    /// <exception cref="ArgumentException">The address is not an https:// node that can be pinned.</exception>
    /// <exception cref="InvalidOperationException">The node could not be reached or showed no certificate.</exception>
    public static Task<NodeCertificate> ReadCertificateAsync(string daemonAddress, string? proxyAddress, CancellationToken ct = default) =>
        ReadCertificateAsync(daemonAddress, proxyAddress, ProbeTimeout, ct);

    /// <summary>As <see cref="ReadCertificateAsync(string, string?, CancellationToken)"/>, with <paramref name="timeout"/>
    /// for the whole read in place of the node checks' 10 s.</summary>
    internal static async Task<NodeCertificate> ReadCertificateAsync(string daemonAddress, string? proxyAddress, TimeSpan timeout, CancellationToken ct)
    {
        if (!NodePin.CanPin(daemonAddress) || !DaemonAddress.TryParse(daemonAddress, out Uri baseUri))
        {
            throw new ArgumentException("Only the certificate of an https:// node can be read and pinned.", nameof(daemonAddress));
        }

        NodeCertificate? shown = null;
        SocketsHttpHandler handler = NodeHandler(proxyAddress);
        handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
        {
            if (certificate is not null && shown is null)
            {
                using System.Security.Cryptography.X509Certificates.X509Certificate2 leaf =
                    System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                shown = new NodeCertificate(
                    NodePin.Of(leaf),
                    ForeignText.Clean(leaf.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, forIssuer: false), 120),
                    ForeignText.Clean(leaf.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, forIssuer: true), 120),
                    leaf.NotAfter.ToUniversalTime(),
                    errors == System.Net.Security.SslPolicyErrors.None);
            }

            return false; // the handshake ends here, before any request
        };

        using var http = new HttpClient(handler, disposeHandler: true) { Timeout = timeout, MaxResponseContentBufferSize = MaxProbeResponseBytes };
        try
        {
            using HttpResponseMessage response = await http.GetAsync(DaemonEndpoint(baseUri, "get_info"), ct).ConfigureAwait(false);
        }
        catch (HttpRequestException) when (shown is not null)
        {
            // The refusal above, as intended.
        }
        catch (HttpRequestException ex)
        {
            throw new InvalidOperationException($"The node at {baseUri} could not be reached. Check that it is running. ({ForeignText.Clean(ex.Message, 200)})", ex);
        }

        return shown ?? throw new InvalidOperationException($"The node at {baseUri} showed no certificate.");
    }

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
