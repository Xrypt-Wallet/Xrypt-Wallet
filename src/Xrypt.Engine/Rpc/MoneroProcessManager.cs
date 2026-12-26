using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Xrypt.Engine.Files;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.Engine.Rpc;

/// <summary>Holds the launch options for the wallet-rpc child.</summary>
public sealed record WalletRpcOptions
{
    /// <summary>Gets the SOCKS proxy ("host:port") for the backend's node traffic, such as Tor at 127.0.0.1:9050.
    /// Null or empty means a direct connection.</summary>
    public string? ProxyAddress { get; init; }

    /// <summary>Gets whether --allow-mismatched-daemon-version is always passed. It exists for tests and must not be
    /// used against a public network. A local <c>monerod --regtest</c> node does not need it, because that case is
    /// detected (see <see cref="MoneroDiagnostics.IsLocalTestChainAsync"/>).</summary>
    public bool AllowMismatchedDaemonVersion { get; init; }

    /// <summary>Gets whether the backend runs without any node: wallet-rpc starts with <c>offline=1</c>, is told no node
    /// address and no proxy, and Xrypt contacts no node for it either. A wallet that never synced can then import outputs
    /// and sign, which wallet-rpc refuses to one that did.</summary>
    public bool Offline { get; init; }

    /// <summary>Gets a port to bind instead of a random free one, so a test can occupy it first and act as the
    /// process that took the backend's port. Tests only.</summary>
    internal int? FixedPortForTesting { get; init; }

    /// <summary>Gets a port to bind on the first attempt only, with free ports after that, so a test can act as the
    /// program that takes the port between selection and binding. Tests only.</summary>
    internal int? FirstPortForTesting { get; init; }

    /// <summary>Gets what is told the name of each method the session client calls, so a test can check their order. Tests
    /// only.</summary>
    internal Action<string>? CalledForTesting { get; init; }

    /// <summary>Gets whether the backend only makes or checks a wallet (it reads an address and stops), so it never reads
    /// a node's certificate first: a node not pinned yet is reached without checking its certificate, as before 1.0.7. A
    /// pinned node stays pinned.</summary>
    internal bool IsHelper { get; init; }
}

/// <summary>Signals that another process answered on the port chosen for the backend because it took the port before
/// the child bound it. Nothing was sent to it, and the launch can retry on another port.</summary>
public sealed class BackendPortTakenException(string message) : InvalidOperationException(message);

/// <summary>
/// Starts and supervises a monero-wallet-rpc child on a random loopback port. Everything the child writes goes into a
/// single private session directory (0700) that is shredded on stop:
/// <code>
///   xrypt_*/wallet/          restored wallet files (--wallet-dir)
///   xrypt_*/ringdb/          shared ring database (--shared-ringdb-dir, otherwise ~/.shared-ringdb)
///   xrypt_*/wallet-rpc.log   the wallet-rpc log  (--log-file, otherwise the working directory)
///   xrypt_*/rpc.conf         per-session RPC credentials (0600, shredded once the server is up)
///   xrypt_*/rpc-tls.key      per-session TLS key of the RPC server (0600, shredded once the server is up)
///   xrypt_*/rpc-tls.crt      its self-signed certificate (shredded with the key)
/// </code>
/// The server requires HTTP Digest authentication with those random credentials, so neither a web page (CSRF or DNS
/// rebinding) nor another local process can drive the open wallet. It serves the RPC over TLS with the session
/// certificate, and the clients accept no other (<see cref="ServerPin"/>), which authenticates the server. Where the OS
/// supports it, the listening socket is also confirmed to belong to the child before any secret is sent.
/// <para>
/// Under Enhanced Security on Linux the child is closed to every other program of the account
/// (<see cref="ClosedBackend"/>), this one included, so its sockets cannot be listed. The TLS key then proves the child
/// instead: it is never written to a file and goes to the closed child alone, through a pipe, so only the child can
/// complete a handshake with the session certificate. The server also accepts only this program's client certificate,
/// so the login in rpc.conf is of no use to a program that read the file in time.
/// </para>
/// </summary>
public sealed class MoneroProcessManager : IAsyncDisposable
{
    private readonly string _walletRpcBinary;
    private readonly WalletRpcOptions _options;
    private Process? _process;
    private int _port;
    private string? _sessionDir;
    private ManualResetEventSlim? _parentThreadRelease; // set by StartChildAsync

    // Enhanced Security on Linux: the child was started closed and alone holds the session's TLS key.
    private bool _isClosed;
    private System.Security.Cryptography.X509Certificates.X509Certificate2? _clientCertificate;
    private readonly ConcurrentQueue<string> _stderrTail = new();
    private const int StderrTailMax = 60;

    /// <summary>The wallet file name inside the session --wallet-dir.</summary>
    internal const string WalletFileName = "w";

    public Uri? Endpoint { get; private set; }

    /// <summary>The file names of the session's RPC TLS key and certificate in the session directory.</summary>
    internal const string RpcKeyFileName = "rpc-tls.key";
    internal const string RpcCertificateFileName = "rpc-tls.crt";

    /// <summary>Gets the pin (<see cref="NodePin"/>) of the certificate the child serves its RPC with in this session.
    /// The clients of the session accept only that certificate. Null before the first launch.</summary>
    internal string? ServerPin { get; private set; }

    /// <summary>Gets whether the node is the user's own private test chain (a local regtest node), which the UI labels
    /// as a test chain rather than a real network.</summary>
    public bool IsLocalTestChain { get; private set; }

    /// <summary>Gets the current session directory, where tests inspect what the child writes.</summary>
    internal string? SessionDirectory => _sessionDir;

    /// <summary>Gets the child PID while it runs, which tests use to read its command line.</summary>
    internal int? ProcessId => _process?.Id;

    /// <summary>Gets whether the config file bytes of the last start held the whole line <c>untrusted-daemon=1</c>,
    /// read from those bytes just before they were written. The flag is not on the command line and the file is shredded
    /// once the backend is up, so tests read it here; it holds no node address and no credential.</summary>
    internal bool PassedUntrustedDaemon { get; private set; }

    /// <summary>Gets whether the config file bytes of the last start held <c>daemon-ssl-allow-any-cert=1</c>, read like
    /// <see cref="PassedUntrustedDaemon"/>, so tests see whether the backend checks the node's certificate.</summary>
    internal bool PassedAllowAnyCert { get; private set; }

    /// <summary>Gets whether the config file bytes of the last start held <c>offline=1</c>, read like
    /// <see cref="PassedUntrustedDaemon"/>.</summary>
    internal bool PassedOffline { get; private set; }

    /// <summary>Gets the certificate the node showed when this launch read it first (a node not pinned yet, see
    /// <see cref="NodeTrust"/>). The backend runs pinned to it for the session, and the program offers to keep the pin;
    /// nothing stores it here. Null when the launch used a stored pin, checked nothing, or has not read yet.</summary>
    public NodeCertificate? SessionCertificate { get; private set; }

    /// <summary>Gets or sets whether opening a wallet leaves the timed refresh of the backend off, so the scan waits until the
    /// caller has created the wallet's subaddresses and turns it on. Kept files can be older than the address counts. A scan that starts first skips a payment to an
    /// address more than 200 past the last one known, and never goes back for it.</summary>
    internal bool HoldsScan { get; set; }

    public MoneroProcessManager(string walletRpcBinary, string? proxyAddress = null)
        : this(walletRpcBinary, new WalletRpcOptions { ProxyAddress = proxyAddress })
    {
    }

    public MoneroProcessManager(string walletRpcBinary, WalletRpcOptions options)
    {
        _walletRpcBinary = walletRpcBinary ?? throw new ArgumentNullException(nameof(walletRpcBinary));
        ArgumentNullException.ThrowIfNull(options);
        _options = options with
        {
            ProxyAddress = string.IsNullOrWhiteSpace(options.ProxyAddress) ? null : options.ProxyAddress.Trim(),
        };
    }

    private static int FreeLocalPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }
        finally
        {
            listener.Stop();
        }
    }

    private static string NetworkFlag(MoneroNetwork network) => network switch
    {
        MoneroNetwork.Stagenet => "--stagenet",
        MoneroNetwork.Testnet => "--testnet",
        _ => string.Empty,
    };

    /// <summary>
    /// Restores a wallet into a new session directory from its seed or from its keys (full or view-only), according to
    /// <see cref="WalletCredentials.Kind"/>. monero-wallet-rpc starts without an open wallet, so startup never waits
    /// for the node, and the wallet is then restored with restore_deterministic_wallet or generate_from_keys and syncs
    /// in the background.
    /// </summary>
    public Task<MoneroRpcClient> StartFromSeedAsync(WalletCredentials secrets, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        if (secrets.Kind == WalletKind.Seed && string.IsNullOrWhiteSpace(secrets.Mnemonic))
        {
            throw new ArgumentException("WalletCredentials.Mnemonic is empty.", nameof(secrets));
        }

        if (secrets.Kind != WalletKind.Seed
            && (string.IsNullOrWhiteSpace(secrets.Address) || string.IsNullOrWhiteSpace(secrets.ViewKey)
                || (secrets.Kind == WalletKind.Keys && string.IsNullOrWhiteSpace(secrets.SpendKey))))
        {
            throw new ArgumentException("The wallet's address or keys are missing.", nameof(secrets));
        }

        return StartFromSeedInternalAsync(secrets, null, ct);
    }

    /// <summary>
    /// Restores a secure wallet from the seed words in <paramref name="secrets"/>, using the typed passphrase as seed
    /// offset and writing the files under the password in <paramref name="typed"/>. Both values travel from pinned
    /// memory into the request. The stored <see cref="WalletCredentials.SeedOffset"/> and
    /// <see cref="WalletCredentials.EphemeralWalletPassword"/> have to be empty, since nothing of the kind is stored for
    /// a secure wallet, and a wallet without seed words is rejected.
    /// </summary>
    public Task<MoneroRpcClient> StartFromSeedAsync(WalletCredentials secrets, EnteredKeys typed, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(typed);
        RefuseStoredSecrets(secrets, typed);
        return StartFromSeedInternalAsync(secrets, typed, ct);
    }

    /// <summary>Ensures a typed open never falls back on stored values. The words alone (an empty offset) would open a
    /// different wallet, and so would a stray stored offset.</summary>
    private static void RefuseStoredSecrets(WalletCredentials secrets, EnteredKeys typed)
    {
        if (secrets.Kind != WalletKind.Seed || string.IsNullOrWhiteSpace(secrets.Mnemonic))
        {
            throw new ArgumentException("A secure wallet needs seed words.", nameof(secrets));
        }

        if (secrets.SeedOffset.Length > 0 || secrets.EphemeralWalletPassword.Length > 0)
        {
            throw new ArgumentException("The passphrase and file password of a secure wallet are typed each time and are not stored.", nameof(secrets));
        }

        if (typed.IsDisposed || typed.SeedOffset.Length == 0 || typed.FilePassword.Length == 0)
        {
            throw new ArgumentException("The secure wallet passphrase is no longer in memory, so it has to be typed again.", nameof(typed));
        }
    }

    private async Task<MoneroRpcClient> StartFromSeedInternalAsync(WalletCredentials secrets, EnteredKeys? typed, CancellationToken ct)
    {
        MoneroRpcClient client = await LaunchAsync(secrets.Network, secrets.DaemonAddress, secrets.TrustFor(secrets.DaemonAddress), ct).ConfigureAwait(false);

        try
        {
            if (HoldsScan)
            {
                await client.AutoRefreshAsync(false, ct).ConfigureAwait(false); // before the wallet exists, so no scan slips in
            }

            EnsureBackendIsOurs(); // the final check before the seed or keys are sent
            if (typed is not null)
            {
                await client.RestoreDeterministicWalletAsync(
                    filename: WalletFileName,
                    password: typed.FilePassword,
                    seed: secrets.Mnemonic.Trim(),
                    restoreHeight: secrets.RestoreHeight,
                    seedOffset: typed.SeedOffset,
                    ct).ConfigureAwait(false);
            }
            else if (secrets.Kind == WalletKind.Seed)
            {
                await client.RestoreDeterministicWalletAsync(
                    filename: WalletFileName,
                    password: secrets.EphemeralWalletPassword,
                    seed: secrets.Mnemonic.Trim(),
                    restoreHeight: secrets.RestoreHeight,
                    seedOffset: secrets.SeedOffset ?? string.Empty,
                    ct).ConfigureAwait(false);
            }
            else
            {
                await client.GenerateFromKeysAsync(
                    filename: WalletFileName,
                    password: secrets.EphemeralWalletPassword,
                    address: secrets.Address.Trim(),
                    viewKey: secrets.ViewKey.Trim(),
                    spendKey: secrets.Kind == WalletKind.Keys ? secrets.SpendKey.Trim() : string.Empty,
                    restoreHeight: secrets.RestoreHeight,
                    ct).ConfigureAwait(false);
            }

            // Nothing about the node, height or kind is logged here, because the log persists and per-wallet details
            // (a restore height is specific to a seed) would let it distinguish two wallets.
        }
        catch
        {
            client.Dispose();
            await StopAsync().ConfigureAwait(false); // a failure leaves no process or session folder behind
            throw;
        }

        return client;
    }

    /// <summary>
    /// Opens a wallet from files an earlier backend wrote (<see cref="WalletFiles"/>). The files are placed in a new
    /// session directory and loaded with open_wallet, so the scan resumes where it stopped. When the opened wallet is not
    /// the one in <paramref name="secrets"/> the call fails and stops the backend; its main address has to match the
    /// address recorded with the files and, when known, the wallet's own address.
    /// </summary>
    public Task<MoneroRpcClient> StartFromFilesAsync(WalletCredentials secrets, WalletFiles files, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(files);
        return StartFromFilesCoreAsync(secrets, files, null, ct);
    }

    /// <summary>
    /// Opens a secure wallet's files from the folder the user picked (<see cref="KeptWalletFiles"/>) with the password
    /// derived from the passphrase, so files written under another passphrase or for other seed words do not open. The
    /// main address is checked against <paramref name="secrets"/> when known, and against the address recorded with
    /// <paramref name="files"/> when there is one; files read from the folder carry none.
    /// </summary>
    public Task<MoneroRpcClient> StartFromFilesAsync(WalletCredentials secrets, WalletFiles files, EnteredKeys typed, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(files);
        ArgumentNullException.ThrowIfNull(typed);
        RefuseStoredSecrets(secrets, typed);
        return StartFromFilesCoreAsync(secrets, files, typed, ct);
    }

    private async Task<MoneroRpcClient> StartFromFilesCoreAsync(WalletCredentials secrets, WalletFiles files, EnteredKeys? typed, CancellationToken ct)
    {
        MoneroRpcClient client = await LaunchAsync(secrets.Network, secrets.DaemonAddress, secrets.TrustFor(secrets.DaemonAddress), ct).ConfigureAwait(false);
        try
        {
            string walletDir = Path.Combine(_sessionDir!, "wallet");
            RestrictedFiles.WriteAllBytes(Path.Combine(walletDir, WalletFileName + ".keys"), files.Keys);
            RestrictedFiles.WriteAllBytes(Path.Combine(walletDir, WalletFileName), files.Cache);
            if (HoldsScan)
            {
                await client.AutoRefreshAsync(false, ct).ConfigureAwait(false); // as in a restore
            }

            EnsureBackendIsOurs(); // the wallet password is sent next
            if (typed is not null)
            {
                await client.OpenWalletAsync(WalletFileName, typed.FilePassword, ct).ConfigureAwait(false);
            }
            else
            {
                await client.OpenWalletAsync(WalletFileName, secrets.EphemeralWalletPassword, ct).ConfigureAwait(false);
            }

            EnsureBackendIsOurs();
            string address = (await client.GetAddressAsync(0, ct).ConfigureAwait(false)).Address;
            string expected = secrets.Address.Trim();
            bool hasRecordedAddress = typed is null || files.Address.Length > 0;
            if ((hasRecordedAddress && address != files.Address) || (expected.Length > 0 && address != expected))
            {
                throw new InvalidDataException("The kept wallet files belong to a different wallet.");
            }
        }
        catch
        {
            client.Dispose();
            await StopAsync().ConfigureAwait(false);
            throw;
        }

        return client;
    }

    /// <summary>
    /// Starts monero-wallet-rpc without an open wallet, ready for create_wallet or open_wallet, as seed generation
    /// requires. This helper sends the node nothing but a height question, so the node's certificate is not checked.
    /// </summary>
    public Task<MoneroRpcClient> StartServerAsync(MoneroNetwork network, string daemonAddress, CancellationToken ct = default) =>
        LaunchAsync(network, daemonAddress, NodeTrust.NotChecked, ct);

    /// <summary>Returns the trust a launch applies. A helper (<see cref="WalletRpcOptions.IsHelper"/>) that only makes or
    /// checks a wallet never reads a certificate first, so a node not pinned yet is reached unchecked; a pinned node
    /// stays pinned and an explicit skip stays a skip. Every other launch keeps <paramref name="trust"/>.</summary>
    internal static NodeTrust LaunchTrust(bool isHelper, NodeTrust trust) =>
        isHelper && trust.Kind == NodeTrustKind.ReadFirst ? NodeTrust.NotChecked : trust;

    /// <summary>The number of ports a launch tries before it gives up because other programs hold them.</summary>
    internal const int MaxLaunchAttempts = 3;

    /// <summary>
    /// Starts the child and retries on another port when the chosen one turns out to be taken. A port that was free can
    /// be grabbed before the child binds it, by another backend starting at the same time (several wallets open at
    /// unlock) or by any other program, and nothing has been sent to it at that point. A port fixed by a test is kept.
    /// </summary>
    private async Task<MoneroRpcClient> LaunchAsync(MoneroNetwork network, string daemonAddress, NodeTrust trust, CancellationToken ct)
    {
        if (Xrypt.Engine.Memory.ProcessHardening.RefusesBackends)
        {
            throw BackendNotClosedException.ForOpenProgram();
        }

        trust = LaunchTrust(_options.IsHelper, trust);
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                return await LaunchOnceAsync(network, daemonAddress, trust, attempt, ct).ConfigureAwait(false);
            }
            catch (BackendPortTakenException) when (attempt < MaxLaunchAttempts && _options.FixedPortForTesting is null)
            {
                Log.WarnOnce("wallet-rpc-port-taken", "Another process took the monero-wallet-rpc port before it was bound. Trying another port.");
            }
        }
    }

    private async Task<MoneroRpcClient> LaunchOnceAsync(MoneroNetwork network, string daemonAddress, NodeTrust trust, int attempt, CancellationToken ct)
    {
        if (_process is not null)
        {
            throw new InvalidOperationException("This manager already has a wallet process running.");
        }

        ExecutableLocator.EnsureLaunchable(_walletRpcBinary);

        // Copied first, so that the bytes that are checked are the bytes that run.
        using ClosedBackend.Copies? copies = OperatingSystem.IsLinux() && Xrypt.Engine.Memory.ProcessHardening.StartsBackendsClosed
            ? ClosedBackend.Prepare(_walletRpcBinary, SessionSweeper.SetprivPath) ?? throw new BackendNotClosedException()
            : null;
        Xrypt.Engine.Provisioning.WalletRpcInstaller.EnsureMatchesManifest(_walletRpcBinary, sha256: OperatingSystem.IsLinux() ? copies?.BackendSha256 : null);

        string? pin = null;
        if (!_options.Offline)
        {
            if (!DaemonAddress.IsValid(daemonAddress))
            {
                throw new ArgumentException("Daemon address is not a valid http(s) URL.", nameof(daemonAddress));
            }

            // The pin the backend starts under: the stored one, the one read from the node just now (a node not pinned yet),
            // or none. A certificate that cannot be read stops the launch here, before anything connects to the node.
            pin = await LaunchPinAsync(daemonAddress, trust, attempt, ct).ConfigureAwait(false);

            // Decided on each launch from the node's own report, and true only for a local node that reports a regtest
            // chain, never for mainnet, stagenet or testnet.
            IsLocalTestChain = await MoneroDiagnostics.IsLocalTestChainAsync(daemonAddress, _options.ProxyAddress, pin, ct).ConfigureAwait(false);
        }

        bool allowMismatchedDaemon = _options.AllowMismatchedDaemonVersion || IsLocalTestChain;

        _sessionDir = CreatePrivateDirectory();
        (string walletDir, string ringDbDir) = CreateDataDirectories(_sessionDir);
        string configFile = Path.Combine(_sessionDir, "rpc.conf");
        string tlsKeyFile = Path.Combine(_sessionDir, RpcKeyFileName);
        string tlsCertificateFile = Path.Combine(_sessionDir, RpcCertificateFileName);

        // The random per-session credentials go into a private config file and not onto the command line, which other
        // local users can read (/proc/<pid>/cmdline).
        var credential = new NetworkCredential(RandomHex(8), RandomHex(32));

        // The node address, the proxy and the trust and TLS flags go into the same file: on the command line any
        // local account could read which node and which route the open wallet uses (boost reads them from the
        // config file as from the command line). The port stays an argument, which the startup sweep reads.
        // Wallet-rpc may treat only the user's own local node as trusted. A loopback port held by another account
        // (for example while the user's monerod is stopped) is not trusted, and neither is any remote node.
        MoneroRpcClient? client = null;
        try
        {
            byte[] nodeLines = ConfigFileLines(_options.Offline
                ? OfflineArguments
                : DaemonConnectionArguments(daemonAddress, _options.ProxyAddress, !MoneroDiagnostics.IsOwnLocalNode(daemonAddress), pin));
            byte[] login = RpcLoginLine(credential.UserName, credential.Password);
            byte[] config = new byte[login.Length + nodeLines.Length];
            login.CopyTo(config, 0);
            nodeLines.CopyTo(config, login.Length);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(login);

            if (copies is not null)
            {
                _clientCertificate = NewClientCertificate();
                config = WithAllowedClient(config, NodePin.Of(_clientCertificate));
            }

            PassedUntrustedDaemon = HasConfigLine(config, "untrusted-daemon=1"u8); // what wallet-rpc is told, read in place
            PassedAllowAnyCert = HasConfigLine(config, "daemon-ssl-allow-any-cert=1"u8);
            PassedOffline = HasConfigLine(config, "offline=1"u8);
            if (OperatingSystem.IsLinux() && copies is not null)
            {
                try
                {
                    configFile = copies.AddConfig(config); // zeroes config
                }
                catch (IOException)
                {
                    throw new BackendNotClosedException();
                }
            }
            else
            {
                WritePrivateFile(configFile, config); // zeroes config
            }

            // The child serves its RPC over TLS with a certificate made for this session, and the clients accept that
            // certificate alone, so Digest (which authenticates only the client) is no longer the only proof: a process
            // that took the port cannot complete a handshake and never receives a request. The key is written like the
            // config file and shredded with it once the server is up.
            (byte[] tlsKey, byte[] tlsCertificate, string serverPin) = NewSessionCertificate();
            if (copies is null)
            {
                WritePrivateFile(tlsKeyFile, tlsKey); // zeroes tlsKey
            }

            WritePrivateFile(tlsCertificateFile, tlsCertificate);
            ServerPin = serverPin;

            int port = _options.FixedPortForTesting ?? (attempt == 1 ? _options.FirstPortForTesting : null) ?? FreeLocalPort();
            _port = port;
            Endpoint = new Uri($"https://127.0.0.1:{port}");

            var psi = new ProcessStartInfo
            {
                FileName = (OperatingSystem.IsLinux() ? copies?.Backend : null) ?? _walletRpcBinary,
                WorkingDirectory = _sessionDir, // relative writes land in the folder that is shredded
                UseShellExecute = false,
                RedirectStandardInput = copies is not null, // carries the TLS key
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            void Arg(string name, string? value = null)
            {
                psi.ArgumentList.Add(name);
                if (value is not null)
                {
                    psi.ArgumentList.Add(value);
                }
            }

            Arg("--rpc-bind-ip", "127.0.0.1");
            Arg("--rpc-bind-port", port.ToString(CultureInfo.InvariantCulture));
            Arg("--config-file", configFile);
            Arg("--rpc-ssl", "enabled"); // never "autodetect", which would also answer plain HTTP
            Arg("--rpc-ssl-private-key", copies is null ? tlsKeyFile : "/dev/stdin");
            Arg("--rpc-ssl-certificate", tlsCertificateFile);
            Arg("--wallet-dir", walletDir);

            // The wallet-rpc log is limited to errors, because the default level writes a plain-text line with the
            // transaction id and amount for every output received or spent, and that would survive a crash in the
            // session folder. Nothing reads the file; --log-file only keeps it out of the program folder.
            Arg("--log-file", Path.Combine(_sessionDir, "wallet-rpc.log"));
            Arg("--log-level", "*:ERROR");
            Arg("--shared-ringdb-dir", ringDbDir);
            string netFlag = NetworkFlag(network);
            if (netFlag.Length > 0)
            {
                Arg(netFlag);
            }

            if (allowMismatchedDaemon)
            {
                Arg("--allow-mismatched-daemon-version");
            }

            _process = await StartChildAsync(psi, copies, tlsKey).ConfigureAwait(false);
            Live.TryAdd(this, 0);

            // Under Enhanced Security on Windows, the child's memory (which holds the open wallet) is closed to other
            // programs, now or as soon as the setting is turned on. This comes first, because a program that opens
            // the child before its access list is replaced keeps that access, so nothing slow may precede it.
            Xrypt.Engine.Memory.ProcessHardening.Track(_process);

            // The owner record lets a later startup sweep tell a running second instance from a crash orphan, and
            // stop an orphaned wallet-rpc, without guessing from modification times.
            WritePrivateFile(Path.Combine(_sessionDir, SessionSweeper.PidFileName),
                SessionSweeper.PidFileContents(Environment.ProcessId, _process));

            // The job ties the child to this process, so if Xrypt crashes or is killed the OS closes the job handle
            // and ends wallet-rpc together with the open wallet.
            WindowsChildJob.TryAssign(_process);

            // Both pipes have to be drained, or a talkative child fills the buffer and blocks.
            _process.OutputDataReceived += (_, _) => { /* stdout is discarded */ };
            // The sender parameter is named, because a lone lambda parameter called "_" is a real variable of type
            // object that would capture the "out _" discard below and fail to compile (CS1503).
            _process.ErrorDataReceived += (sender, e) =>
            {
                if (e.Data is null)
                {
                    return;
                }

                _stderrTail.Enqueue(e.Data);
                while (_stderrTail.Count > StderrTailMax)
                {
                    _stderrTail.TryDequeue(out _);
                }
            };
            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();

            if (copies is not null)
            {
                await HandKeyToClosedChildAsync(_process, copies, tlsKey, ct).ConfigureAwait(false); // zeroes tlsKey
            }

            // The readiness poll runs on a client of its own that is disposed before the session client exists. Its
            // connection was made before the ownership check, so whoever accepted it (a program that held the port
            // for a moment and gave it back to the child) could otherwise receive the seed over the pooled
            // connection. Every connection of the session client is made after the check, while the child listens.
            using (var probe = new MoneroRpcClient(Endpoint, credential, serverPin, _clientCertificate))
            {
                await WaitUntilReadyAsync(probe, port, ct).ConfigureAwait(false);
            }

            client = new MoneroRpcClient(Endpoint, credential, serverPin, _clientCertificate) { CalledForTesting = _options.CalledForTesting };

            // The server read its config and its TLS key at startup (probe-109.sh: new handshakes still show the session
            // certificate after both files are gone), so from here the credentials and the key exist only in memory.
            if (copies is null)
            {
                SecureDelete.File(configFile); // otherwise it is in the memory of the backend
            }

            SecureDelete.File(tlsKeyFile);
            SecureDelete.File(tlsCertificateFile);

            return client;
        }
        catch (Exception ex)
        {
            Log.ErrorOnce("wallet-rpc-launch", "monero-wallet-rpc launch failed", ex);

            client?.Dispose(); // a failed launch releases the HttpClient and its handler
            await StopAsync().ConfigureAwait(false); // and leaves no process or session folder
            throw;
        }
    }

    /// <summary>
    /// Returns the pin the backend starts under for <paramref name="trust"/>. A pinned node gives its pin. A node not
    /// pinned yet (<see cref="NodeTrust.ReadsFirst"/>) has its leaf certificate read by the backend's own route (Tor, the
    /// user's proxy or direct), handshake only, and gives the pin of what it showed; that certificate becomes
    /// <see cref="SessionCertificate"/>. The backend compares every later connection with it, so an impostor that appears
    /// after the read is refused. A retry on another port keeps what the first attempt read, so a launch reads once. Any
    /// other node gives none and starts unchecked, as before 1.0.7.
    /// </summary>
    /// <exception cref="NodeCertificateUnreadableException">The certificate of a node not pinned yet could not be read
    /// (the node is down, Tor or the proxy did not carry it, or it showed none). Nothing has connected to the node.</exception>
    private async Task<string?> LaunchPinAsync(string daemonAddress, NodeTrust trust, int attempt, CancellationToken ct)
    {
        if (trust.Kind == NodeTrustKind.Pinned)
        {
            SessionCertificate = null;
            return NodePin.IsPin(trust.Pin)
                ? trust.Pin
                : throw new ArgumentException("A certificate pin has 64 lower-case hex digits.", nameof(trust));
        }

        if (trust.Kind != NodeTrustKind.ReadFirst || !NodeTrust.ReadsFirst(daemonAddress))
        {
            SessionCertificate = null;
            return null;
        }

        if (attempt > 1 && SessionCertificate is { } earlier)
        {
            return earlier.Fingerprint;
        }

        SessionCertificate = null;
        NodeCertificate shown;
        try
        {
            shown = await ReadLaunchCertificateAsync(daemonAddress, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new NodeCertificateUnreadableException(ex);
        }

        if (!NodePin.IsPin(shown.Fingerprint))
        {
            throw new NodeCertificateUnreadableException(null);
        }

        SessionCertificate = shown;
        return shown.Fingerprint;
    }

    /// <summary>Gets or sets how long one certificate read at a launch may take. A TLS handshake through Tor or a slow
    /// proxy to a clearnet node can take longer than the 10 s of the interactive check, and wallet-rpc itself waited
    /// longer than that before 1.0.7. Settable for tests.</summary>
    internal static TimeSpan LaunchCertificateTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Reads the certificate for a launch, trying once more after a failure that the caller did not cause, so a
    /// circuit that dropped the first handshake does not keep the wallet from opening.</summary>
    private async Task<NodeCertificate> ReadLaunchCertificateAsync(string daemonAddress, CancellationToken ct)
    {
        for (int tryNumber = 1; ; tryNumber++)
        {
            try
            {
                return await MoneroDiagnostics.ReadCertificateAsync(daemonAddress, _options.ProxyAddress, LaunchCertificateTimeout, ct)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception) when (tryNumber < 2)
            {
                // one more read
            }
        }
    }

    private async Task<Process> StartChildAsync(ProcessStartInfo psi, ClosedBackend.Copies? copies, byte[] key)
    {
        try
        {
            (Process process, ManualResetEventSlim? release) =
                await SessionSweeper.StartWithParentDeathSignalAsync(psi, "wallet-rpc-parent", "monero-wallet-rpc", OperatingSystem.IsLinux() ? copies : null).ConfigureAwait(false);
            _parentThreadRelease = release;
            return process;
        }
        catch (System.ComponentModel.Win32Exception) when (copies is not null)
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
            throw new BackendNotClosedException(); // the system may run no programs from memory
        }
    }

    /// <summary>Signals that the backend could not be started closed (<see cref="ClosedBackend"/>). Nothing secret was
    /// handed to it. It is never started open instead: any program of the account can make the closed start fail (it can stop
    /// the child, or limit the files this process may open), and would then find an open backend that holds the seed.</summary>
    public sealed class BackendNotClosedException : InvalidOperationException
    {
        internal BackendNotClosedException(string reason)
            : base(reason + " To open wallets without this protection, turn Enhanced Security off in Settings and restart Xrypt, or start Xrypt once with --no-enhanced-security.")
        {
        }

        internal BackendNotClosedException()
            : this("Enhanced Security could not keep other programs out of the wallet backend, so the backend was not used. Try again. If this keeps " +
                   "happening, another program may be interfering, or this system does not support it.")
        {
        }

        /// <summary>The program itself is open, so no backend was started (<see cref="Xrypt.Engine.Memory.ProcessHardening.RefusesBackends"/>).</summary>
        internal static BackendNotClosedException ForOpenProgram() => new(Xrypt.Engine.Memory.ProcessHardening.InsideAccountNamespace
            ? "Enhanced Security is on, but Xrypt runs in a container or sandbox that does not keep programs outside it from reading its memory, " +
              "so no wallet opens. Start Xrypt outside of it."
            : "Enhanced Security is on, but Xrypt could not make sure that other programs are kept out of its memory, so no wallet opens.");

        /// <summary>The system hides the backend from this program.</summary>
        internal static BackendNotClosedException ForHiddenBackend() => new(
            "Enhanced Security could not check that other programs are kept out of the wallet backend, because this system hides processes " +
            "(/proc is mounted with the option hidepid), so the backend was not used.");
    }

    /// <summary>
    /// Writes the session's TLS key to the standard input of <paramref name="child"/>, which waits for it, once the child
    /// is confirmed to be closed and not traced. Until the child reads the key it lies in the pipe, which other programs
    /// could open only through the <c>/proc</c> entry of one of its two ends, and both are closed to them.
    /// </summary>
    /// <exception cref="BackendNotClosedException">The child is open to other programs. It was not given the key.</exception>
    private async Task HandKeyToClosedChildAsync(Process child, ClosedBackend.Copies copies, byte[] key, CancellationToken ct)
    {
        try
        {
            BackendAccess access = OperatingSystem.IsLinux()
                ? await ClosedBackend.LookOnceRunningAsync(child, copies.Backend, ct).ConfigureAwait(false) : BackendAccess.Open;
            if (access != BackendAccess.Closed)
            {
                throw access == BackendAccess.Hidden ? BackendNotClosedException.ForHiddenBackend() : new BackendNotClosedException();
            }

            try
            {
                await child.StandardInput.BaseStream.WriteAsync(key, ct).ConfigureAwait(false);
                child.StandardInput.Close();
            }
            catch (IOException)
            {
                // the child has ended, which the wait for its answer reports
            }

            _isClosed = true;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Gets whether the child was started and has since exited (a crash or an outside kill), which lets
    /// callers tell a vanished backend from a slow node.</summary>
    public bool HasProcessExited
    {
        get
        {
            try
            {
                return _process is { HasExited: true };
            }
            catch (InvalidOperationException)
            {
                return false; // the process handle can no longer be queried
            }
        }
    }

    /// <summary>The longest one readiness poll may take. The real server answers get_version in milliseconds.</summary>
    internal static readonly TimeSpan ReadinessAttemptTimeout = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Waits until the child answers an authenticated request. get_version works with or without an open wallet, and
    /// any RPC error also shows the server is up, except a 401, which means the session credentials were rejected.
    /// Only connection failures mean the server is not ready yet. Before returning, the listening socket is confirmed
    /// to belong to the child, so nothing secret goes to a port another process took first. <paramref name="client"/>
    /// is a throwaway that the caller disposes afterwards, since its connection was made before that check.
    /// </summary>
    private async Task WaitUntilReadyAsync(MoneroRpcClient client, int port, CancellationToken ct)
    {
        // An expired attempt counts as "not ready yet" (the catch-all below), not as a cancellation by the caller.
        const int maxAttempts = 120; // about 60 seconds when each attempt fails at once, 500 ms apart
        for (int attempt = 0; attempt < maxAttempts; attempt++)
        {
            ct.ThrowIfCancellationRequested();

            if (_process is { HasExited: true })
            {
                string stderr = LastStderr();
                string message = $"monero-wallet-rpc exited early (code {_process.ExitCode}). {stderr}";

                // The child could not bind its port: it says so, or (wallet-rpc on Windows writes nothing to stderr)
                // something still listens on the port it was given, which cannot be the child that has exited. Since the
                // RPC is TLS with the session certificate, the readiness poll no longer gets an answer from that program.
                throw stderr.Contains("already in use", StringComparison.OrdinalIgnoreCase)
                      || stderr.Contains("failed to bind", StringComparison.OrdinalIgnoreCase)
                      || PortOwnerCheck.ListenerProcessIds(port) is { Count: > 0 }
                    ? new BackendPortTakenException(message)
                    : new InvalidOperationException(message);
            }

            bool hasAnswered;
            try
            {
                // Each poll has its own short deadline, so a listener that accepts and then says nothing holds one
                // attempt for seconds rather than the client's five-minute timeout, and the exit check above runs.
                using var attemptDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                attemptDeadline.CancelAfter(ReadinessAttemptTimeout);
                await client.GetVersionAsync(attemptDeadline.Token).ConfigureAwait(false);
                hasAnswered = true;
            }
            catch (MoneroRpcClient.MoneroRpcException ex) when (ex.Code == 401)
            {
                throw new BackendPortTakenException(
                    "The wallet backend rejected this session's credentials. Another program may be using its port.");
            }
            catch (HttpRequestException) when (client.ServerCertificateRefused)
            {
                // Only the child has the session key, so another certificate means another program holds the port. The
                // handshake failed before any request was sent.
                throw new BackendPortTakenException(
                    "Another program is answering on the wallet backend's port, so Xrypt refused to send it " +
                    "your wallet. Close other wallet software and try again.");
            }
            catch (MoneroRpcClient.MoneroRpcException)
            {
                hasAnswered = true; // an RPC error still proves the server is up
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                hasAnswered = false; // the connection is not up yet
            }

            if (hasAnswered)
            {
                if (HasProcessExited)
                {
                    // Something answered although the child has exited (it could not bind the port), so it was not the child.
                    throw new BackendPortTakenException(
                        "Another program is answering on the wallet backend's port, so Xrypt refused to send it " +
                        "your wallet. Close other wallet software and try again.");
                }

                EnsureBackendIsOurs();
                return;
            }

            await Task.Delay(500, ct).ConfigureAwait(false);
        }

        throw new TimeoutException($"monero-wallet-rpc did not become ready in time. {LastStderr()}");
    }

    /// <summary>
    /// Returns the wallet-rpc <c>--daemon-ssl</c> value (also the <c>ssl_support</c> of <c>set_daemon</c>) for a node
    /// address: <c>"enabled"</c> for an <c>https://</c> node and <c>"autodetect"</c>, the wallet-rpc default, otherwise.
    /// <para>
    /// Under "autodetect", a failed TLS handshake makes wallet-rpc reconnect without TLS, so anyone on the path could
    /// strip the encryption the user asked for by typing https; "enabled" never falls back to plain HTTP.
    /// </para>
    /// <para>
    /// Wallet-rpc (wallet2.cpp make_basic and on_set_daemon, epee net_ssl.cpp has_strong_verification) refuses
    /// "enabled" with the default system CA verification when a wallet is opened or created, asking for
    /// --daemon-ssl-allow-any-cert, --daemon-ssl-ca-certificates, --daemon-ssl-allowed-fingerprints or an .onion or .i2p
    /// domain. A CA file is checked without the host name and, without --daemon-ssl-allow-chained, only as the exact
    /// leaf, so the system bundle would not provide real verification either. An https node is therefore started pinned
    /// (see <see cref="DaemonConnectionArguments"/>): to its stored pin, or to the certificate read from it at launch when
    /// it is not pinned yet (<see cref="NodeTrust"/>). Only a node the user chose not to check, a node on this computer
    /// that is not pinned, and an .onion or .i2p node get <c>--daemon-ssl-allow-any-cert</c>
    /// (<see cref="DaemonSslAllowAnyCert"/>): the traffic is encrypted and the certificate is not checked, as under
    /// "autodetect", which only logs an unverified certificate.
    /// </para>
    /// </summary>
    internal static string DaemonSslMode(string daemonAddress) =>
        Uri.TryCreate(daemonAddress.Trim(), UriKind.Absolute, out Uri? uri) && uri.Scheme == Uri.UriSchemeHttps
            ? "enabled"
            : "autodetect";

    /// <summary>Returns the wallet-rpc <c>--daemon-ssl-allow-any-cert</c> value (the <c>ssl_allow_any_cert</c> of
    /// <c>set_daemon</c>), which is true exactly when <see cref="DaemonSslMode"/> is "enabled", since wallet-rpc refuses
    /// that mode otherwise.</summary>
    internal static bool DaemonSslAllowAnyCert(string daemonAddress) => DaemonSslMode(daemonAddress) == "enabled";

    /// <summary>
    /// Returns the launch options that tell wallet-rpc how to reach the node, in the form of arguments; they are written
    /// into the session's config file (<see cref="ConfigFileLines"/>), never onto the command line. In order: the node
    /// address, TLS for an https:// node (see <see cref="DaemonSslMode"/>) and the SOCKS proxy (built-in Tor or the
    /// user's own), so the node never learns the user's real IP address.
    /// <para>
    /// Without <paramref name="pin"/>, <c>--daemon-ssl-allow-any-cert</c> is added once, for an https:// node and for
    /// any proxy. Since 1.0.7 a launch passes a pin for every https:// node it can check (pinned, or read first), so no
    /// pin means a node the user chose not to check, a loopback node, an .onion or .i2p node, an http:// node or a helper
    /// backend. With <c>--proxy</c>, wallet2.cpp make_basic refuses to open or create a wallet unless the node can be
    /// verified or verification is waived, and only an .onion or .i2p address with a port counts as verified, so without
    /// the flag no such clearnet node would work over Tor or a proxy. The certificate is then not checked, the same as the
    /// wallet-rpc default for an http:// node, which tries TLS first and accepts any certificate. The flag is never
    /// repeated, because wallet-rpc refuses to start with a duplicate.
    /// </para>
    /// <para>
    /// <paramref name="untrustedDaemon"/> adds <c>--untrusted-daemon</c>. By default wallet-rpc trusts any node on a
    /// loopback address, whoever runs it (wallet2.cpp make_basic, "Daemon is local, assuming trusted"), so the caller
    /// passes true for every node that is not the user's own (<see cref="MoneroDiagnostics.IsOwnLocalNode"/>), the same
    /// rule a node switch applies. The user's own node gets neither flag and keeps the default. <c>--trusted-daemon</c>
    /// is never passed, because wallet-rpc refuses to start with both.
    /// </para>
    /// <para>
    /// With <paramref name="pin"/> (see <see cref="NodePin"/>) the node is pinned: <c>--daemon-ssl enabled</c> and
    /// <c>--daemon-ssl-allowed-fingerprints</c>, with or without a proxy, and never <c>--daemon-ssl-allow-any-cert</c>,
    /// which would switch verification off and make wallet-rpc ignore the pin. wallet-rpc enforces a pin only under
    /// "enabled", and a pin counts as strong verification under <c>--proxy</c>, so no other flag is needed. A pin that
    /// is malformed, or given for a node that cannot be pinned, throws instead of falling back to an unpinned launch.
    /// </para>
    /// </summary>
    internal static IReadOnlyList<string> DaemonConnectionArguments(string daemonAddress, string? proxyAddress, bool untrustedDaemon, string? pin = null)
    {
        if (pin is not null && (!NodePin.IsPin(pin) || !NodePin.CanPin(daemonAddress)))
        {
            throw new ArgumentException("A certificate pin applies to an https:// node only and has 64 lower-case hex digits.", nameof(pin));
        }

        var arguments = new List<string> { "--daemon-address", daemonAddress.Trim() };
        if (DaemonSslMode(daemonAddress) == "enabled")
        {
            arguments.Add("--daemon-ssl");
            arguments.Add("enabled");
        }

        if (pin is not null)
        {
            arguments.Add("--daemon-ssl-allowed-fingerprints");
            arguments.Add(pin);
        }
        else if (proxyAddress is not null || DaemonSslAllowAnyCert(daemonAddress))
        {
            arguments.Add("--daemon-ssl-allow-any-cert");
        }

        if (proxyAddress is not null)
        {
            arguments.Add("--proxy");
            arguments.Add(proxyAddress);
        }

        if (untrustedDaemon)
        {
            arguments.Add("--untrusted-daemon");
        }

        if (arguments.Contains("--daemon-ssl-allow-any-cert") && arguments.Contains("--daemon-ssl-allowed-fingerprints"))
        {
            throw new InvalidOperationException("A pinned node must never be started with certificate checks switched off.");
        }

        return arguments;
    }

    /// <summary>
    /// Throws unless the server on the backend port is verifiably the child this manager started and that child is
    /// still running. It is called when the server first answers and again just before the first call that carries a
    /// secret. The check fails closed: only a definite match passes, it always throws where ownership cannot be checked
    /// (a system other than Windows, Linux and macOS), and a child that exited after losing the port to another process fails it too.
    /// A child started closed (<see cref="ClosedBackend"/>) hides its sockets from this program as well. It is the only
    /// process that ever received the session's TLS key, and every connection of the session's clients checks that the
    /// server holds that key, so no connection of theirs can end at another process.
    /// </summary>
    public void EnsureBackendIsOurs()
    {
        Process? child = _process;
        if (child is null || HasProcessExited)
        {
            throw new InvalidOperationException(
                $"monero-wallet-rpc is not running; it may have failed to start. {LastStderr()}");
        }

        if (!PortOwnerCheck.IsSupported)
        {
            // Without a port owner check (a system other than Windows, Linux and macOS), RPC that carries a seed is
            // refused instead of relying on Digest alone, which authenticates the client and not the server.
            throw new InvalidOperationException(
                "On this system, Xrypt cannot confirm that the wallet backend's port belongs to it, " +
                "so your wallet is not sent to it. Use Windows, Linux or macOS.");
        }

        if ((!_isClosed && !PortOwnerCheck.IsTrusted(PortOwnerCheck.IsListenerOwnedBy(child.Id, _port))) || HasProcessExited)
        {
            throw new BackendPortTakenException(
                "Another program is answering on the wallet backend's port, so Xrypt refused to send it " +
                "your wallet. Close other wallet software and try again.");
        }
    }

    // Base58 runs as long as an address and 64-character hex strings (keys, transaction ids) are masked wherever the
    // stderr tail goes, since exception messages reach the screen and the persistent log.
    private static readonly Regex AddressLike = new("[1-9A-HJ-NP-Za-km-z]{90,}", RegexOptions.Compiled);
    private static readonly Regex HexBlobLike = new("[0-9a-fA-F]{64,}", RegexOptions.Compiled);

    // The child's output is untrusted, so each line is also reduced to one printable line within the log length limit.
    internal static string ScrubLine(string line) =>
        Log.OneLine(HexBlobLike.Replace(AddressLike.Replace(line, "***"), "***"));

    private string LastStderr()
    {
        string[] lines = _stderrTail.ToArray();
        if (lines.Length == 0)
        {
            return "(no stderr captured)";
        }

        return "Last output: " + string.Join(" | ", lines[^Math.Min(4, lines.Length)..].Select(ScrubLine));
    }

    /// <summary>
    /// Kills the child immediately without waiting, because the computer is about to sleep and a backend holding the
    /// wallet keys must not be running then. The regular <see cref="StopAsync"/> still follows to release the handle
    /// and shred the session folder. It may be called from any thread, more than once, or with no child.
    /// </summary>
    public void KillNow()
    {
        try
        {
            if (_process is { } child && !child.HasExited)
            {
                child.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException or AggregateException)
        {
            // the child is gone or not this account's to end; the regular stop reports what it finds
        }
    }

    // All backends this program started and has not stopped yet, so the sleep path can end them without knowing which
    // screen owns each one (an open wallet, one still opening, an add-wallet check).
    private static readonly ConcurrentDictionary<MoneroProcessManager, byte> Live = new();

    /// <summary>Kills every backend this program runs, immediately and without waiting (see <see cref="KillNow"/>). Only
    /// this process's own backends are affected; children are never found by name or through a file on disk.</summary>
    internal static void KillAllNow()
    {
        foreach (MoneroProcessManager manager in Live.Keys)
        {
            manager.KillNow();
        }
    }

    /// <summary>Registers an already running child with <see cref="KillAllNow"/>; used by tests.</summary>
    internal void TrackLive() => Live.TryAdd(this, 0);

    private readonly SemaphoreSlim _stopGate = new(1, 1);

    /// <summary>Ends the child and shreds the session folder. Stops are serialized, so a second caller waits for the first
    /// and cannot shred the folder while the child still holds files in it.</summary>
    public async Task StopAsync()
    {
        await _stopGate.WaitAsync().ConfigureAwait(false);
        try
        {
            await StopCoreAsync().ConfigureAwait(false);
        }
        finally
        {
            _stopGate.Release();
        }
    }

    private async Task StopCoreAsync()
    {
        Live.TryRemove(this, out _);
        Process? child = Interlocked.Exchange(ref _process, null); // exactly one concurrent stop takes the child

        if (child is not null)
        {
            try
            {
                if (!child.HasExited)
                {
                    child.Kill(entireProcessTree: true);
                    using var killTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                    await child.WaitForExitAsync(killTimeout.Token).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                Log.WarnOnce("wallet-rpc-stop", $"Stopping monero-wallet-rpc failed: {ex.GetType().Name}");
            }
            finally
            {
                child.Dispose();
            }
        }

        Interlocked.Exchange(ref _parentThreadRelease, null)?.Set(); // with the child gone, its forking thread may end
        _isClosed = false;
        Interlocked.Exchange(ref _clientCertificate, null)?.Dispose();

        string? sessionDir = Interlocked.Exchange(ref _sessionDir, null);
        if (sessionDir is not null && Directory.Exists(sessionDir) && !SecureDelete.Directory(sessionDir))
        {
            // Shredding is a privacy guarantee, so an incomplete shred (for example a hung child still holding file
            // locks) is reported rather than ignored.
            Log.WarnOnce("session-shred", "Some temporary wallet files were not removed. The next launch shreds them if they remain.");
        }
    }

    /// <summary>
    /// Shreds xrypt_* session directories left behind by a session that crashed or was killed before its cleanup ran.
    /// It is called once at startup, before any wallet opens, while no other instance runs (the single-instance guard
    /// ensures that).
    /// </summary>
    public static void ShredOrphanedTempDirs()
    {
        try
        {
            // Links are not followed and foreign folders are not entered, because every local user can write to the
            // shared temp folder and whatever is accepted here is overwritten and deleted.
            var listing = new EnumerationOptions { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true };
            foreach (string root in SessionSweeper.SweepRoots())
            {
                if (!Directory.Exists(root))
                {
                    continue;
                }

                foreach (string dir in Directory.EnumerateDirectories(root, "xrypt_*", listing))
                {
                    if (!SessionSweeper.IsSafeSessionDir(dir))
                    {
                        continue; // a link, a folder of another account, or one open to others is left alone
                    }

                    // A folder with an owner record is judged by whether its program still runs: a running owner keeps
                    // it, and a gone owner has it shredded after any leftover wallet-rpc is stopped. Only a folder
                    // without the record falls back to the age guard.
                    SessionSweeper.SessionState state = SessionSweeper.Inspect(dir);
                    if (state == SessionSweeper.SessionState.OwnerAlive)
                    {
                        continue;
                    }

                    if (state == SessionSweeper.SessionState.Unknown && !IsQuietFor(dir, TimeSpan.FromMinutes(15), listing))
                    {
                        continue;
                    }

                    Log.WarnOnce("orphan-sweep", "Wallet session folders left by an earlier session are being shredded."); // one line, not one per wallet
                    SecureDelete.Directory(dir);
                }
            }
        }
        catch (Exception ex)
        {
            Log.Warn("The sweep of leftover session folders failed: " + ex.GetType().Name);
        }
    }

    /// <summary>
    /// Applies the age guard to a folder without a PID record, which could belong to a running instance that does not
    /// write one. A folder in use is written constantly while the wallet syncs, whereas a crash orphan goes quiet.
    /// Returns false when anything inside was written within <paramref name="quiet"/>, or when the folder cannot be read
    /// (it is probably in use).
    /// </summary>
    private static bool IsQuietFor(string dir, TimeSpan quiet, EnumerationOptions listing)
    {
        DateTime newestWriteUtc = Directory.GetLastWriteTimeUtc(dir);
        try
        {
            var all = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = listing.AttributesToSkip, IgnoreInaccessible = true };
            foreach (string file in Directory.EnumerateFiles(dir, "*", all))
            {
                DateTime written = File.GetLastWriteTimeUtc(file);
                if (written > newestWriteUtc)
                {
                    newestWriteUtc = written;
                }
            }
        }
        catch
        {
            return false;
        }

        return DateTime.UtcNow - newestWriteUtc >= quiet;
    }

    /// <summary>Creates a new xrypt_* directory that only this user can read.</summary>
    private static string CreatePrivateDirectory()
    {
        // The per-user runtime folder is used when available (on Linux it is private and memory-backed), and the temp
        // folder otherwise.
        string root = SessionSweeper.SessionRoot();
        string folder;
        if (OperatingSystem.IsWindows())
        {
            // The folder gets its own access list, because an inherited one is as open as the temp folder, which every
            // account shares when TEMP points somewhere like C:\Temp.
            folder = SessionSweeper.CreateOwnerOnlyFolder(root, "xrypt_" + RandomHex(8));
        }
        else if (string.Equals(root, Path.GetTempPath(), StringComparison.Ordinal))
        {
            folder = Directory.CreateTempSubdirectory("xrypt_").FullName;
        }
        else
        {
            folder = Directory.CreateDirectory(
                Path.Combine(root, "xrypt_" + RandomHex(6)),
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute).FullName;
        }

        if (!OperatingSystem.IsWindows())
        {
            // CreateTempSubdirectory already applies 0700 on Unix; the mode is set again so the requirement is explicit.
            File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        return folder;
    }

    private static void WritePrivateFile(string path, string contents) =>
        WritePrivateFile(path, System.Text.Encoding.ASCII.GetBytes(contents));

    /// <summary>Returns the single config line (rpc-login=user:password) as bytes written directly. An interpolated or
    /// concatenated string would be assembled in a shared runtime buffer that is returned without clearing, and would
    /// add one more string holding the login. The caller's write zeroes the array.</summary>
    internal static byte[] RpcLoginLine(string user, string password)
    {
        const string Key = "rpc-login=";
        var line = new byte[Key.Length + user.Length + 1 + password.Length + 1];
        int offset = System.Text.Encoding.ASCII.GetBytes(Key, line);
        offset += System.Text.Encoding.ASCII.GetBytes(user, line.AsSpan(offset));
        line[offset++] = (byte)':';
        offset += System.Text.Encoding.ASCII.GetBytes(password, line.AsSpan(offset));
        line[offset] = (byte)'\n';
        return line;
    }

    /// <summary>Returns whether <paramref name="config"/> holds <paramref name="line"/> as a whole line (between line
    /// starts and a line feed or the end), searched in place so no copy of the login in the same bytes is made.</summary>
    internal static bool HasConfigLine(ReadOnlySpan<byte> config, ReadOnlySpan<byte> line)
    {
        while (!config.IsEmpty)
        {
            int end = config.IndexOf((byte)'\n');
            ReadOnlySpan<byte> current = end < 0 ? config : config[..end];
            if (current.SequenceEqual(line))
            {
                return true;
            }

            config = end < 0 ? ReadOnlySpan<byte>.Empty : config[(end + 1)..];
        }

        return false;
    }

    /// <summary>The options of a backend without a node (<see cref="WalletRpcOptions.Offline"/>), in place of
    /// <see cref="DaemonConnectionArguments"/>. Without an address wallet-rpc would try the default port on this computer,
    /// and the option stops that too.</summary>
    private static readonly string[] OfflineArguments = ["--offline"];

    internal static (string Wallet, string RingDb) CreateDataDirectories(string session) =>
        (RestrictedFiles.EnsureDirectory(Path.Combine(session, "wallet")),
         RestrictedFiles.EnsureDirectory(Path.Combine(session, "ringdb")));

    /// <summary>Turns options such as <c>--daemon-address URL --untrusted-daemon</c> into config file lines
    /// (<c>daemon-address=URL</c>, <c>untrusted-daemon=1</c>), the form boost program_options reads from
    /// --config-file. A value never begins with "--", and a validated address or proxy holds no line break or '#'.</summary>
    internal static byte[] ConfigFileLines(IReadOnlyList<string> arguments)
    {
        var text = new System.Text.StringBuilder();
        for (int i = 0; i < arguments.Count; i++)
        {
            string name = arguments[i];
            // The option determines its arity. Never interpret a malformed value as another flag.
            string value = name switch
            {
                "--untrusted-daemon" or "--daemon-ssl-allow-any-cert" or "--offline" => "1",
                "--daemon-address" or "--daemon-ssl" or "--daemon-ssl-allowed-fingerprints" or "--proxy"
                    when i + 1 < arguments.Count => arguments[++i],
                _ => throw new ArgumentException("Unknown wallet-rpc option or missing value.", nameof(arguments)),
            };
            if (string.IsNullOrWhiteSpace(value) || value.AsSpan().TrimStart().StartsWith("--", StringComparison.Ordinal)
                || value.AsSpan().IndexOfAny("\r\n#") >= 0)
            {
                throw new ArgumentException("A wallet-rpc option value cannot be written to the config file.", nameof(arguments));
            }

            text.Append(name, 2, name.Length - 2).Append('=').Append(value).Append('\n');
        }

        return System.Text.Encoding.ASCII.GetBytes(text.ToString());
    }

    /// <summary>Writes <paramref name="bytes"/> to a new private file and then zeroes them.</summary>
    private static void WritePrivateFile(string path, byte[] bytes)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        try
        {
            using var stream = new FileStream(path, options);
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// Makes the TLS identity of one session's RPC server: a new P-256 key and a self-signed certificate for 127.0.0.1,
    /// returned as PEM files for <c>--rpc-ssl-private-key</c> and <c>--rpc-ssl-certificate</c> together with the
    /// certificate's pin. The clients compare the pin alone, so the dates only have to satisfy the server's TLS
    /// library; the key never outlives the session. The key bytes are the caller's to zero.
    /// </summary>
    internal static (byte[] KeyPem, byte[] CertificatePem, string Pin) NewSessionCertificate()
    {
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=127.0.0.1", key, System.Security.Cryptography.HashAlgorithmName.SHA256);
        var names = new System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using System.Security.Cryptography.X509Certificates.X509Certificate2 certificate =
            request.CreateSelfSigned(now.AddDays(-1), now.AddYears(1));

        byte[] der = key.ExportPkcs8PrivateKey();
        char[] pem = System.Security.Cryptography.PemEncoding.Write("PRIVATE KEY", der);
        try
        {
            byte[] keyPem = new byte[pem.Length + 1];
            System.Text.Encoding.ASCII.GetBytes(pem.AsSpan(), keyPem.AsSpan());
            keyPem[^1] = (byte)'\n';
            byte[] certificatePem = System.Text.Encoding.ASCII.GetBytes(
                new string(System.Security.Cryptography.PemEncoding.Write("CERTIFICATE", certificate.RawData)) + "\n");
            return (keyPem, certificatePem, NodePin.Of(certificate));
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(der);
            Array.Clear(pem);
        }
    }

    /// <summary>Makes the certificate this program shows to a backend started closed. Its key never leaves this
    /// process.</summary>
    private static System.Security.Cryptography.X509Certificates.X509Certificate2 NewClientCertificate()
    {
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=xrypt", key, System.Security.Cryptography.HashAlgorithmName.SHA256);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddDays(-1), now.AddYears(1));
    }

    /// <summary>Returns <paramref name="config"/> with the line that makes the server refuse every client but the one with
    /// the certificate <paramref name="pin"/>, and zeroes <paramref name="config"/>, which holds the login.</summary>
    private static byte[] WithAllowedClient(byte[] config, string pin)
    {
        byte[] line = System.Text.Encoding.ASCII.GetBytes("rpc-ssl-allowed-fingerprints=" + pin + "\n");
        byte[] extended = new byte[config.Length + line.Length];
        config.CopyTo(extended, 0);
        line.CopyTo(extended, config.Length);
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(config);
        return extended;
    }

    private static string RandomHex(int bytes)
    {
        byte[] random = System.Security.Cryptography.RandomNumberGenerator.GetBytes(bytes);
        try
        {
            return Convert.ToHexStringLower(random);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(random);
        }
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);
}
