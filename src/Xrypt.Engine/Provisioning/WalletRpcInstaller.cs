using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Files;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;

namespace Xrypt.Engine.Provisioning;

/// <summary>Names the step an install has reached.</summary>
public enum InstallStage
{
    FetchingList,
    CheckingSignature,
    Downloading,
    CheckingChecksum,
    Extracting,
    Testing,
    Done,
}

/// <summary>Reports install progress. <see cref="BytesTotal"/> is 0 when the server sent no length.</summary>
public sealed record InstallProgress(InstallStage Stage, long BytesDone = 0, long BytesTotal = 0);

/// <summary>Describes a monero-wallet-rpc that <see cref="WalletRpcInstaller"/> put in place.</summary>
/// <param name="Path">The full path to the binary.</param>
/// <param name="Version">Monero's version number, for example "0.18.5.1".</param>
/// <param name="VersionLine">The line the binary printed for --version.</param>
public sealed record InstalledWalletRpc(string Path, string Version, string VersionLine);

/// <summary>Reports an install that did not happen. The message explains why, is safe to display, and
/// nothing was installed.</summary>
public sealed class WalletRpcInstallException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// Implements the button that downloads and installs monero-wallet-rpc. It follows the steps a careful user
/// takes by hand, in the same order:
/// <list type="number">
/// <item>fetch getmonero.org's hash list and check its OpenPGP signature against binaryFate's key, which ships
/// with the app (<see cref="MoneroSigningKeys"/>), and never against a key fetched at install time;</item>
/// <item>download the official CLI archive for this system and require its SHA-256 to equal the signed value;</item>
/// <item>copy only monero-wallet-rpc out of it, run it once with --version, and only then move it into
/// <c>&lt;root&gt;/v&lt;version&gt;/</c>.</item>
/// </list>
/// A failure at any step leaves nothing installed, and downloads go to a staging folder that is always
/// deleted. Traffic takes the wallet's route: the user's SOCKS proxy when one is set (such as Tor), otherwise
/// direct, ignoring system proxies as the wallet does.
/// </summary>
public sealed class WalletRpcInstaller
{
    public static readonly Uri OfficialHashListUrl = new("https://www.getmonero.org/downloads/hashes.txt");
    public static readonly Uri OfficialDownloadBase = new("https://downloads.getmonero.org/cli/");

    private const long MaxListBytes = 256 * 1024;
    private const long MaxArchiveBytes = 1024L * 1024 * 1024;
    private const string ManifestName = "install.json";
    private static readonly JsonSerializerOptions ManifestJson = new() { WriteIndented = true };

    /// <summary>
    /// The oldest monero-wallet-rpc this app installs. Raise it when a release drops a feature or RPC behavior
    /// the app relies on. It does not replace the separate refusal to downgrade what is already on disk
    /// (<see cref="RefuseIfOlderThanInstalled"/>).
    /// </summary>
    public static readonly Version MinimumVersion = new(0, 18, 5, 1);

    private static readonly ManagedInstallRoots ManagedRoots = new();

    private readonly string _root;
    private readonly string? _proxy;

    /// <param name="installRoot">The folder that holds installs, one subfolder per version. It is registered as
    /// one of this process's install folders (<see cref="RegisterManagedRoot"/>).</param>
    /// <param name="proxyAddress">A SOCKS proxy as "host:port" (such as Tor), or null or empty for a direct connection.</param>
    public WalletRpcInstaller(string installRoot, string? proxyAddress)
    {
        if (string.IsNullOrWhiteSpace(installRoot) || !System.IO.Path.IsPathFullyQualified(installRoot))
        {
            throw new ArgumentException("The install folder must be a full path.", nameof(installRoot));
        }

        _root = installRoot;
        _proxy = string.IsNullOrWhiteSpace(proxyAddress) ? null : proxyAddress.Trim();
        RegisterManagedRoot(installRoot);
    }

    /// <summary>
    /// Registers a folder under which this process's installer places monero-wallet-rpc. An <c>install.json</c>
    /// counts only below such a folder (<see cref="EnsureMatchesManifest"/>, <see cref="IsInstallerManaged"/>),
    /// because the file is unsigned and elsewhere proves nothing about who placed the program. The constructor
    /// registers its own folder; a host that only launches an earlier install calls this at start. The folder
    /// must not be writable by other accounts.
    /// </summary>
    /// <exception cref="ArgumentException">The folder is not a full path.</exception>
    public static void RegisterManagedRoot(string installRoot) => ManagedRoots.Add(installRoot);

    // Internal test seams. The app always uses getmonero.org and the pinned key.
    internal Uri HashListUrl { get; init; } = OfficialHashListUrl;
    internal Uri DownloadBase { get; init; } = OfficialDownloadBase;
    internal IReadOnlyList<PgpRsaKey>? TrustedKeysForTesting { get; init; }
    internal Func<HttpMessageHandler>? HandlerForTesting { get; init; }
    internal string? PlatformForTesting { get; init; }

    /// <summary>Runs the binary once and returns what it prints for --version. The staged download was just
    /// checked against the signed hash list and has no install.json yet, so it is exempt from the pin that a
    /// user-supplied program needs (<see cref="ReleaseVerifier"/>); with the app policy active, that pin would
    /// refuse every install.</summary>
    internal Func<string, CancellationToken, Task<string>> ProbeBinary { get; init; } =
        (path, ct) => MoneroDiagnostics.ProbeWalletRpcAsync(path, verifyOwnCopy: false, ct);

    /// <summary>Downloads, verifies and installs, following the steps in the class summary.</summary>
    /// <exception cref="WalletRpcInstallException">Something stopped the install; the message is meant for the user.</exception>
    /// <exception cref="OperationCanceledException">The install was canceled and nothing was installed.</exception>
    public async Task<InstalledWalletRpc> InstallAsync(IProgress<InstallProgress>? progress, CancellationToken ct)
    {
        string platform = PlatformForTesting ?? MoneroReleaseList.CurrentPlatform()
            ?? throw new WalletRpcInstallException("Monero publishes no command-line build for this system. Install monero-wallet-rpc by hand.");

        using HttpClient http = CreateClient();

        progress?.Report(new InstallProgress(InstallStage.FetchingList));
        string list = await FetchListAsync(http, ct).ConfigureAwait(false);

        progress?.Report(new InstallProgress(InstallStage.CheckingSignature));
        MoneroCliArchive archive;
        DateTimeOffset signedAt;
        try
        {
            IReadOnlyList<string> signed = OpenPgp.VerifyClearSigned(list, TrustedKeysForTesting ?? MoneroSigningKeys.Trusted, out signedAt);
            archive = MoneroReleaseList.Select(signed, platform);
        }
        catch (Exception ex) when (ex is SignatureCheckException or InvalidOperationException)
        {
            throw new WalletRpcInstallException(ex.Message + " Nothing was installed.", ex);
        }

        RefuseIfBelowMinimum(archive);
        RefuseIfOlderThanInstalled(archive);
        RefuseIfOlderThanRecorded(archive, signedAt);

        string staging = System.IO.Path.Combine(_root, ".staging-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant());
        try
        {
            RestrictedFiles.EnsureDirectory(_root);
            RemoveLeftoverStaging(_root);
            RestrictedFiles.EnsureDirectory(staging);

            string archivePath = System.IO.Path.Combine(staging, archive.FileName);
            byte[] sha256 = await DownloadAsync(http, new Uri(DownloadBase, archive.FileName), archivePath, progress, ct).ConfigureAwait(false);

            progress?.Report(new InstallProgress(InstallStage.CheckingChecksum));
            if (!CryptographicOperations.FixedTimeEquals(sha256, Convert.FromHexString(archive.Sha256)))
            {
                throw new WalletRpcInstallException(
                    "The download does not match the checksum Monero signed, so it was discarded and nothing was installed. " +
                    "Try again later, or download and verify monero-wallet-rpc by hand.");
            }

            progress?.Report(new InstallProgress(InstallStage.Extracting));
            string fileName = MoneroReleaseList.WalletRpcFileName(archive.Platform);
            string stagedBinary = System.IO.Path.Combine(staging, fileName);
            try
            {
                ArchiveExtractor.ExtractFile(archivePath, fileName, stagedBinary, ct);
            }
            catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException or IOException
                                           or ICSharpCode.SharpZipLib.SharpZipBaseException)
            {
                throw new WalletRpcInstallException($"{fileName} could not be unpacked from the download: {ex.Message}", ex);
            }

            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(stagedBinary, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            // The staged copy is run below, so its folders get the check a launch makes first: another account that
            // could rename a folder above it could swap the file between the hash and the run.
            if (StagedLocationReason(stagedBinary) is { } unsafeReason)
            {
                throw new WalletRpcInstallException($"The download was not run and nothing was installed: {unsafeReason} " + UnsafeInstallHelp);
            }

            // The binary is hashed through a handle that stays open while it runs, and that hash is what install.json
            // records. On Windows the handle shares read access only, so nothing can write, rename or delete the file
            // between the hash and the trial run. Elsewhere the hash is taken just before the run, and a later change
            // fails the check after the move.
            progress?.Report(new InstallProgress(InstallStage.Testing));
            string versionLine;
            byte[] binarySha256;
            using (FileStream held = HoldForRun(stagedBinary))
            {
                binarySha256 = SHA256.HashData(held);
                try
                {
                    versionLine = await ProbeBinary(stagedBinary, ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    throw new WalletRpcInstallException("The downloaded monero-wallet-rpc did not run on this system: " + ex.Message, ex);
                }
            }

            string installed = MoveIntoPlace(stagedBinary, archive, sha256, binarySha256);
            RemoveOtherVersions(archive.Version);

            progress?.Report(new InstallProgress(InstallStage.Done));
            return new InstalledWalletRpc(installed, archive.Version, versionLine);
        }
        catch (IOException ex)
        {
            throw new WalletRpcInstallException("The install folder could not be written: " + ex.Message, ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new WalletRpcInstallException("The install folder could not be written: " + ex.Message, ex);
        }
        finally
        {
            try
            {
                if (Directory.Exists(staging))
                {
                    Directory.Delete(staging, recursive: true);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // cleanup is best effort; a later install uses a staging folder of its own
            }
        }
    }

    /// <summary>Refuses a signed release older than <see cref="MinimumVersion"/>.</summary>
    private static void RefuseIfBelowMinimum(MoneroCliArchive archive)
    {
        if (!Version.TryParse(archive.Version, out Version? candidate) || candidate < MinimumVersion)
        {
            throw new WalletRpcInstallException(
                $"Monero's signed release list offers v{archive.Version}, which is older than the " +
                $"minimum this app accepts (v{MinimumVersion}). Nothing was installed.");
        }
    }

    /// <summary>Refuses a signed release older than the newest install already under <see cref="_root"/>. An
    /// equal version is allowed as a reinstall. The signature creation time plays no part here.</summary>
    private void RefuseIfOlderThanInstalled(MoneroCliArchive archive)
    {
        if (!Version.TryParse(archive.Version, out Version? candidate))
        {
            throw new WalletRpcInstallException(
                $"Monero's signed release list offers an unreadable version ({archive.Version}). Nothing was installed.");
        }

        Version? newest = NewestInstalledVersion();
        if (newest is not null && candidate < newest)
        {
            throw new WalletRpcInstallException(
                $"Monero's signed release list offers v{archive.Version}, but v{newest} is already installed. " +
                "Refusing to replace a newer install with an older one. Nothing was installed.");
        }
    }

    /// <summary>Refuses a signed list older, by version or by signature time, than the newest one verified for this
    /// install folder before (<see cref="VerifiedReleaseRecord"/>), and otherwise raises that record to this list. This
    /// holds even when the newer install is gone, which <see cref="RefuseIfOlderThanInstalled"/> cannot see.</summary>
    private void RefuseIfOlderThanRecorded(MoneroCliArchive archive, DateTimeOffset signedAt)
    {
        Version candidate = Version.Parse(archive.Version); // RefuseIfOlderThanInstalled has refused an unreadable one
        try
        {
            if (VerifiedReleaseRecord.OlderThanRecorded(_root, candidate, signedAt, "Monero's signed release list") is { } reason)
            {
                throw new WalletRpcInstallException(reason + " Nothing was installed.");
            }

            VerifiedReleaseRecord.Raise(_root, candidate, signedAt);
        }
        catch (InvalidDataException ex)
        {
            throw new WalletRpcInstallException(ex.Message, ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new WalletRpcInstallException("The install folder could not be written: " + ex.Message + " Nothing was installed.", ex);
        }
    }

    /// <summary>Opens <paramref name="path"/> for reading while sharing read access only. While the handle is open,
    /// Windows refuses any other open that writes, renames or deletes the file, and a process can still start from it.
    /// On Linux and macOS the share mode is not enforced.</summary>
    internal static FileStream HoldForRun(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.Read);

    /// <summary>Returns the newest version folder under <see cref="_root"/> that still holds a wallet-rpc binary, or null.</summary>
    private Version? NewestInstalledVersion()
    {
        try
        {
            if (!Directory.Exists(_root))
            {
                return null;
            }

            string fileName = ExecutableLocator.WalletRpcFileName;
            return Directory.EnumerateDirectories(_root, "v*")
                .Select(dir => (dir, version: Version.TryParse(System.IO.Path.GetFileName(dir)[1..], out Version? v) ? v : null))
                .Where(x => x.version is not null && File.Exists(System.IO.Path.Combine(x.dir, fileName)))
                .Select(x => x.version!)
                .OrderByDescending(v => v)
                .FirstOrDefault();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // An unreadable install folder must not disable the downgrade guard.
            throw new WalletRpcInstallException(
                "The install folder could not be read to find the installed version. Nothing was installed.", ex);
        }
    }

    /// <summary>Returns the newest monero-wallet-rpc an earlier install left under <paramref name="installRoot"/>, or null.</summary>
    public static string? FindInstalled(string installRoot)
    {
        try
        {
            if (!Directory.Exists(installRoot))
            {
                return null;
            }

            string fileName = ExecutableLocator.WalletRpcFileName;
            return Directory.EnumerateDirectories(installRoot, "v*")
                .Select(dir => (dir, version: Version.TryParse(System.IO.Path.GetFileName(dir)[1..], out Version? v) ? v : null))
                .Where(x => x.version is not null && File.Exists(System.IO.Path.Combine(x.dir, fileName)))
                .OrderByDescending(x => x.version)
                .Select(x => System.IO.Path.Combine(x.dir, fileName))
                .FirstOrDefault();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Works like <see cref="FindInstalled"/> but returns only the newest copy at or above
    /// <see cref="MinimumVersion"/> whose bytes still match its <c>install.json</c> and whose location is safe.
    /// When the newest copy fails, null is returned instead of an older version.</summary>
    public static string? FindInstalledVerified(string installRoot)
    {
        try
        {
            if (!Directory.Exists(installRoot))
            {
                return null;
            }

            string fileName = ExecutableLocator.WalletRpcFileName;
            string? newest = Directory.EnumerateDirectories(installRoot, "v*")
                .Select(dir => (dir, version: Version.TryParse(System.IO.Path.GetFileName(dir)[1..], out Version? v) ? v : null))
                .Where(x => x.version is not null && x.version >= MinimumVersion && File.Exists(System.IO.Path.Combine(x.dir, fileName)))
                .OrderByDescending(x => x.version)
                .Select(x => System.IO.Path.Combine(x.dir, fileName))
                .FirstOrDefault();

            if (newest is null || MatchesManifest(newest) != true)
            {
                return null;
            }

            if ((ReleaseVerifier.Policy?.RequireSafeLocation ?? true)
                && ReleaseVerifier.UnsafeLocationReason(newest) is not null)
            {
                return null;
            }

            return newest;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Throws, for a binary the in-app installer placed (an <c>install.json</c> beside it, under a folder
    /// registered with <see cref="RegisterManagedRoot"/>), unless its SHA-256 still equals the recorded value and
    /// other accounts cannot alter its folder. Any other binary is the user's own copy and must match the hash
    /// the host recorded for it (<see cref="ReleaseVerifier"/>); a manifest outside the registered folders is
    /// ignored, since anyone who can write the folder could have written it. This runs right before launch,
    /// and a short window remains between this hash and the exec. A caller that runs a copy no other program can change
    /// gives the hash of that copy as <paramref name="sha256"/>, and then no window remains.
    /// </summary>
    /// <exception cref="InvalidOperationException">The installed binary changed since it was verified, sits
    /// in an unsafe location, or the user's own copy is not the file that was chosen.</exception>
    public static void EnsureMatchesManifest(string binaryPath, bool checkOwnCopy = true, string? sha256 = null)
    {
        bool managed = ManagedRoots.Contains(binaryPath);
        bool? matches = managed ? MatchesManifest(binaryPath, sha256) : null;
        if (matches == false)
        {
            throw new InvalidOperationException(
                "monero-wallet-rpc no longer matches what Xrypt installed and verified, so it was not started. " +
                "Reinstall it from Settings.");
        }

        // A program in the install folder whose install.json is gone is not taken for the user's own copy, which
        // would be pinned on first use whatever its bytes are now.
        if (managed && matches is null && checkOwnCopy)
        {
            throw new InvalidOperationException(
                "monero-wallet-rpc in Xrypt's install folder has lost its record of what was installed, so it was not started. " +
                "Reinstall it from Settings.");
        }

        if (matches == true && (ReleaseVerifier.Policy?.RequireSafeLocation ?? true)
            && ReleaseVerifier.UnsafeLocationReason(binaryPath) is { } reason)
        {
            throw new InvalidOperationException(
                $"monero-wallet-rpc at '{binaryPath}' was not started: {reason} " + UnsafeInstallHelp);
        }

        if (matches == true)
        {
            RestrictedFiles.RestoreOwnerExecute(binaryPath);
        }

        if (matches is null && checkOwnCopy)
        {
            // The user's own copy must match the hash chosen in Settings when the host app set up a policy.
            ReleaseVerifier.EnsureTrusted(binaryPath, "monero-wallet-rpc", ReleaseVerifier.Policy, sha256);
        }
    }

    /// <summary>Returns why another account could swap a staged download before it is run, or null. The check follows
    /// the host's rule for programs it runs (<see cref="BinaryTrustPolicy.RequireSafeLocation"/>), on by default.</summary>
    internal static string? StagedLocationReason(string stagedBinary) =>
        (ReleaseVerifier.Policy?.RequireSafeLocation ?? true) ? ReleaseVerifier.UnsafeLocationReason(stagedBinary) : null;

    /// <summary>How old a staging folder must be before a new install removes it: older than any install takes.</summary>
    private static readonly TimeSpan LeftoverStagingAge = TimeSpan.FromHours(1);

    /// <summary>Removes staging folders that a crashed or killed install left under <paramref name="root"/> (the
    /// download and the unpacked program), which would otherwise record what was downloaded and when. A folder that
    /// changed within the last hour may belong to an install still running and is left. Best effort.</summary>
    internal static void RemoveLeftoverStaging(string root)
    {
        try
        {
            foreach (string dir in Directory.EnumerateDirectories(root, ".staging-*"))
            {
                try
                {
                    var info = new DirectoryInfo(dir);
                    if (DateTime.UtcNow - info.LastWriteTimeUtc < LeftoverStagingAge)
                    {
                        continue;
                    }

                    if (info.LinkTarget is not null)
                    {
                        info.Delete(); // the link itself, never what it leads to
                    }
                    else
                    {
                        info.Delete(recursive: true);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // tried again at the next install
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    /// <summary>Returns true when the binary lies under one of this process's install folders
    /// (<see cref="RegisterManagedRoot"/>) with an <c>install.json</c> beside it, meaning the in-app installer placed it.</summary>
    public static bool IsInstallerManaged(string binaryPath) =>
        ManagedRoots.Contains(binaryPath)
        && System.IO.Path.GetDirectoryName(binaryPath) is { } dir && File.Exists(System.IO.Path.Combine(dir, ManifestName));

    /// <summary>Explains how to fix an install the location check refused. The folder is inside Xrypt's own data
    /// folder, so the fix is to change who may modify it rather than to move it.</summary>
    internal const string UnsafeInstallHelp =
        "Xrypt runs what it installed only from folders on this computer that no other account can change. " +
        "Make the file or folder named here changeable by you alone (on Windows: its Properties, Security; on Linux and macOS: chmod go-w), " +
        "or reinstall from Settings, then try again.";

    /// <summary>The comparison for file names in an install folder, following the file system. Where case
    /// matters (Linux), "MONERO-WALLET-RPC" beside the binary is a different file and therefore an extra entry.
    /// On Unix the comparison stays exact even on volumes that ignore case (macOS by default), because the
    /// stored names are compared and only the exact names the installer wrote pass.</summary>
    internal static readonly StringComparison FileNameComparison =
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    /// <summary>Returns true or false when a manifest beside the binary matches or does not match, and null
    /// when there is no manifest.</summary>
    private static bool? MatchesManifest(string binaryPath, string? sha256 = null)
    {
        string? dir = System.IO.Path.GetDirectoryName(binaryPath);
        string manifest = dir is null ? string.Empty : System.IO.Path.Combine(dir, ManifestName);
        if (!File.Exists(manifest))
        {
            return null;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(RestrictedFiles.ReadBoundedText(manifest, 1024 * 1024));
            string? recorded = doc.RootElement.TryGetProperty("binarySha256", out JsonElement e) ? e.GetString() : null;
            if (recorded is null
                || !string.Equals(recorded, sha256 ?? Convert.ToHexString(HashFile(binaryPath)), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // The folder may hold only the binary and the manifest. A library planted beside the binary would
            // load into the process that receives the seed, since Windows searches the application folder first.
            string binaryName = System.IO.Path.GetFileName(binaryPath);
            foreach (string entry in Directory.EnumerateFileSystemEntries(dir!))
            {
                string name = System.IO.Path.GetFileName(entry);
                if (!string.Equals(name, binaryName, FileNameComparison)
                    && !string.Equals(name, ManifestName, FileNameComparison))
                {
                    return false;
                }
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
        {
            return false; // an unreadable manifest fails the check
        }
    }

    private HttpClient CreateClient()
    {
        HttpMessageHandler handler = HandlerForTesting?.Invoke() ?? CreateHandler(_proxy);
        var http = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0");
        return http;
    }

    /// <summary>Creates a handler that uses the user's SOCKS proxy when set and a direct connection otherwise,
    /// the same route the wallet takes. Redirects are followed, since the download host may pass the request to
    /// a mirror, but never from HTTPS to HTTP; the signed checksum makes the mirror irrelevant to integrity. TLS stays
    /// on that route (<see cref="MoneroDiagnostics.KeepTlsOnRoute"/>).</summary>
    internal static SocketsHttpHandler CreateHandler(string? proxy)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 5,
            ConnectTimeout = TimeSpan.FromSeconds(30),
            AutomaticDecompression = DecompressionMethods.None,
        };
        MoneroDiagnostics.KeepTlsOnRoute(handler);
        MoneroDiagnostics.ConnectOnlyWhileWanted(handler);
        if (proxy is not null)
        {
            handler.Proxy = new WebProxy("socks5://" + proxy);
            handler.UseProxy = true;
        }

        return handler;
    }

    private async Task<string> FetchListAsync(HttpClient http, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(60));
        try
        {
            using HttpResponseMessage resp = await http.GetAsync(HashListUrl, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
            EnsureOk(resp, HashListUrl);
            if (resp.Content.Headers.ContentLength > MaxListBytes)
            {
                throw new WalletRpcInstallException("The release list from getmonero.org is larger than expected. Nothing was installed.");
            }

            await using Stream body = await resp.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
            using var buffer = new MemoryStream();
            byte[] chunk = new byte[16384];
            int read;
            while ((read = await ReadNetworkAsync(body, chunk, timeout.Token).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > MaxListBytes)
                {
                    throw new WalletRpcInstallException("The release list from getmonero.org is larger than expected. Nothing was installed.");
                }

                buffer.Write(chunk, 0, read);
            }

            return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new WalletRpcInstallException("getmonero.org did not answer in time. Check your connection" + ProxyHint() + " and try again.");
        }
        catch (HttpRequestException ex)
        {
            throw new WalletRpcInstallException("getmonero.org could not be reached: " + ex.Message + ProxyHint(), ex);
        }
    }

    /// <summary>Reads the next part of an answer. A connection that breaks here is an <see cref="IOException"/> to the
    /// runtime, as a full disk is, so it is passed on as a failure of the request.</summary>
    internal static async ValueTask<int> ReadNetworkAsync(Stream body, Memory<byte> buffer, CancellationToken ct)
    {
        try
        {
            return await body.ReadAsync(buffer, ct).ConfigureAwait(false);
        }
        catch (IOException ex)
        {
            throw new HttpRequestException("The connection ended early.", ex);
        }
    }

    /// <summary>Streams the archive to disk, hashing as it arrives, and returns the SHA-256. It fails after 60
    /// seconds without data or past <see cref="MaxArchiveBytes"/>.</summary>
    internal static async Task<byte[]> DownloadAsync(HttpClient http, Uri url, string destination, IProgress<InstallProgress>? progress, CancellationToken ct)
    {
        using var stall = CancellationTokenSource.CreateLinkedTokenSource(ct);
        stall.CancelAfter(TimeSpan.FromSeconds(60));
        try
        {
            using HttpResponseMessage resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, stall.Token).ConfigureAwait(false);
            EnsureOk(resp, url);
            long total = resp.Content.Headers.ContentLength ?? 0;
            if (total > MaxArchiveBytes)
            {
                throw new WalletRpcInstallException("The download is larger than expected, so it was not fetched. Nothing was installed.");
            }

            await using Stream body = await resp.Content.ReadAsStreamAsync(stall.Token).ConfigureAwait(false);
            await using var file = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true);
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[81920];
            long done = 0;
            long lastReported = -1;
            progress?.Report(new InstallProgress(InstallStage.Downloading, 0, total));
            int read;
            while ((read = await ReadNetworkAsync(body, buffer, stall.Token).ConfigureAwait(false)) > 0)
            {
                stall.CancelAfter(TimeSpan.FromSeconds(60)); // new data restarts the stall timer
                done += read;
                if (done > MaxArchiveBytes)
                {
                    throw new WalletRpcInstallException("The download is larger than expected, so it was stopped. Nothing was installed.");
                }

                sha.AppendData(buffer, 0, read);
                await file.WriteAsync(buffer.AsMemory(0, read), stall.Token).ConfigureAwait(false);
                if (done - lastReported >= 256 * 1024)
                {
                    lastReported = done;
                    progress?.Report(new InstallProgress(InstallStage.Downloading, done, total));
                }
            }

            if (total > 0 && done != total)
            {
                throw new WalletRpcInstallException("The download ended early. Nothing was installed. Try again.");
            }

            await file.FlushAsync(stall.Token).ConfigureAwait(false);
            progress?.Report(new InstallProgress(InstallStage.Downloading, done, total));
            return sha.GetHashAndReset();
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new WalletRpcInstallException("The download stalled. Nothing was installed. Check your connection and try again.");
        }
        catch (HttpRequestException ex)
        {
            throw new WalletRpcInstallException("The download failed: " + ex.Message + " Nothing was installed.", ex);
        }
    }

    internal static void EnsureOk(HttpResponseMessage resp, Uri url)
    {
        if (!resp.IsSuccessStatusCode)
        {
            throw new WalletRpcInstallException(
                $"{url.Host} answered HTTP {(int)resp.StatusCode} ({ForeignText.Clean(resp.ReasonPhrase, 80)}). Nothing was installed.");
        }
    }

    private string ProxyHint() => _proxy is null ? string.Empty : $" (the request goes through your proxy {_proxy})";

    /// <summary>Moves the tested binary to &lt;root&gt;/v&lt;version&gt;/ and records its origin, with
    /// <paramref name="binarySha256"/>, the hash taken right before the trial run, as the binary's hash.</summary>
    private string MoveIntoPlace(string stagedBinary, MoneroCliArchive archive, byte[] archiveSha256, byte[] binarySha256)
    {
        string versionDir = RestrictedFiles.EnsureDirectory(System.IO.Path.Combine(_root, "v" + archive.Version));
        string target = System.IO.Path.Combine(versionDir, System.IO.Path.GetFileName(stagedBinary));

        // Only the verified binary and the manifest belong in the folder. Anything else, left by an earlier
        // install or by someone with access, is removed so the manifest never vouches for it.
        foreach (string entry in Directory.EnumerateFileSystemEntries(versionDir))
        {
            string name = System.IO.Path.GetFileName(entry);
            if (string.Equals(name, System.IO.Path.GetFileName(target), FileNameComparison)
                || string.Equals(name, ManifestName, FileNameComparison))
            {
                continue;
            }

            try
            {
                if (Directory.Exists(entry))
                {
                    Directory.Delete(entry, recursive: true);
                }
                else
                {
                    File.Delete(entry);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new WalletRpcInstallException(
                    $"'{name}' could not be removed from the install folder. Lock your wallet, remove it by hand and try again.", ex);
            }
        }

        if (File.Exists(target) && CryptographicOperations.FixedTimeEquals(HashFile(target), binarySha256))
        {
            // The identical binary is already in place and may be running, so it stays untouched.
        }
        else
        {
            try
            {
                File.Move(stagedBinary, target, overwrite: true);
            }
            catch (IOException ex)
            {
                throw new WalletRpcInstallException(
                    $"monero-wallet-rpc {archive.Version} is already installed and in use. Lock your wallet and try again.", ex);
            }

            // The file that arrived must still be the one hashed before the trial run.
            if (!CryptographicOperations.FixedTimeEquals(HashFile(target), binarySha256))
            {
                try
                {
                    Directory.Delete(versionDir, recursive: true);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // without install.json beside it the file is never started
                }

                throw new WalletRpcInstallException(
                    "The downloaded monero-wallet-rpc changed after it was checked, so it was removed and nothing was installed. " +
                    "Another program may be changing files in Xrypt's data folder. Try again.");
            }
        }

        var manifest = new Dictionary<string, string>
        {
            ["version"] = archive.Version,
            ["archive"] = archive.FileName,
            ["archiveSha256"] = Convert.ToHexString(archiveSha256).ToLowerInvariant(),
            ["binarySha256"] = Convert.ToHexString(binarySha256).ToLowerInvariant(),
            ["signedHashList"] = HashListUrl.ToString(),
            ["installedUtc"] = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
        };
        RestrictedFiles.WriteAllText(System.IO.Path.Combine(versionDir, ManifestName),
            JsonSerializer.Serialize(manifest, ManifestJson));
        return target;
    }

    /// <summary>Removes older installs once a newer one works. On Windows a running copy (still used by an open
    /// wallet) cannot be deleted and is left for the next install.</summary>
    private void RemoveOtherVersions(string keepVersion)
    {
        foreach (string dir in Directory.EnumerateDirectories(_root, "v*"))
        {
            if (string.Equals(System.IO.Path.GetFileName(dir), "v" + keepVersion, StringComparison.Ordinal))
            {
                continue;
            }

            try
            {
                Directory.Delete(dir, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // still in use; the next install tries again
            }
        }
    }

    private static byte[] HashFile(string path)
    {
        using FileStream fs = File.OpenRead(path);
        return SHA256.HashData(fs);
    }
}
