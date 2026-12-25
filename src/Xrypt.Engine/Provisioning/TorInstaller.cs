using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Files;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Tor;

namespace Xrypt.Engine.Provisioning;

/// <summary>Describes a Tor that <see cref="TorInstaller"/> put in place.</summary>
/// <param name="Path">The full path to the tor binary.</param>
/// <param name="Version">The Tor Browser release it came from, for example "15.0.24".</param>
/// <param name="VersionLine">The line the binary printed for --version.</param>
public sealed record InstalledTor(string Path, string Version, string VersionLine);

/// <summary>Reports an install that did not happen. The message explains why, is safe to display, and
/// nothing was installed.</summary>
public sealed class TorInstallException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// Downloads and installs Tor in the same way as the wallet-rpc installer, following the steps a careful user
/// takes by hand:
/// <list type="number">
/// <item>ask Tor Project's update channel for the current release (unsigned, so it only selects a folder);</item>
/// <item>fetch that release's sha256sums-signed-build.txt and detached signature, and check the signature
/// against the Tor Browser Developers key that ships with the app (<see cref="TorSigningKeys"/>), never
/// against a key fetched at install time;</item>
/// <item>download the Tor Expert Bundle for this system and require its SHA-256 to equal the signed value;</item>
/// <item>unpack only tor with its libraries and GeoIP files, and the bridge transport lyrebird with its
/// <c>pt_config.json</c> (<see cref="TorTransports"/>), run tor once with --version and lyrebird with -version, and only
/// then move them into <c>&lt;root&gt;/v&lt;version&gt;/</c>, recording the hash of every file.</item>
/// </list>
/// A release older than <see cref="MinimumVersion"/>, than an existing install, or than the newest checksum list verified
/// here before (<see cref="VerifiedReleaseRecord"/>, by version and signature time) is refused, so a rolled-back or
/// replayed channel cannot push an old Tor. A failure leaves nothing installed. Traffic goes direct, or through the
/// user's own SOCKS proxy when one is given, since the managed Tor cannot download itself.
/// </summary>
public sealed class TorInstaller
{
    public static readonly Uri OfficialUpdateChannel = new("https://aus1.torproject.org/torbrowser/update_3/release/");
    public static readonly Uri OfficialDistribution = new("https://dist.torproject.org/torbrowser/");

    /// <summary>The earliest Tor Browser release with an Expert Bundle the app accepts for install.</summary>
    public static readonly Version MinimumVersion = new(15, 0);

    private const long MaxSmallFileBytes = 256 * 1024;
    private const string SumsName = "sha256sums-signed-build.txt";
    private const string ManifestName = "install.json";
    private static readonly JsonSerializerOptions ManifestJson = new() { WriteIndented = true };

    private static readonly ManagedInstallRoots ManagedRoots = new();

    private readonly string _root;
    private readonly string? _proxy;

    /// <param name="installRoot">The folder that holds installs, one subfolder per version. It is registered as
    /// one of this process's install folders (<see cref="RegisterManagedRoot"/>).</param>
    /// <param name="proxyAddress">A SOCKS proxy as "host:port" for the download, or null or empty for a direct connection.</param>
    public TorInstaller(string installRoot, string? proxyAddress)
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
    /// Registers a folder under which this process's installer places tor. An <c>install.json</c> counts only
    /// below such a folder (<see cref="EnsureMatchesManifest"/>, <see cref="IsInstallerManaged"/>, and the loader
    /// path <see cref="TorProcess"/> sets), because the file is unsigned and elsewhere proves nothing about who
    /// placed the program. The constructor registers its own folder; a host that only launches an earlier
    /// install calls this at start. The folder must not be writable by other accounts.
    /// </summary>
    /// <exception cref="ArgumentException">The folder is not a full path.</exception>
    public static void RegisterManagedRoot(string installRoot) => ManagedRoots.Add(installRoot);

    // Internal test seams. The app always uses torproject.org and the pinned key.
    internal Uri UpdateChannel { get; init; } = OfficialUpdateChannel;
    internal Uri Distribution { get; init; } = OfficialDistribution;
    internal IReadOnlyList<PgpRsaKey>? TrustedKeysForTesting { get; init; }
    internal Func<HttpMessageHandler>? HandlerForTesting { get; init; }
    internal string? PlatformForTesting { get; init; }

    /// <summary>Runs the binary once and returns what it prints for --version. The staged download was just
    /// checked against the signed checksum list and has no install.json yet, so it is exempt from the pin that a
    /// user-supplied program needs (<see cref="ReleaseVerifier"/>); with the app policy active, that pin would
    /// refuse every install.</summary>
    internal Func<string, CancellationToken, Task<string>> ProbeBinary { get; init; } =
        (path, ct) => TorDiagnostics.ProbeTorAsync(path, verifyOwnCopy: false, stagedVerifiedBundle: true, ct);

    /// <summary>Runs the staged lyrebird once and returns the line it prints for -version, as <see cref="ProbeBinary"/>
    /// does for tor.</summary>
    internal Func<string, CancellationToken, Task<string>> ProbeTransport { get; init; } = TorDiagnostics.ProbeLyrebirdAsync;

    /// <summary>Gets the tor binary file name on this system.</summary>
    public static string TorFileName => OperatingSystem.IsWindows() ? "tor.exe" : "tor";

    /// <summary>Downloads, verifies and installs, following the steps in the class summary.</summary>
    /// <exception cref="TorInstallException">Something stopped the install; the message is meant for the user.</exception>
    /// <exception cref="OperationCanceledException">The install was canceled and nothing was installed.</exception>
    public async Task<InstalledTor> InstallAsync(IProgress<InstallProgress>? progress, CancellationToken ct)
    {
        string platform = PlatformForTesting ?? TorReleaseList.CurrentPlatform()
            ?? throw new TorInstallException("Tor Project publishes no Tor Expert Bundle for this system. Install tor by hand and choose it in Settings.");

        using HttpClient http = CreateClient();

        progress?.Report(new InstallProgress(InstallStage.FetchingList));
        string version;
        try
        {
            string json = await FetchTextAsync(http, new Uri(UpdateChannel, TorReleaseList.UpdateJsonName(platform)), ct).ConfigureAwait(false);
            version = TorReleaseList.ParseCurrentVersion(json);
        }
        catch (InvalidOperationException ex)
        {
            throw new TorInstallException(ex.Message + " Nothing was installed.", ex);
        }

        RefuseIfBelowMinimum(version);
        RefuseIfOlderThanInstalled(version);
        RefuseIfOlderThanRecorded(version, signedAt: null); // the version alone, before anything else is fetched

        Uri releaseDir = new(Distribution, version + "/");
        byte[] sums = await FetchBytesAsync(http, new Uri(releaseDir, SumsName), ct).ConfigureAwait(false);
        string signature = Encoding.ASCII.GetString(await FetchBytesAsync(http, new Uri(releaseDir, SumsName + ".asc"), ct).ConfigureAwait(false));

        progress?.Report(new InstallProgress(InstallStage.CheckingSignature));
        TorBundleArchive archive;
        DateTimeOffset signedAt;
        try
        {
            OpenPgp.VerifyDetached(sums, signature, TrustedKeysForTesting ?? TorSigningKeys.Trusted,
                "Tor Project's checksum list", TorSigningKeys.SignerName, out signedAt);
            archive = TorReleaseList.Select(Encoding.UTF8.GetString(sums).Split('\n'), platform, version);
        }
        catch (Exception ex) when (ex is SignatureCheckException or InvalidOperationException)
        {
            throw new TorInstallException(ex.Message + " Nothing was installed.", ex);
        }

        RefuseIfOlderThanRecorded(version, signedAt);

        string staging = System.IO.Path.Combine(_root, ".staging-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant());
        try
        {
            RestrictedFiles.EnsureDirectory(_root);
            WalletRpcInstaller.RemoveLeftoverStaging(_root);
            RestrictedFiles.EnsureDirectory(staging);

            string archivePath = System.IO.Path.Combine(staging, archive.FileName);
            byte[] sha256;
            try
            {
                sha256 = await WalletRpcInstaller.DownloadAsync(http, new Uri(releaseDir, archive.FileName), archivePath, progress, ct).ConfigureAwait(false);
            }
            catch (WalletRpcInstallException ex)
            {
                throw new TorInstallException(ex.Message, ex);
            }

            progress?.Report(new InstallProgress(InstallStage.CheckingChecksum));
            if (!CryptographicOperations.FixedTimeEquals(sha256, Convert.FromHexString(archive.Sha256)))
            {
                throw new TorInstallException(
                    "The download does not match the checksum Tor Project signed, so it was discarded and nothing was installed. " +
                    "Try again later, or install tor by hand.");
            }

            progress?.Report(new InstallProgress(InstallStage.Extracting));
            string unpacked = RestrictedFiles.EnsureDirectory(System.IO.Path.Combine(staging, "tor"));
            try
            {
                ArchiveExtractor.ExtractTorBundle(archivePath, TorFileName, unpacked, ct, TorTransports.LyrebirdFileName);
            }
            catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException or IOException)
            {
                throw new TorInstallException($"Tor could not be unpacked from the download: {ex.Message}", ex);
            }

            string stagedBinary = System.IO.Path.Combine(unpacked, TorFileName);
            string stagedLyrebird = System.IO.Path.Combine(unpacked, TorTransports.FolderName, TorTransports.LyrebirdFileName);
            bool transports = File.Exists(stagedLyrebird);
            if (!OperatingSystem.IsWindows())
            {
                // tor, its libraries and lyrebird are executable; the GeoIP files and pt_config.json are only read.
                foreach (string f in InstalledFiles(unpacked))
                {
                    File.SetUnixFileMode(f, IsExecutable(f)
                        ? RestrictedFiles.OwnerFile | UnixFileMode.UserExecute
                        : RestrictedFiles.OwnerFile);
                }
            }

            // The same location check a launch makes, before the staged tor or lyrebird is run.
            string[] stagedPrograms = transports ? [stagedBinary, stagedLyrebird] : [stagedBinary];
            foreach (string staged in stagedPrograms)
            {
                if (WalletRpcInstaller.StagedLocationReason(staged) is { } unsafeReason)
                {
                    throw new TorInstallException($"The download was not run and nothing was installed: {unsafeReason} " + Provisioning.WalletRpcInstaller.UnsafeInstallHelp);
                }
            }

            // Every file is hashed before tor or lyrebird runs, and those hashes are what install.json records. tor and
            // lyrebird stay open with read sharing only while they run, so on Windows nothing can write, rename or delete
            // them in between. A change to any file after these hashes fails the check after the move.
            progress?.Report(new InstallProgress(InstallStage.Testing));
            string versionLine;
            SortedDictionary<string, string> fileHashes;
            SortedDictionary<string, string>? transportHashes;
            using (FileStream heldTor = WalletRpcInstaller.HoldForRun(stagedBinary))
            using (FileStream? heldLyrebird = transports ? WalletRpcInstaller.HoldForRun(stagedLyrebird) : null)
            {
                fileHashes = HashTopLevelFiles(unpacked);
                transportHashes = HashTransports(unpacked);
                try
                {
                    versionLine = await ProbeBinary(stagedBinary, ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    throw new TorInstallException("The downloaded tor did not run on this system: " + ex.Message, ex);
                }

                if (transports)
                {
                    try
                    {
                        string transportLine = await ProbeTransport(stagedLyrebird, ct).ConfigureAwait(false);
                        if (!transportLine.StartsWith("lyrebird ", StringComparison.Ordinal))
                        {
                            throw new InvalidOperationException("it did not report a lyrebird version.");
                        }
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        throw new TorInstallException("The downloaded lyrebird did not run on this system: " + ex.Message, ex);
                    }
                }
            }

            string installed = MoveIntoPlace(unpacked, archive, sha256, fileHashes, transportHashes);
            RemoveOtherVersions(archive.Version);

            progress?.Report(new InstallProgress(InstallStage.Done));
            return new InstalledTor(installed, archive.Version, versionLine);
        }
        catch (IOException ex)
        {
            throw new TorInstallException("The install folder could not be written: " + ex.Message, ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new TorInstallException("The install folder could not be written: " + ex.Message, ex);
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

    /// <summary>Returns the newest tor an earlier install left under <paramref name="installRoot"/>, or null.</summary>
    public static string? FindInstalled(string installRoot) =>
        InstalledVersions(installRoot).Select(x => System.IO.Path.Combine(x.dir, TorFileName)).FirstOrDefault();

    /// <summary>Works like <see cref="FindInstalled"/> but returns only the newest copy at or above
    /// <see cref="MinimumVersion"/> whose binary and accompanying files match <c>install.json</c>, with nothing else
    /// in its folder and a safe location. When the newest copy fails, null is returned instead of an older one.</summary>
    public static string? FindInstalledVerified(string installRoot)
    {
        string? newest = InstalledVersions(installRoot)
            .Where(x => x.version >= MinimumVersion)
            .Select(x => System.IO.Path.Combine(x.dir, TorFileName))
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

    /// <summary>
    /// Throws, for a tor binary this installer placed (an <c>install.json</c> beside it, under a folder
    /// registered with <see cref="RegisterManagedRoot"/>), unless its SHA-256 and every recorded accompanying file
    /// match, nothing unverified sits beside it, and other accounts cannot alter its folder. Any other binary is
    /// the user's own tor and must match the hash the host recorded for it (<see cref="ReleaseVerifier"/>); a
    /// manifest outside the registered folders is ignored, since anyone who can write the folder could have
    /// written it.
    /// </summary>
    /// <exception cref="InvalidOperationException">The installed tor or its files changed since install, sits
    /// in an unsafe location, or the user's own tor is not the file that was chosen.</exception>
    public static void EnsureMatchesManifest(string binaryPath, bool checkOwnCopy = true)
    {
        bool managed = ManagedRoots.Contains(binaryPath);
        bool? matches = managed ? MatchesManifest(binaryPath) : null;
        if (matches == false)
        {
            throw new InvalidOperationException(
                "The installed tor no longer matches what Xrypt installed and verified, so it was not started. " +
                "Reinstall Tor from Settings.");
        }

        // A tor in the install folder whose install.json is gone is not taken for the user's own copy.
        if (managed && matches is null && checkOwnCopy)
        {
            throw new InvalidOperationException(
                "The tor in Xrypt's install folder has lost its record of what was installed, so it was not started. " +
                "Reinstall Tor from Settings.");
        }

        if (matches == true && (ReleaseVerifier.Policy?.RequireSafeLocation ?? true)
            && ReleaseVerifier.UnsafeLocationReason(binaryPath) is { } reason)
        {
            throw new InvalidOperationException(
                $"The installed tor at '{binaryPath}' was not started: {reason} " + Provisioning.WalletRpcInstaller.UnsafeInstallHelp);
        }

        if (matches == true && !OperatingSystem.IsWindows())
        {
            // Every file here was just matched to install.json.
            foreach (string f in InstalledFiles(System.IO.Path.GetDirectoryName(binaryPath)!).Where(IsExecutable))
            {
                RestrictedFiles.RestoreOwnerExecute(f);
            }
        }

        if (matches is null && checkOwnCopy)
        {
            // The user's own tor must match the hash chosen in Settings when the host app set up a policy.
            ReleaseVerifier.EnsureTrusted(binaryPath, "tor");
        }
    }

    /// <summary>Returns true when the binary lies under one of this process's install folders
    /// (<see cref="RegisterManagedRoot"/>) with an <c>install.json</c> beside it, meaning the in-app installer placed it.</summary>
    public static bool IsInstallerManaged(string binaryPath) =>
        ManagedRoots.Contains(binaryPath)
        && System.IO.Path.GetDirectoryName(binaryPath) is { } dir && File.Exists(System.IO.Path.Combine(dir, ManifestName));

    private static bool? MatchesManifest(string binaryPath)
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
            string? recordedTor = doc.RootElement.TryGetProperty("torSha256", out JsonElement torEl) ? torEl.GetString() : null;
            if (recordedTor is null || !string.Equals(recordedTor, Convert.ToHexString(HashFile(binaryPath)), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // Allowed entries are tor, the manifest and the files it lists (none when the list is absent).
            var expected = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal)
            {
                System.IO.Path.GetFileName(binaryPath),
                ManifestName,
            };
            if (doc.RootElement.TryGetProperty("files", out JsonElement filesEl))
            {
                if (filesEl.ValueKind != JsonValueKind.Object)
                {
                    return false;
                }

                foreach (JsonProperty entry in filesEl.EnumerateObject())
                {
                    string name = entry.Name;
                    string? expectedHash = entry.Value.GetString();
                    if (string.IsNullOrEmpty(name) || System.IO.Path.GetFileName(name) != name || expectedHash is null)
                    {
                        return false;
                    }

                    string filePath = System.IO.Path.Combine(dir!, name);
                    if (!File.Exists(filePath)
                        || !string.Equals(expectedHash, Convert.ToHexString(HashFile(filePath)), StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }

                    expected.Add(name);
                }
            }

            // The transports folder is allowed only when install.json records it, and then holds exactly the
            // recorded files with their hashes, as a real folder of real files.
            if (doc.RootElement.TryGetProperty("transports", out JsonElement transportsEl))
            {
                if (!TransportsMatch(dir!, transportsEl))
                {
                    return false;
                }

                expected.Add(TorTransports.FolderName);
            }

            // Any other entry was never verified, whatever its name or kind, as with monero-wallet-rpc. tor loads
            // libraries from this folder through LD_LIBRARY_PATH, DYLD_LIBRARY_PATH or the Windows application
            // folder search, under names the loader chooses, so no list of file endings would be enough.
            foreach (string entry in Directory.EnumerateFileSystemEntries(dir!))
            {
                if (!expected.Contains(System.IO.Path.GetFileName(entry)))
                {
                    return false;
                }
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
        {
            return false; // an unreadable or malformed manifest fails closed
        }
    }

    /// <summary>Returns whether the <c>pluggable_transports</c> folder beside tor holds exactly the two files
    /// <paramref name="recorded"/> lists (lyrebird and <c>pt_config.json</c>) with those hashes, and nothing else; the
    /// folder and the files may not be links.</summary>
    private static bool TransportsMatch(string versionDir, JsonElement recorded)
    {
        if (recorded.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        StringComparer names = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        string folder = System.IO.Path.Combine(versionDir, TorTransports.FolderName);
        if (!Directory.Exists(folder) || IsLink(folder))
        {
            return false;
        }

        var listed = new HashSet<string>(names);
        foreach (JsonProperty entry in recorded.EnumerateObject())
        {
            string? hash = entry.Value.ValueKind == JsonValueKind.String ? entry.Value.GetString() : null;
            string file = System.IO.Path.Combine(folder, entry.Name);
            if (!(names.Equals(entry.Name, TorTransports.LyrebirdFileName) || names.Equals(entry.Name, TorTransports.ConfigName))
                || hash is null || !listed.Add(entry.Name)
                || !File.Exists(file) || IsLink(file)
                || !string.Equals(hash, Convert.ToHexString(HashFile(file)), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return listed.Count == 2
               && Directory.EnumerateFileSystemEntries(folder).All(e => listed.Contains(System.IO.Path.GetFileName(e)));
    }

    private static bool IsLink(string path) => (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;

    /// <summary>
    /// Returns the bridge transports of a tor this installer placed, checked now: the install matches its
    /// <c>install.json</c> (<see cref="EnsureMatchesManifest"/>, which hashes lyrebird and <c>pt_config.json</c> as well),
    /// lyrebird sits where no other account can change it, and the <c>pt_config.json</c> read is the one recorded (its
    /// bytes are hashed as they are read). Returns null for any other tor, an install that records no transports (one
    /// made before they were installed), or one that fails a check. A <c>pt_config.json</c> that does not parse gives
    /// no transports and no built-in bridges.
    /// </summary>
    public static TorTransportSet? TransportsFor(string torBinary) =>
        IsInstallerManaged(torBinary) && MatchesManifest(torBinary) == true ? ReadTransports(torBinary) : null;

    /// <summary>
    /// Returns what <see cref="TransportsFor"/> returns for an install that still matches its <c>install.json</c>, for a
    /// screen that only shows which bridges can be chosen. It does not hash tor and lyrebird again (tens of megabytes,
    /// which every start of Tor hashes anyway before it uses them); <c>pt_config.json</c> is still read and compared with
    /// its recorded hash, and lyrebird must be present. A launch uses <see cref="TransportsFor"/>.
    /// </summary>
    public static TorTransportSet? TransportsShownFor(string torBinary) =>
        IsInstallerManaged(torBinary)
        && System.IO.Path.GetDirectoryName(torBinary) is { } dir
        && File.Exists(System.IO.Path.Combine(dir, TorTransports.FolderName, TorTransports.LyrebirdFileName))
            ? ReadTransports(torBinary)
            : null;

    private static TorTransportSet? ReadTransports(string torBinary)
    {
        if (System.IO.Path.GetDirectoryName(torBinary) is not { } dir || RecordedTransportHash(dir, TorTransports.ConfigName) is not { } configHash)
        {
            return null;
        }

        string folder = System.IO.Path.Combine(dir, TorTransports.FolderName);
        string lyrebird = System.IO.Path.Combine(folder, TorTransports.LyrebirdFileName);
        if ((ReleaseVerifier.Policy?.RequireSafeLocation ?? true) && ReleaseVerifier.UnsafeLocationReason(lyrebird) is not null)
        {
            return null;
        }

        byte[] config;
        try
        {
            using FileStream fs = File.OpenRead(System.IO.Path.Combine(folder, TorTransports.ConfigName));
            if (fs.Length > TorTransports.MaxConfigBytes)
            {
                return new TorTransportSet(lyrebird, new HashSet<string>(), new Dictionary<string, IReadOnlyList<string>>());
            }

            config = new byte[fs.Length];
            fs.ReadExactly(config);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }

        if (!string.Equals(configHash, Convert.ToHexString(SHA256.HashData(config)), StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        (HashSet<string> available, Dictionary<string, IReadOnlyList<string>> builtIn) = TorTransports.Parse(config);
        return new TorTransportSet(lyrebird, available, builtIn);
    }

    /// <summary>Returns whether the <c>install.json</c> beside <paramref name="torBinary"/> records bridge transports. An
    /// install made before they were installed does not, and keeps working without bridges.</summary>
    public static bool RecordsTransports(string torBinary) =>
        System.IO.Path.GetDirectoryName(torBinary) is { } dir && RecordedTransportHash(dir, TorTransports.ConfigName) is not null;

    private static string? RecordedTransportHash(string versionDir, string name)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(RestrictedFiles.ReadBoundedText(System.IO.Path.Combine(versionDir, ManifestName), 1024 * 1024));
            return doc.RootElement.ValueKind == JsonValueKind.Object
                   && doc.RootElement.TryGetProperty("transports", out JsonElement transports) && transports.ValueKind == JsonValueKind.Object
                   && transports.TryGetProperty(name, out JsonElement hash) && hash.ValueKind == JsonValueKind.String
                ? hash.GetString()
                : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>Lists the files of a tor in <paramref name="versionDir"/> and those of its transports folder.</summary>
    private static IEnumerable<string> InstalledFiles(string versionDir)
    {
        string transports = System.IO.Path.Combine(versionDir, TorTransports.FolderName);
        return Directory.EnumerateFiles(versionDir).Concat(Directory.Exists(transports) ? Directory.EnumerateFiles(transports) : []);
    }

    /// <summary>Returns whether an installed file is one the owner executes: tor, its libraries or lyrebird.</summary>
    private static bool IsExecutable(string file) =>
        System.IO.Path.GetFileName(file) is { } name && (name == TorFileName || IsNativeLibrary(name) || name == TorTransports.LyrebirdFileName);

    private static bool IsNativeLibrary(string fileName) =>
        fileName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
        || fileName.EndsWith(".dylib", StringComparison.OrdinalIgnoreCase)
        || fileName.EndsWith(".so", StringComparison.OrdinalIgnoreCase)
        || fileName.Contains(".so.", StringComparison.OrdinalIgnoreCase);

    /// <summary>Lists the version folders under the root that still hold a tor binary, newest first.</summary>
    private static List<(string dir, Version version)> InstalledVersions(string root, bool throwOnError = false)
    {
        try
        {
            if (!Directory.Exists(root))
            {
                return [];
            }

            return Directory.EnumerateDirectories(root, "v*")
                .Select(dir => (dir, version: Version.TryParse(System.IO.Path.GetFileName(dir)[1..], out Version? v) ? v : null))
                .Where(x => x.version is not null && File.Exists(System.IO.Path.Combine(x.dir, TorFileName)))
                .Select(x => (x.dir, x.version!))
                .OrderByDescending(x => x.Item2)
                .ToList();
        }
        catch (Exception ex) when (!throwOnError && ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    private static void RefuseIfBelowMinimum(string version)
    {
        if (!Version.TryParse(version, out Version? candidate) || candidate < MinimumVersion)
        {
            throw new TorInstallException(
                $"Tor Project's update channel offers {version}, which is older than the minimum this app accepts " +
                $"({MinimumVersion}). Nothing was installed.");
        }
    }

    private void RefuseIfOlderThanInstalled(string version)
    {
        Version candidate = Version.Parse(version);
        Version? newest;
        try
        {
            newest = InstalledVersions(_root, throwOnError: true).Select(x => x.version).FirstOrDefault();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // An unreadable install folder must not disable the downgrade guard.
            throw new TorInstallException(
                "The install folder could not be read to find the installed Tor. Nothing was installed.", ex);
        }

        if (newest is not null && candidate < newest)
        {
            throw new TorInstallException(
                $"Tor Project's update channel offers {version}, but {newest} is already installed. " +
                "Refusing to replace a newer Tor with an older one. Nothing was installed.");
        }
    }

    /// <summary>Refuses a release older than the newest verified for this install folder before
    /// (<see cref="VerifiedReleaseRecord"/>): by version alone while <paramref name="signedAt"/> is null, then also by
    /// signature time once the checksum list has verified, when the record is raised to this list.</summary>
    private void RefuseIfOlderThanRecorded(string version, DateTimeOffset? signedAt)
    {
        Version candidate = Version.Parse(version); // RefuseIfBelowMinimum has refused an unreadable one
        try
        {
            string listName = signedAt is null ? "Tor Project's update channel" : "Tor Project's signed checksum list";
            if (VerifiedReleaseRecord.OlderThanRecorded(_root, candidate, signedAt, listName) is { } reason)
            {
                throw new TorInstallException(reason + " Nothing was installed.");
            }

            if (signedAt is { } at)
            {
                VerifiedReleaseRecord.Raise(_root, candidate, at);
            }
        }
        catch (InvalidDataException ex)
        {
            throw new TorInstallException(ex.Message, ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new TorInstallException("The install folder could not be written: " + ex.Message + " Nothing was installed.", ex);
        }
    }

    private HttpClient CreateClient()
    {
        HttpMessageHandler handler = HandlerForTesting?.Invoke() ?? WalletRpcInstaller.CreateHandler(_proxy);
        var http = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0");
        return http;
    }

    private async Task<string> FetchTextAsync(HttpClient http, Uri url, CancellationToken ct) =>
        Encoding.UTF8.GetString(await FetchBytesAsync(http, url, ct).ConfigureAwait(false));

    /// <summary>Fetches a small file (JSON, checksum list, signature) with a size cap and a timeout.</summary>
    private async Task<byte[]> FetchBytesAsync(HttpClient http, Uri url, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(60));
        try
        {
            using HttpResponseMessage resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
            try
            {
                WalletRpcInstaller.EnsureOk(resp, url);
            }
            catch (WalletRpcInstallException ex)
            {
                throw new TorInstallException(ex.Message, ex);
            }

            if (resp.Content.Headers.ContentLength > MaxSmallFileBytes)
            {
                throw new TorInstallException($"A file from {url.Host} is larger than expected. Nothing was installed.");
            }

            await using Stream body = await resp.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
            using var buffer = new MemoryStream();
            byte[] chunk = new byte[16384];
            int read;
            while ((read = await WalletRpcInstaller.ReadNetworkAsync(body, chunk, timeout.Token).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > MaxSmallFileBytes)
                {
                    throw new TorInstallException($"A file from {url.Host} is larger than expected. Nothing was installed.");
                }

                buffer.Write(chunk, 0, read);
            }

            return buffer.ToArray();
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TorInstallException($"{url.Host} did not answer in time. Check your connection" + ProxyHint() + " and try again.");
        }
        catch (HttpRequestException ex)
        {
            throw new TorInstallException($"{url.Host} could not be reached: " + ex.Message + ProxyHint(), ex);
        }
    }

    private string ProxyHint() => _proxy is null ? string.Empty : $" (the request goes through your proxy {_proxy})";

    /// <summary>Returns the lowercase hex SHA-256 of every file directly in <paramref name="dir"/>, keyed by name,
    /// excluding <c>install.json</c>.</summary>
    private static SortedDictionary<string, string> HashTopLevelFiles(string dir)
    {
        var hashes = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (string file in Directory.EnumerateFiles(dir))
        {
            string name = System.IO.Path.GetFileName(file);
            if (!string.Equals(name, ManifestName, Provisioning.WalletRpcInstaller.FileNameComparison))
            {
                hashes[name] = Convert.ToHexString(HashFile(file)).ToLowerInvariant();
            }
        }

        return hashes;
    }

    /// <summary>Returns the lowercase hex SHA-256 of every entry of the <c>pluggable_transports</c> folder in
    /// <paramref name="dir"/> by name (a subfolder or a link by a value no hash has, and a folder that is a link as
    /// such), or null without that folder.</summary>
    private static SortedDictionary<string, string>? HashTransports(string dir)
    {
        string folder = System.IO.Path.Combine(dir, TorTransports.FolderName);
        if (!Directory.Exists(folder))
        {
            return null;
        }

        var hashes = new SortedDictionary<string, string>(StringComparer.Ordinal);
        if (IsLink(folder))
        {
            hashes[string.Empty] = "link";
            return hashes;
        }

        foreach (string entry in Directory.EnumerateFileSystemEntries(folder))
        {
            hashes[System.IO.Path.GetFileName(entry)] = IsLink(entry) ? "link"
                : Directory.Exists(entry) ? "folder"
                : Convert.ToHexString(HashFile(entry)).ToLowerInvariant();
        }

        return hashes;
    }

    /// <summary>Test hook called after an earlier install of the same release is set aside and before the new one moves
    /// into place; throwing simulates a move that fails there.</summary>
    internal static readonly AsyncLocal<Action?> BeforeMoveIntoPlaceForTesting = new();

    /// <summary>Moves the tested files to &lt;root&gt;/v&lt;version&gt;/ and records their origin, with the hashes taken
    /// before the trial runs (<paramref name="fileHashes"/>, <paramref name="transportHashes"/>).</summary>
    private string MoveIntoPlace(string unpacked, TorBundleArchive archive, byte[] archiveSha256,
        SortedDictionary<string, string> fileHashes, SortedDictionary<string, string>? transportHashes)
    {
        string versionDir = System.IO.Path.Combine(_root, "v" + archive.Version);
        string target = System.IO.Path.Combine(versionDir, TorFileName);

        // The manifest lists the verified bundle's files, never the folder's current contents, so reinstalling a
        // release cannot vouch for a library planted beside an older install.
        string[] subfolders = transportHashes is null ? [] : [TorTransports.FolderName];
        if (Directory.Exists(versionDir) && File.Exists(target)
            && Directory.EnumerateDirectories(versionDir).Select(System.IO.Path.GetFileName).SequenceEqual(subfolders)
            && HashTopLevelFiles(versionDir).SequenceEqual(fileHashes)
            && (transportHashes is null || HashTransports(versionDir)?.SequenceEqual(transportHashes) == true))
        {
            // The identical release is already in place with nothing extra and may be running, so it stays untouched.
            // An install of it without the transports is replaced by this one, which has them.
        }
        else
        {
            // The install it replaces is moved into the staging folder, which goes with the rest of it, instead of being
            // deleted in place: on Windows a running tor.exe makes that move fail before anything is removed, so the
            // running install stays whole and still matches its manifest.
            string replaced = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(unpacked)!, "replaced");
            bool setAside = false;
            try
            {
                if (Directory.Exists(versionDir))
                {
                    Directory.Move(versionDir, replaced);
                    setAside = true;
                }

                BeforeMoveIntoPlaceForTesting.Value?.Invoke();
                Directory.Move(unpacked, versionDir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (setAside && !Directory.Exists(versionDir))
                {
                    try
                    {
                        Directory.Move(replaced, versionDir); // the earlier install goes back as it was
                    }
                    catch (Exception) when (Directory.Exists(replaced))
                    {
                        // it stays in the staging folder; Download & install puts a whole one back
                    }
                }

                throw new TorInstallException($"Tor {archive.Version} is already installed and running. Stop Tor in Settings and try again.", ex);
            }

            // What arrived must still be what was hashed before the trial runs.
            SortedDictionary<string, string>? arrivedTransports = HashTransports(versionDir);
            bool transportsSame = transportHashes is null
                ? arrivedTransports is null
                : arrivedTransports is not null && arrivedTransports.SequenceEqual(transportHashes);
            if (!HashTopLevelFiles(versionDir).SequenceEqual(fileHashes) || !transportsSame)
            {
                try
                {
                    Directory.Delete(versionDir, recursive: true);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // without install.json beside it tor is never started
                }

                throw new TorInstallException(
                    "The downloaded Tor changed after it was checked, so it was removed and nothing was installed. " +
                    "Another program may be changing files in Xrypt's data folder. Try again.");
            }
        }

        string? torSha256 = fileHashes
            .FirstOrDefault(f => string.Equals(f.Key, TorFileName, Provisioning.WalletRpcInstaller.FileNameComparison)).Value;
        if (torSha256 is null)
        {
            throw new TorInstallException($"{TorFileName} is missing from the checked files. Nothing was installed.");
        }

        var manifest = new Dictionary<string, object>
        {
            ["version"] = archive.Version,
            ["archive"] = archive.FileName,
            ["archiveSha256"] = Convert.ToHexString(archiveSha256).ToLowerInvariant(),
            ["torSha256"] = torSha256,
            ["files"] = fileHashes,
            ["signedChecksums"] = new Uri(new Uri(Distribution, archive.Version + "/"), SumsName).ToString(),
            ["signingKey"] = TorSigningKeys.TorBrowserSigningSubkey,
            ["installedUtc"] = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
        };
        if (transportHashes is not null)
        {
            manifest["transports"] = transportHashes;
        }

        RestrictedFiles.WriteAllText(System.IO.Path.Combine(versionDir, ManifestName), JsonSerializer.Serialize(manifest, ManifestJson));
        return target;
    }

    /// <summary>Removes older installs once a newer one works; a copy in use is left for the next install.</summary>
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
