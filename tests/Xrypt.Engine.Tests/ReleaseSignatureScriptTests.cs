using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Runs tools/set-release-key.sh and tools/verify-release-signature.sh in a temporary copy of the files they read
/// and write, with keys made for the test in throwaway GNUPGHOME folders. Skipped on Windows and where bash or gpg is not
/// on PATH. No key is kept: each sandbox is deleted, with the gpg-agent of each of its key rings.</summary>
public sealed class ReleaseSignatureScriptTests
{
    private static bool Supported => !OperatingSystem.IsWindows() && OnPath("bash") && OnPath("gpg");

    [Fact]
    public void SetReleaseKeyInstallsTheKeyAndRewritesTheThreeBlocks()
    {
        if (!Supported)
        {
            return;
        }

        using var box = new Sandbox();
        string home = box.NewHome();
        string fpr = box.MakeKey(home);
        // Text around the block and an armor header are not part of the key, so neither is installed.
        string export = box.ExportPublic(home, fpr, "--comment", "made for a test");
        File.WriteAllText(export, "pub   ed25519 listing pasted above the key\n" + File.ReadAllText(export) + "\ntrailing text\n");
        Dictionary<string, string> before = box.Documents();

        (int code, string output) = box.Script("set-release-key.sh", export);

        Assert.True(code == 0, output);
        Assert.Equal(fpr + "\n", File.ReadAllText(box.RepoFile("release-key", "FINGERPRINT")));
        string installed = File.ReadAllText(box.RepoFile("release-key", "xrypt-releases.asc"));
        Assert.StartsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n", installed, StringComparison.Ordinal);
        Assert.EndsWith("\n-----END PGP PUBLIC KEY BLOCK-----\n", installed, StringComparison.Ordinal);
        Assert.DoesNotContain("made for a test", installed, StringComparison.Ordinal);
        Assert.DoesNotContain("listing", installed, StringComparison.Ordinal);

        // The guard tests accept what the tool wrote, and the documents changed inside their blocks only.
        ReleaseKeyTests.AssertKeyState(box.Repo);
        ReleaseKeyTests.AssertKeyFile(box.Repo);
        ReleaseKeyTests.AssertDocuments(box.Repo);
        string block = "`" + ReleaseKeyTests.Grouped(fpr) + "`";
        foreach ((string doc, string text) in before)
        {
            string expected = text.Replace(ReleaseKeyTests.OpenMarker + "\n" + ReleaseKeyTests.Placeholder + "\n",
                ReleaseKeyTests.OpenMarker + "\n" + block + "\n", StringComparison.Ordinal);
            Assert.Equal(expected, File.ReadAllText(box.RepoFile(doc)));
        }

        // Run again with the same key (as after extending it), the files stay as they are.
        Assert.Equal(0, box.Script("set-release-key.sh", export).Code);
        ReleaseKeyTests.AssertDocuments(box.Repo);
    }

    [Fact]
    public void TheVerifierAcceptsASignedListAndRejectsAChangedOne()
    {
        if (!Supported)
        {
            return;
        }

        using var box = new Sandbox();
        string home = box.NewHome();
        string fpr = box.InstallNewKey(home);
        string release = box.Release();
        box.Sign(home, fpr, release);

        Assert.Equal((0, "OK\n"), box.Script("verify-release-signature.sh", release));
        Assert.Equal((0, "OK\n"), box.Script("verify-release-signature.sh", "--files", release));

        // A changed archive passes the signature, which covers the list only, and fails the file check.
        File.AppendAllText(Path.Combine(release, "Xrypt-v9.9.9-linux-x64.tar.gz"), "changed");
        Assert.Equal(0, box.Script("verify-release-signature.sh", release).Code);
        AssertFails(box.Script("verify-release-signature.sh", "--files", release), "Xrypt-v9.9.9-linux-x64.tar.gz does not match its SHA-256");

        // A file the list does not name is not vouched for.
        release = box.Release("again");
        box.Sign(home, fpr, release);
        File.WriteAllText(Path.Combine(release, "extra.exe"), "x");
        AssertFails(box.Script("verify-release-signature.sh", "--files", release), "extra.exe is not listed in SHA256SUMS");

        // A changed list.
        File.Delete(Path.Combine(release, "extra.exe"));
        File.AppendAllText(Path.Combine(release, "SHA256SUMS"), new string('0', 64) + "  Xrypt-v9.9.9-win-x64-setup.exe\n");
        AssertFails(box.Script("verify-release-signature.sh", release), "bad signature");

        // A signed message that carries the list it vouches for, beside a list of someone else's.
        string genuine = Path.Combine(box.Dir, "genuine-SHA256SUMS");
        File.Copy(Path.Combine(box.Release("genuine"), "SHA256SUMS"), genuine);
        release = box.Release("inline");
        File.AppendAllText(Path.Combine(release, "SHA256SUMS"), new string('1', 64) + "  Xrypt-v9.9.9-osx-arm64.tar.gz\n");
        Assert.Equal(0, box.Gpg(home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--faked-system-time", Sandbox.SecondsAgo(300),
            "--local-user", fpr + "!", "--armor", "--sign", "--output", Path.Combine(release, "SHA256SUMS.asc"), genuine).Code);
        (int inlineCode, string inlineOutput) = box.Script("verify-release-signature.sh", release);
        Assert.NotEqual(0, inlineCode);
        Assert.Matches("not a detached signature|holds no valid signature", inlineOutput);

        // No signature.
        release = box.Release("unsigned");
        AssertFails(box.Script("verify-release-signature.sh", release), "has no SHA256SUMS.asc");

        // A folder a download cut short: what arrived matches, but a listed file is missing.
        release = box.Release("partial");
        box.Sign(home, fpr, release);
        File.Delete(Path.Combine(release, "Xrypt-v9.9.9-linux-x64.tar.gz"));
        Assert.Equal(0, box.Script("verify-release-signature.sh", release).Code);
        AssertFails(box.Script("verify-release-signature.sh", "--files", release), "SHA256SUMS lists files that are not in");

        // A validly signed list that names nothing.
        release = box.Release("empty");
        File.WriteAllText(Path.Combine(release, "SHA256SUMS"), "");
        box.Sign(home, fpr, release);
        AssertFails(box.Script("verify-release-signature.sh", release), "SHA256SUMS lists no file");
    }

    [Fact]
    public void ASignedListOfAnotherVersionIsRefused()
    {
        if (!Supported)
        {
            return;
        }

        using var box = new Sandbox();
        string home = box.NewHome();
        string fpr = box.InstallNewKey(home);
        string release = box.Release();
        box.Sign(home, fpr, release);

        Assert.Equal((0, "OK\n"), box.Script("verify-release-signature.sh", release, "v9.9.9"));
        Assert.Equal((0, "OK\n"), box.Script("verify-release-signature.sh", "--files", release, "v9.9.9"));
        foreach (string other in new[] { "v9.9.10", "v9.9.9-rc.1", "v9.9.8" })
        {
            AssertFails(box.Script("verify-release-signature.sh", release, other), $"SHA256SUMS is not the list of {other}: it names Xrypt-v9.9.9-linux-x64.tar.gz.");
            AssertFails(box.Script("verify-release-signature.sh", "--files", release, other), "is not the list of " + other);
        }

        AssertFails(box.Script("verify-release-signature.sh", release, "9.9.9"), "is not a version tag");

        // The names of a pre-release start with the version it leads to.
        release = box.Release("rc", "v9.9.9-rc.1");
        box.Sign(home, fpr, release);
        AssertFails(box.Script("verify-release-signature.sh", release, "v9.9.9"), "is not the list of v9.9.9");
        Assert.Equal(0, box.Script("verify-release-signature.sh", release, "v9.9.9-rc.1").Code);
    }

    [Fact]
    public void EverythingInTheFolderIsCheckedOrRefused()
    {
        if (!Supported || OperatingSystem.IsWindows())
        {
            return; // it makes a symbolic link
        }

        using var box = new Sandbox();
        string home = box.NewHome();
        string fpr = box.InstallNewKey(home);
        string release = box.Release();
        box.Sign(home, fpr, release);
        void Refused(string name, string reason)
        {
            AssertFails(box.Script("verify-release-signature.sh", "--files", release), name + " " + reason);
            Assert.Equal(0, box.Script("verify-release-signature.sh", release).Code); // the list itself is fine
        }

        string hidden = Path.Combine(release, ".hidden");
        File.WriteAllText(hidden, "x");
        Refused(".hidden", "is not listed in SHA256SUMS");
        File.Delete(hidden);

        DirectoryInfo sub = Directory.CreateDirectory(Path.Combine(release, "sub"));
        Refused("sub", "is not a plain file");
        sub.Delete();

        string link = Path.Combine(release, "link");
        File.CreateSymbolicLink(link, "/nonexistent/xrypt");
        Refused("link", "is not a plain file");
        File.Delete(link);

        // A link in the place of a listed file.
        string archive = Path.Combine(release, "Xrypt-v9.9.9-win-x64.zip");
        string moved = Path.Combine(box.Dir, "moved.zip");
        File.Move(archive, moved);
        File.CreateSymbolicLink(archive, moved);
        Refused("Xrypt-v9.9.9-win-x64.zip", "is not a plain file");
    }

    [Fact]
    public void ASignatureByAnotherKeyWithTheSameUserIdIsRejected()
    {
        if (!Supported)
        {
            return;
        }

        using var box = new Sandbox();
        box.InstallNewKey(box.NewHome());
        string other = box.NewHome();
        string otherFpr = box.MakeKey(other); // also "Xrypt releases"
        string release = box.Release();
        box.Sign(other, otherFpr, release);

        AssertFails(box.Script("verify-release-signature.sh", release), "was not made by the release key");
    }

    [Fact]
    public void AnExpiredKeyIsRefusedAndItsSignaturesRejected()
    {
        if (!Supported)
        {
            return;
        }

        using var box = new Sandbox();
        string home = box.NewHome();
        // Made on 2020-01-01 for one day, and the list signed while it was valid.
        string fpr = box.MakeKey(home, expiry: "1d", fakedTime: "20200101T000000");
        string export = box.ExportPublic(home, fpr);
        Dictionary<string, string> before = box.Snapshot();
        AssertFails(box.Script("set-release-key.sh", export), "has expired");
        Assert.Equal(before, box.Snapshot());

        // Put in place by hand, the verifier still refuses it.
        box.PutKey(export, fpr);
        string release = box.Release();
        box.Sign(home, fpr, release, fakedTime: "20200101T010000");
        AssertFails(box.Script("verify-release-signature.sh", release), "a release key that has expired");
    }

    [Fact]
    public void ARevokedKeyIsRefusedAndItsSignaturesRejected()
    {
        if (!Supported)
        {
            return;
        }

        using var box = new Sandbox();
        string home = box.NewHome();
        string fpr = box.MakeKey(home);
        string release = box.Release();
        box.Sign(home, fpr, release);

        // gpg writes a revocation certificate with a colon before its armor, so that it is not imported by accident.
        string certificate = File.ReadAllText(Path.Combine(home, "openpgp-revocs.d", fpr + ".rev"));
        string revocation = Path.Combine(box.Dir, "revoke.asc");
        File.WriteAllText(revocation, certificate.Replace(":-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----BEGIN PGP PUBLIC KEY BLOCK-----", StringComparison.Ordinal));
        Assert.Equal(0, box.Gpg(home, "--import", revocation).Code);
        string export = box.ExportPublic(home, fpr);

        Dictionary<string, string> before = box.Snapshot();
        AssertFails(box.Script("set-release-key.sh", export), "is revoked");
        Assert.Equal(before, box.Snapshot());

        box.PutKey(export, fpr);
        AssertFails(box.Script("verify-release-signature.sh", release), "revoked");
    }

    [Fact]
    public void ThePendingStateIsRefused()
    {
        if (!Supported)
        {
            return;
        }

        using var box = new Sandbox();
        string release = box.Release();
        File.WriteAllText(Path.Combine(release, "SHA256SUMS.asc"), "not a signature");
        AssertFails(box.Script("verify-release-signature.sh", release), "release-key/FINGERPRINT says PENDING");
        AssertFails(box.Script("verify-release-signature.sh", "--files", release), "release-key/FINGERPRINT says PENDING");
        AssertFails(box.Script("verify-release-signature.sh", "--download", "v1.0.7"), "release-key/FINGERPRINT says PENDING"); // before any download
    }

    [Fact]
    public void SetReleaseKeyChangesNothingForAKeyItMustNotInstall()
    {
        if (!Supported)
        {
            return;
        }

        using var box = new Sandbox();
        string home = box.NewHome();
        string fpr = box.MakeKey(home);

        string named = box.NewHome();
        AssertRefused(box, box.ExportPublic(named, box.MakeKey(named, userId: "Xrypt releases (test)")), "exactly one user ID");

        string twoIds = box.NewHome();
        string twoFpr = box.MakeKey(twoIds);
        Assert.Equal(0, box.Gpg(twoIds, "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--faked-system-time", Sandbox.SecondsAgo(450), "--quick-add-uid", twoFpr, "Xrypt").Code);
        AssertRefused(box, box.ExportPublic(twoIds, twoFpr), "exactly one user ID");

        string both = Path.Combine(box.Dir, "both.asc");
        Assert.Equal(0, box.Gpg(home, "--batch", "--import", box.ExportPublic(named, "Xrypt releases (test)")).Code);
        Assert.Equal(0, box.Gpg(home, "--batch", "--armor", "--output", both, "--export").Code);
        AssertRefused(box, both, "exactly one primary key");

        string secret = Path.Combine(box.Dir, "secret.asc");
        Assert.Equal(0, box.Gpg(home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--armor", "--output", secret, "--export-secret-keys", fpr).Code);
        AssertRefused(box, secret, "holds a secret key");

        string wide = Path.Combine(box.Dir, "wide.asc");
        File.WriteAllText(wide, File.ReadAllText(box.ExportPublic(home, fpr)), Encoding.Unicode);
        AssertRefused(box, wide, "is not plain ASCII armor");

        // A document without its block: nothing is written, the key files included.
        string readme = box.RepoFile("README.md");
        File.WriteAllText(readme, File.ReadAllText(readme).Replace(ReleaseKeyTests.CloseMarker, "", StringComparison.Ordinal));
        AssertRefused(box, box.ExportPublic(home, fpr), "README.md does not hold exactly one release-key fingerprint block");

        static void AssertRefused(Sandbox box, string file, string reason)
        {
            Dictionary<string, string> state = box.Snapshot();
            AssertFails(box.Script("set-release-key.sh", file), reason);
            Assert.Equal(state, box.Snapshot());
        }
    }

    /// <summary>The guard tests refuse a key file that the tool would not have written: a secret key, another user ID, or
    /// a fingerprint that is not the key's.</summary>
    [Fact]
    public void TheGuardTestsRejectAKeyFileTheToolWouldRefuse()
    {
        if (!Supported)
        {
            return;
        }

        using var box = new Sandbox();
        string home = box.NewHome();
        string fpr = box.MakeKey(home);

        string secret = Path.Combine(box.Dir, "secret.asc");
        Assert.Equal(0, box.Gpg(home, "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--armor", "--output", secret, "--export-secret-keys", fpr).Code);
        box.PutKey(secret, fpr);
        Assert.ThrowsAny<Exception>(() => ReleaseKeyTests.AssertKeyFile(box.Repo));
        Assert.Single(ReleaseKeyTests.SecretKeyFiles(box.Repo));

        // The same packets under a public key armor: the packet check and the verifier still find the secret key.
        string disguised = Path.Combine(box.Dir, "disguised.asc");
        File.WriteAllText(disguised, File.ReadAllText(secret).Replace("PRIVATE KEY BLOCK", "PUBLIC KEY BLOCK", StringComparison.Ordinal));
        box.PutKey(disguised, fpr);
        Assert.Empty(ReleaseKeyTests.SecretKeyFiles(box.Repo));
        Exception packet = Assert.ThrowsAny<Exception>(() => ReleaseKeyTests.AssertKeyFile(box.Repo));
        Assert.Contains("Expected: 6", packet.Message, StringComparison.Ordinal);
        string release = box.Release();
        box.Sign(home, fpr, release);
        AssertFails(box.Script("verify-release-signature.sh", release), "is not the one public key");

        string named = box.NewHome();
        string namedFpr = box.MakeKey(named, userId: "Someone else");
        box.PutKey(box.ExportPublic(named, namedFpr), namedFpr);
        Assert.ThrowsAny<Exception>(() => ReleaseKeyTests.AssertKeyFile(box.Repo));

        box.PutKey(box.ExportPublic(home, fpr), namedFpr);
        Assert.ThrowsAny<Exception>(() => ReleaseKeyTests.AssertKeyFile(box.Repo));

        box.PutKey(box.ExportPublic(home, fpr), fpr);
        ReleaseKeyTests.AssertKeyFile(box.Repo);
        Assert.ThrowsAny<Exception>(() => ReleaseKeyTests.AssertDocuments(box.Repo)); // the blocks still say PENDING
    }

    [Fact]
    public void ADownloadIsRefusedForATagThatIsNotAVersion()
    {
        if (!Supported)
        {
            return;
        }

        using var box = new Sandbox();
        box.InstallNewKey(box.NewHome());
        AssertFails(box.Script("verify-release-signature.sh", "--download", "v1.0.7;touch x"), "is not a version tag");
        AssertFails(box.Script("verify-release-signature.sh", "--download", "../../v1.0.7"), "is not a version tag");
    }

    private static void AssertFails((int Code, string Output) run, string reason)
    {
        Assert.True(run.Code != 0, "the script passed: " + run.Output);
        Assert.Contains(reason, run.Output, StringComparison.Ordinal);
        Assert.Single(run.Output.TrimEnd('\n').Split('\n')); // one plain line
    }

    private static bool OnPath(string name) =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
        .Any(dir => File.Exists(Path.Combine(dir, name)));

    /// <summary>A temporary folder with a copy of the two tools, release-key/ in the PENDING state and the three
    /// documents, plus key rings and release folders made by the test.</summary>
    private sealed class Sandbox : IDisposable
    {
        private readonly List<string> _homes = [];
        private int _count;

        public Sandbox()
        {
            // Short, because gpg-agent puts its sockets in the key ring folder where there is no /run/user.
            Dir = Path.Combine(Path.GetTempPath(), "xs-" + Guid.NewGuid().ToString("N")[..8]);
            string root = ReleaseKeyTests.Root();
            Directory.CreateDirectory(Path.Combine(Repo, "tools"));
            Directory.CreateDirectory(Path.Combine(Repo, "release-key"));
            foreach (string tool in new[] { "set-release-key.sh", "verify-release-signature.sh" })
            {
                File.Copy(Path.Combine(root, "tools", tool), RepoFile("tools", tool));
            }

            foreach (string doc in ReleaseKeyTests.Documents)
            {
                // The blocks as they are while no key is published, whatever the repository holds now.
                string pending = ReleaseKeyTests.OpenMarker + "\n" + ReleaseKeyTests.Placeholder + "\n" + ReleaseKeyTests.CloseMarker;
                string text = Regex.Replace(File.ReadAllText(Path.Combine(root, doc)),
                    "^" + Regex.Escape(ReleaseKeyTests.OpenMarker) + "\n[^\n]*\n" + Regex.Escape(ReleaseKeyTests.CloseMarker) + "$",
                    pending.Replace("$", "$$", StringComparison.Ordinal), RegexOptions.Multiline);
                Assert.Contains(pending, text, StringComparison.Ordinal);
                File.WriteAllText(RepoFile(doc), text);
            }

            File.WriteAllText(RepoFile("release-key", "FINGERPRINT"), "PENDING\n");
        }

        public string Dir { get; }

        public string Repo => Path.Combine(Dir, "repo");

        public string RepoFile(params string[] parts) => Path.Combine([Repo, .. parts]);

        public string NewHome()
        {
            string home = Path.Combine(Dir, "g" + ++_count);
            Directory.CreateDirectory(home);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(home, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            _homes.Add(home);
            return home;
        }

        /// <summary>Makes an Ed25519 key that certifies and signs, without a passphrase, and returns its fingerprint.</summary>
        public string MakeKey(string home, string userId = "Xrypt releases", string expiry = "2y", string? fakedTime = null)
        {
            var args = new List<string> { "--batch", "--pinentry-mode", "loopback", "--passphrase", "" };
            args.AddRange(["--faked-system-time", fakedTime ?? SecondsAgo(600)]);

            args.AddRange(["--quick-generate-key", userId, "ed25519", "cert,sign", expiry]);
            (int code, string output) = Gpg(home, [.. args]);
            Assert.True(code == 0, output);
            (code, output) = Gpg(home, "--batch", "--with-colons", "--list-keys", userId);
            Assert.True(code == 0, output);
            return output.Split('\n').Last(l => l.StartsWith("fpr:", StringComparison.Ordinal)).Split(':')[9];
        }

        /// <summary>Returns a time <paramref name="seconds"/> before now for --faked-system-time. Keys and signatures made for
        /// a test are dated a little in the past: gpg calls a key made even one second in the future invalid, and a
        /// clock that steps back under load (as WSL's can) would otherwise make a fresh key fail now and then.</summary>
        public static string SecondsAgo(int seconds) =>
            DateTimeOffset.UtcNow.AddSeconds(-seconds).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);

        /// <summary>Exports the public key <paramref name="who"/> (a fingerprint or a user ID) to a new armored file.</summary>
        public string ExportPublic(string home, string who, params string[] options)
        {
            string file = Path.Combine(Dir, "key" + ++_count + ".asc");
            (int code, string output) = Gpg(home, ["--batch", "--armor", .. options, "--output", file, "--export", who]);
            Assert.True(code == 0, output);
            return file;
        }

        /// <summary>Installs a new key "Xrypt releases" with the tool and returns its fingerprint.</summary>
        public string InstallNewKey(string home)
        {
            string fpr = MakeKey(home);
            (int code, string output) = Script("set-release-key.sh", ExportPublic(home, fpr));
            Assert.True(code == 0, output);
            return fpr;
        }

        /// <summary>Puts a key file and a fingerprint in release-key/ by hand, as a mistaken commit would.</summary>
        public void PutKey(string file, string fpr)
        {
            File.Copy(file, RepoFile("release-key", "xrypt-releases.asc"), true);
            File.WriteAllText(RepoFile("release-key", "FINGERPRINT"), fpr + "\n");
        }

        /// <summary>Makes a release folder with two archives and their SHA256SUMS, as the release job writes it.</summary>
        public string Release(string name = "release", string tag = "v9.9.9")
        {
            string dir = Directory.CreateDirectory(Path.Combine(Dir, name)).FullName;
            var sums = new StringBuilder();
            foreach (string file in new[] { $"Xrypt-{tag}-linux-x64.tar.gz", $"Xrypt-{tag}-win-x64.zip" })
            {
                byte[] bytes = Encoding.ASCII.GetBytes("archive " + file);
                File.WriteAllBytes(Path.Combine(dir, file), bytes);
                sums.Append(Convert.ToHexStringLower(SHA256.HashData(bytes))).Append("  ").Append(file).Append('\n');
            }

            File.WriteAllText(Path.Combine(dir, "SHA256SUMS"), sums.ToString());
            return dir;
        }

        /// <summary>Signs the folder's SHA256SUMS as RELEASE.md says, into SHA256SUMS.asc.</summary>
        public void Sign(string home, string fpr, string dir, string? fakedTime = null)
        {
            var args = new List<string> { "--batch", "--pinentry-mode", "loopback", "--passphrase", "" };
            args.AddRange(["--faked-system-time", fakedTime ?? SecondsAgo(300)]);

            args.AddRange(["--local-user", fpr + "!", "--armor", "--detach-sign", "--output", Path.Combine(dir, "SHA256SUMS.asc"), Path.Combine(dir, "SHA256SUMS")]);
            (int code, string output) = Gpg(home, [.. args]);
            Assert.True(code == 0, output);
        }

        /// <summary>The three documents as they are now.</summary>
        public Dictionary<string, string> Documents() =>
            ReleaseKeyTests.Documents.ToDictionary(d => d, d => File.ReadAllText(RepoFile(d)));

        /// <summary>Every file of the repository copy, by relative path, as a hash of its bytes.</summary>
        public Dictionary<string, string> Snapshot() =>
            Directory.EnumerateFiles(Repo, "*", SearchOption.AllDirectories)
                .ToDictionary(f => Path.GetRelativePath(Repo, f), f => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(f))));

        public (int Code, string Output) Gpg(string home, params string[] args) => Run("gpg", args, home);

        public (int Code, string Output) Script(string name, params string[] args) => Run("bash", [RepoFile("tools", name), .. args], null);

        private static (int Code, string Output) Run(string file, IEnumerable<string> args, string? home)
        {
            var psi = new ProcessStartInfo(file)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            foreach (string arg in args)
            {
                psi.ArgumentList.Add(arg);
            }

            psi.Environment.Remove("GNUPGHOME");
            if (home is not null)
            {
                psi.Environment["GNUPGHOME"] = home;
            }

            using Process process = Process.Start(psi)!;
            Task<string> error = process.StandardError.ReadToEndAsync();
            string output = process.StandardOutput.ReadToEnd();
            if (!process.WaitForExit(120_000))
            {
                process.Kill(true);
                throw new TimeoutException(file + " did not finish");
            }

            return (process.ExitCode, output + error.Result);
        }

        public void Dispose()
        {
            foreach (string home in _homes)
            {
                try
                {
                    Run("gpgconf", ["--kill", "all"], home);
                }
                catch (System.ComponentModel.Win32Exception)
                {
                    // no gpgconf: the agent ends with its folder
                }
            }

            Directory.Delete(Dir, true);
        }
    }
}
