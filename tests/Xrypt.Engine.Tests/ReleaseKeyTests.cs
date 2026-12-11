using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Xrypt.Engine.Provisioning;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Guards the release key in the repository (RELEASE.md, Signing the checksums): release-key/FINGERPRINT is
/// PENDING or a fingerprint, release-key/xrypt-releases.asc is then the one neutral public key it names, README.md,
/// SECURITY.md and RELEASE.md print what it says, no secret key is anywhere in the repository, and the release
/// workflow refuses a draft without the key and checks the signature after publishing. The checks take the root as an
/// argument, so <see cref="ReleaseSignatureScriptTests"/> runs them on a key that tools/set-release-key.sh installed.</summary>
public sealed class ReleaseKeyTests
{
    internal const string Placeholder = "No release key is published yet, so releases are not signed.";
    internal const string OpenMarker = "<!-- release-key:fingerprint -->";
    internal const string CloseMarker = "<!-- /release-key:fingerprint -->";
    internal static readonly string[] Documents = ["README.md", "SECURITY.md", "RELEASE.md"];

    internal static string Root()
    {
        for (string? dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            if (File.Exists(Path.Combine(dir, "Xrypt.sln")))
            {
                return dir;
            }
        }

        throw new InvalidOperationException("The repository root (Xrypt.sln) was not found above the test folder.");
    }

    [Fact]
    public void TheKeyStateIsPendingOrComplete() => AssertKeyState(Root());

    [Fact]
    public void TheKeyFileHoldsOneNeutralPublicKey() => AssertKeyFile(Root());

    [Fact]
    public void TheDocumentsCarryTheFingerprint() => AssertDocuments(Root());

    [Fact]
    public void NoPrivateKeyIsInTheRepository()
    {
        List<string> found = SecretKeyFiles(Root());
        Assert.True(found.Count == 0, "Remove these from the repository: " + string.Join(", ", found));
    }

    /// <summary>The scan finds a secret-key armor header in ASCII and in the UTF-16 a Windows PowerShell 5.1 redirect
    /// writes, and the key-ring names, while the folders it skips stay skipped.</summary>
    [Fact]
    public void TheSecretKeyScanFindsWhatItLooksFor()
    {
        string dir = Path.Combine(Path.GetTempPath(), "xrypt-scan-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "docs"));
            File.WriteAllText(Path.Combine(dir, "docs", "clean.md"), "BEGIN PGP PUBLIC KEY BLOCK is fine here\n");
            Assert.Empty(SecretKeyFiles(dir));

            File.WriteAllText(Path.Combine(dir, "docs", "backup.txt"), "header\n" + SecretHeader + "\n\nxyz\n");
            File.WriteAllText(Path.Combine(dir, "wide.asc"), SecretHeader + "\n", Encoding.Unicode);
            File.WriteAllText(Path.Combine(dir, "secring.gpg"), "x");
            File.WriteAllText(Path.Combine(dir, "Release.PGP"), "x");
            Directory.CreateDirectory(Path.Combine(dir, "gnupg", "private-keys-v1.d"));
            Directory.CreateDirectory(Path.Combine(dir, "obj"));
            File.WriteAllText(Path.Combine(dir, "obj", "skipped.txt"), SecretHeader);

            List<string> found = SecretKeyFiles(dir);
            Assert.Equal(
                ["Release.PGP", "docs/backup.txt", "gnupg/private-keys-v1.d", "secring.gpg", "wide.asc"],
                found.Select(f => f.Replace('\\', '/')).Order(StringComparer.Ordinal));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void TheReleaseWorkflowChecksTheKeyAndTheSignature()
    {
        string release = File.ReadAllText(Path.Combine(Root(), ".github", "workflows", "release.yml"))
            .Replace("\r\n", "\n", StringComparison.Ordinal);

        // The plan job refuses a draft while no key is published, in a step after the one that decides what the run does.
        string plan = Job(release, "plan");
        int decide = plan.IndexOf("        id: plan\n", StringComparison.Ordinal);
        int keyStep = plan.IndexOf("      - name: The release key is published", StringComparison.Ordinal);
        Assert.True(decide > 0 && keyStep > decide, "the plan job has no key step after the plan step");
        string step = plan[keyStep..];
        Assert.Equal("        if: steps.plan.outputs.publish == 'true'", step.Split('\n')[1]);
        Assert.Contains("fpr=$(cat release-key/FINGERPRINT", step, StringComparison.Ordinal);
        Assert.Contains("if ! [[ \"$fpr\" =~ ^[0-9A-F]{40}$ ]]; then", step, StringComparison.Ordinal);
        Assert.Contains("::error::No release key is published yet (release-key/FINGERPRINT says PENDING). Create the key, "
                        + "run tools/set-release-key.sh, commit release-key/ and the documents, then run again.", step, StringComparison.Ordinal);
        Assert.Contains("gpg --batch --with-colons --fixed-list-mode --show-keys \"$key\"", step, StringComparison.Ordinal);
        foreach (string rule in new[]
                 {
                     "$1 == \"sec\" || $1 == \"ssb\" { secret = 1 }", "else if (pubs != 1)", "$10 == \"Xrypt releases\"",
                     "($7 != \"\" && $7 + 0 <= now + 0)", "$1 == \"fpr\" && primary { primary = 0; if ($10 != fpr) other = 1 }",
                 })
        {
            Assert.Contains(rule, step, StringComparison.Ordinal);
        }

        // The notes print the fingerprint from the file, and the release still holds exactly the seven built files.
        string draft = Job(release, "release");
        Assert.Contains("fpr=$(cat release-key/FINGERPRINT)", draft, StringComparison.Ordinal);
        Assert.Contains("grouped=$(sed 's/..../& /g; s/ $//' <<<\"$fpr\")", draft, StringComparison.Ordinal);
        Assert.Contains("The binaries and the Windows installers are unsigned. \\`SHA256SUMS\\` is signed with the Xrypt release key: "
                        + "its detached signature is \\`SHA256SUMS.asc\\`, and the key's fingerprint is \\`$grouped\\`. Check the signature "
                        + "first, then your download against \\`SHA256SUMS\\` (README.md, Verify a download).", draft, StringComparison.Ordinal);
        Assert.DoesNotContain("so check them against", draft, StringComparison.Ordinal);
        Assert.Contains("does not hold exactly the seven expected files", draft, StringComparison.Ordinal);
        Assert.Contains("\"Xrypt-$TAG-browser-chrome.zip\" \"Xrypt-$TAG-browser-firefox.zip\" | sort)", draft, StringComparison.Ordinal);

        // After publishing, a read-only job checks the published signature.
        string signature = Job(release, "signature");
        Assert.Contains("\n    needs: plan\n", signature, StringComparison.Ordinal);
        Assert.Contains("\n    if: github.event_name == 'push' && needs.plan.outputs.build == 'false'\n", signature, StringComparison.Ordinal);
        Assert.Equal(["contents: read"], Permissions(signature));
        Assert.Contains("run: bash tools/verify-release-signature.sh --download \"$TAG\"", signature, StringComparison.Ordinal);
    }

    /// <summary>Asserts that release-key/ holds FINGERPRINT alone while it says PENDING, and FINGERPRINT with the key
    /// file once it names a key.</summary>
    internal static void AssertKeyState(string root)
    {
        string? fpr = ReadFingerprint(root);
        string[] names = Directory.EnumerateFileSystemEntries(Path.Combine(root, "release-key"))
            .Select(p => Path.GetFileName(p)).Order(StringComparer.Ordinal).ToArray();
        Assert.Equal(fpr is null ? ["FINGERPRINT"] : ["FINGERPRINT", "xrypt-releases.asc"], names);
    }

    /// <summary>Asserts that the key file is the one public key FINGERPRINT names: right armor checksum, one version 4
    /// primary key and no secret key, the one user ID "Xrypt releases" and no photo, a creation time not in the future,
    /// and a fingerprint computed from the packets, so the test works for any algorithm.</summary>
    internal static void AssertKeyFile(string root)
    {
        string? fpr = ReadFingerprint(root);
        string path = Path.Combine(root, "release-key", "xrypt-releases.asc");
        if (fpr is null)
        {
            Assert.False(File.Exists(path), "release-key/xrypt-releases.asc exists while FINGERPRINT says PENDING");
            return;
        }

        List<(int Tag, byte[] Body)> packets = Packets(Dearmor(File.ReadAllText(path)));
        Assert.NotEmpty(packets);
        Assert.Equal(6, packets[0].Tag); // a transferable public key starts with its primary key
        Assert.Single(packets, p => p.Tag == 6);
        Assert.DoesNotContain(packets, p => p.Tag is 5 or 7); // secret key, secret subkey
        Assert.DoesNotContain(packets, p => p.Tag == 17);     // a user attribute (photo)
        byte[] uid = Assert.Single(packets, p => p.Tag == 13).Body;
        Assert.Equal("Xrypt releases", Encoding.UTF8.GetString(uid));

        byte[] key = packets[0].Body;
        Assert.True(key.Length > 6 && key[0] == 4, "the primary key is not a version 4 key");
        long created = BinaryPrimitives.ReadUInt32BigEndian(key.AsSpan(1, 4));
        Assert.True(created <= DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeSeconds(), "the key's creation time is in the future");
        Assert.Equal(fpr, V4Fingerprint(key));
    }

    /// <summary>Asserts that README.md, SECURITY.md and RELEASE.md each hold one fingerprint block that says what
    /// FINGERPRINT says, and that README.md explains the check for the three platforms.</summary>
    internal static void AssertDocuments(string root)
    {
        string? fpr = ReadFingerprint(root);
        string expected = fpr is null ? Placeholder : "`" + Grouped(fpr) + "`";
        foreach (string doc in Documents)
        {
            string text = File.ReadAllText(Path.Combine(root, doc));
            string[] lines = text.Split('\n');
            int open = Array.IndexOf(lines, OpenMarker);
            Assert.True(open >= 0, $"{doc} has no fingerprint block");
            Assert.Equal(1, lines.Count(l => l == OpenMarker));
            Assert.Equal(1, lines.Count(l => l.Contains("release-key:fingerprint", StringComparison.Ordinal) && l != OpenMarker));
            Assert.True(open + 2 < lines.Length && lines[open + 2] == CloseMarker, $"{doc}: the block is not one line");
            Assert.Equal(expected, lines[open + 1]);
            Assert.Contains("SHA256SUMS.asc", text, StringComparison.Ordinal);
        }

        string readme = File.ReadAllText(Path.Combine(root, "README.md"));
        int start = readme.IndexOf("\n#### Verify a download\n", StringComparison.Ordinal);
        int end = readme.IndexOf("\n### 2. Get monero-wallet-rpc\n", StringComparison.Ordinal);
        Assert.True(start > 0 && end > start, "README.md has no Verify a download subsection at the end of 1. Get the release");
        string verify = readme[start..end];
        foreach (string heading in new[] { "**Windows (Gpg4win).**", "**Linux.**", "**macOS.**" })
        {
            Assert.Contains("\n" + heading, verify, StringComparison.Ordinal);
        }

        Assert.Contains("`Good signature from \"Xrypt releases\"`", verify, StringComparison.Ordinal);
        Assert.Contains("gpg --verify SHA256SUMS.asc SHA256SUMS", verify, StringComparison.Ordinal);
        Assert.DoesNotContain('\u2014', verify);
        Assert.Contains("\n**Where can Xrypt be downloaded?**\n", readme, StringComparison.Ordinal);
        Assert.Equal(2, Regex.Matches(readme, Regex.Escape("[Verify a download](#verify-a-download)")).Count); // 1. Get the release, the FAQ
    }

    /// <summary>Returns the fingerprint that release-key/FINGERPRINT names, or null when it says PENDING, and fails on
    /// anything else (one line, LF).</summary>
    internal static string? ReadFingerprint(string root)
    {
        string text = File.ReadAllText(Path.Combine(root, "release-key", "FINGERPRINT"));
        if (text == "PENDING\n")
        {
            return null;
        }

        Assert.Matches(@"\A[0-9A-F]{40}\n\z", text);
        return text[..40];
    }

    /// <summary>Prints a fingerprint in ten groups of four, the way the documents and the release notes print it.</summary>
    internal static string Grouped(string fingerprint) =>
        string.Join(' ', Enumerable.Range(0, fingerprint.Length / 4).Select(i => fingerprint.Substring(i * 4, 4)));

    // Declared before SecretHeader: static fields are set in the order they are written.
    private static readonly string[] SecretHeaderHalves = ["-----BEGIN PGP PRIV", "ATE KEY BLOCK-----"];

    /// <summary>The armor header of a secret key, joined at run time from two halves so that neither this file nor the
    /// built test assembly holds it (the compiler would fold a constant concatenation into one literal).</summary>
    private static readonly string SecretHeader = string.Concat(SecretHeaderHalves);

    /// <summary>Returns the files below <paramref name="root"/> (relative paths) that hold a secret-key armor header, in
    /// ASCII or UTF-16, or are named like a key ring or a key store. .git, bin, obj, out and node_modules are skipped,
    /// and so are files over 5 MB.</summary>
    internal static List<string> SecretKeyFiles(string root)
    {
        byte[][] headers =
        [
            Encoding.ASCII.GetBytes(SecretHeader), Encoding.Unicode.GetBytes(SecretHeader), Encoding.BigEndianUnicode.GetBytes(SecretHeader),
        ];
        var found = new List<string>();
        var pending = new Stack<string>();
        pending.Push(root);
        while (pending.Count > 0)
        {
            string dir = pending.Pop();
            foreach (string sub in Directory.EnumerateDirectories(dir))
            {
                string name = Path.GetFileName(sub);
                if (new DirectoryInfo(sub).Attributes.HasFlag(FileAttributes.ReparsePoint)
                    || name is ".git" or "bin" or "obj" or "out" or "node_modules")
                {
                    continue;
                }

                if (name.Equals("private-keys-v1.d", StringComparison.OrdinalIgnoreCase))
                {
                    found.Add(Path.GetRelativePath(root, sub));
                    continue;
                }

                pending.Push(sub);
            }

            foreach (string file in Directory.EnumerateFiles(dir))
            {
                string name = Path.GetFileName(file);
                string relative = Path.GetRelativePath(root, file);
                if (name.EndsWith(".gpg", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".pgp", StringComparison.OrdinalIgnoreCase)
                    || name.StartsWith("secring.", StringComparison.OrdinalIgnoreCase) || name.StartsWith("trustdb.", StringComparison.OrdinalIgnoreCase))
                {
                    found.Add(relative);
                    continue;
                }

                var info = new FileInfo(file);
                if (name == ".git" || info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.Length > 5 * 1024 * 1024)
                {
                    continue;
                }

                byte[] bytes = File.ReadAllBytes(file);
                if (headers.Any(h => bytes.AsSpan().IndexOf(h) >= 0))
                {
                    found.Add(relative);
                }
            }
        }

        return found;
    }

    /// <summary>Returns the text of the job <paramref name="name"/> of a workflow, up to the next job.</summary>
    private static string Job(string workflow, string name)
    {
        Match start = Regex.Match(workflow, "^  " + Regex.Escape(name) + @":\n", RegexOptions.Multiline);
        Assert.True(start.Success, "no job " + name);
        Match next = Regex.Match(workflow[(start.Index + start.Length)..], @"^  [\w-]+:\n", RegexOptions.Multiline);
        return next.Success ? workflow.Substring(start.Index, start.Length + next.Index) : workflow[start.Index..];
    }

    /// <summary>Returns the entries of a job's permissions block.</summary>
    private static List<string> Permissions(string job)
    {
        string[] lines = job.Split('\n');
        int at = Array.IndexOf(lines, "    permissions:");
        Assert.True(at > 0, "the job sets no permissions of its own");
        return lines.Skip(at + 1).TakeWhile(l => l.StartsWith("      ", StringComparison.Ordinal)).Select(l => l.Trim()).ToList();
    }

    /// <summary>Reads one ASCII-armored public key block, which must be the whole file apart from blank lines, and checks
    /// its CRC-24 when it carries one (RFC 9580 leaves it out by choice).</summary>
    private static byte[] Dearmor(string armored)
    {
        string[] lines = armored.Replace("\r\n", "\n", StringComparison.Ordinal).Trim('\n').Split('\n');
        Assert.Equal("-----BEGIN PGP PUBLIC KEY BLOCK-----", lines[0]);
        Assert.Equal("-----END PGP PUBLIC KEY BLOCK-----", lines[^1]);
        int i = 1;
        while (i < lines.Length - 1 && lines[i].Length > 0)
        {
            Assert.Matches(@"^[A-Za-z][A-Za-z-]*: ", lines[i]); // armor headers
            i++;
        }

        var body = new StringBuilder();
        string? checksum = null;
        for (i++; i < lines.Length - 1; i++)
        {
            if (lines[i].StartsWith('='))
            {
                Assert.Null(checksum);
                checksum = lines[i][1..];
            }
            else
            {
                Assert.Null(checksum); // nothing after the checksum but the end line
                body.Append(lines[i]);
            }
        }

        byte[] data = Convert.FromBase64String(body.ToString());
        if (checksum is not null)
        {
            byte[] expected = Convert.FromBase64String(checksum);
            int crc = OpenPgp.Crc24(data);
            Assert.Equal(new[] { (byte)(crc >> 16), (byte)(crc >> 8), (byte)crc }, expected);
        }

        return data;
    }

    /// <summary>Splits OpenPGP packets (RFC 4880 section 4.2, old and new headers). A partial or indeterminate length,
    /// which no key packet uses, fails.</summary>
    private static List<(int Tag, byte[] Body)> Packets(byte[] data)
    {
        var packets = new List<(int, byte[])>();
        int o = 0;
        while (o < data.Length)
        {
            byte head = data[o++];
            Assert.True((head & 0x80) != 0, "not an OpenPGP packet header");
            int tag;
            long length;
            if ((head & 0x40) != 0)
            {
                tag = head & 0x3F;
                int first = data[o++];
                if (first < 192)
                {
                    length = first;
                }
                else if (first < 224)
                {
                    length = ((first - 192) << 8) + data[o++] + 192;
                }
                else
                {
                    Assert.True(first == 255, "a partial body length in a key packet");
                    length = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(o, 4));
                    o += 4;
                }
            }
            else
            {
                tag = (head >> 2) & 0x0F;
                int type = head & 0x03;
                Assert.True(type != 3, "an indeterminate length in a key packet");
                int size = 1 << type;
                length = 0;
                for (int k = 0; k < size; k++)
                {
                    length = (length << 8) | data[o++];
                }
            }

            Assert.True(length <= data.Length - o, "a packet runs past the end of the key file");
            packets.Add((tag, data.AsSpan(o, (int)length).ToArray()));
            o += (int)length;
        }

        return packets;
    }

    /// <summary>Computes a version 4 fingerprint: SHA-1 over 0x99, the two-octet length and the key packet body
    /// (RFC 4880 section 12.2).</summary>
    private static string V4Fingerprint(byte[] keyPacketBody)
    {
        byte[] prefix = [0x99, (byte)(keyPacketBody.Length >> 8), (byte)keyPacketBody.Length];
#pragma warning disable CA5350 // SHA-1 is mandated by the OpenPGP v4 fingerprint format
        using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
#pragma warning restore CA5350
        sha1.AppendData(prefix);
        sha1.AppendData(keyPacketBody);
        return Convert.ToHexString(sha1.GetHashAndReset());
    }
}
