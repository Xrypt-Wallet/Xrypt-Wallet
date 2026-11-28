using Xrypt.Engine.Provisioning;
using Xunit;

namespace Xrypt.Engine.Tests.Provisioning;

/// <summary>
/// Covers the chain of trust behind the monero-wallet-rpc install button, which trusts a download only through
/// binaryFate's signature on Monero's hash list: the bundled key is the published one, a genuine list verifies,
/// and every kind of tampering is refused.
/// </summary>
public class SignedReleaseListTests
{
    [Fact]
    public void BundledKeyIsBinaryFatesPrimaryAndSigningSubkey()
    {
        IReadOnlyList<PgpRsaKey> keys = MoneroSigningKeys.Trusted;

        Assert.Equal(2, keys.Count);
        Assert.Contains(keys, k => k.Fingerprint == "81AC591FE9C4B65C5806AFC3F0AF4D462A0BDF92");
        Assert.Contains(keys, k => k.Fingerprint == "AD564CDA8F1665ACE78B5DFD2593838EABB1F655");
        Assert.All(keys, k => Assert.Equal(4096, k.ModulusBits));
    }

    [Fact]
    public void GenuineHashListVerifiesAndNamesEachPlatformsArchive()
    {
        IReadOnlyList<string> signed = OpenPgp.VerifyClearSigned(RealHashList.V0_18_5_1, MoneroSigningKeys.Trusted);

        Assert.Equal("# This GPG-signed message exists to confirm the SHA256 sums of Monero binaries.", signed[0]);
        Assert.Equal("# ~binaryFate", signed[^1]);

        MoneroCliArchive win = MoneroReleaseList.Select(signed, "win-x64");
        Assert.Equal("monero-win-x64-v0.18.5.1.zip", win.FileName);
        Assert.Equal("0.18.5.1", win.Version);
        Assert.Equal("cf2ae8273977697d9ef2031c7337b781e6e5936578f602444b2990a173a2437d", win.Sha256);

        Assert.Equal("22a7dda7b0cb699fdd6b7674c3b4a4465b337cc98a54983523b759e1e7cc9958",
            MoneroReleaseList.Select(signed, "linux-x64").Sha256);
        Assert.Equal("dba08921841e675384ce019fd7c93b59fe7b1e6edaa0a3cf0e3253e263f61864",
            MoneroReleaseList.Select(signed, "mac-armv8").Sha256);
        Assert.Equal("monero-linux-armv8-v0.18.5.1.tar.bz2", MoneroReleaseList.Select(signed, "linux-armv8").FileName);
    }

    [Fact]
    public void GuiAndSourceEntriesAreNotCommandLineBuilds()
    {
        IReadOnlyList<string> signed = OpenPgp.VerifyClearSigned(RealHashList.V0_18_5_1, MoneroSigningKeys.Trusted);
        IReadOnlyList<MoneroCliArchive> all = MoneroReleaseList.Parse(signed);

        Assert.Equal(12, all.Count); // the 12 CLI builds, with the source tarball, 6 GUI lines and comments ignored
        Assert.DoesNotContain(all, a => a.FileName.Contains("gui", StringComparison.Ordinal));
        Assert.DoesNotContain(all, a => a.FileName.Contains("source", StringComparison.Ordinal));
        Assert.All(all, a => Assert.Equal("0.18.5.1", a.Version));
    }

    [Fact]
    public void WindowsLineEndingsStillVerify()
    {
        string crlf = RealHashList.V0_18_5_1.Replace("\r\n", "\n").Replace("\n", "\r\n");
        Assert.NotEmpty(OpenPgp.VerifyClearSigned(crlf, MoneroSigningKeys.Trusted));
    }

    [Fact]
    public void TrailingWhitespaceIsNotPartOfTheSignedText()
    {
        // RFC 4880 section 7.1 strips trailing spaces and tabs before hashing, as gpg does. The source file
        // may be checked out with CRLF line endings on Windows, so the text is normalized first.
        string text = RealHashList.V0_18_5_1.Replace("\r\n", "\n");
        string padded = text.Replace("#\n## CLI", "#  \t\n## CLI");
        Assert.NotEqual(text, padded);
        Assert.NotEmpty(OpenPgp.VerifyClearSigned(padded, MoneroSigningKeys.Trusted));
    }

    public static TheoryData<string, string> Tampering => new()
    {
        // A swapped checksum, which is the attack the signature exists to stop.
        { "cf2ae8273977697d9ef2031c7337b781e6e5936578f602444b2990a173a2437d  monero-win-x64",
          "0000000000000000000000000000000000000000000000000000000000000000  monero-win-x64" },
        // A renamed archive with the original checksum.
        { "monero-win-x64-v0.18.5.1.zip", "monero-win-x64-v0.18.5.9.zip" },
        // A line added to the signed text.
        { "## CLI\n", "## CLI\n0123456789012345678901234567890123456789012345678901234567890123  monero-win-x64-v9.9.9.9.zip\n" },
        // A line removed from it.
        { "# ~binaryFate\n", "" },
        // A different hash declared than the signature uses.
        { "Hash: SHA256", "Hash: SHA512" },
        // A damaged signature, which the armor checksum catches.
        { "iQIzBAEBCAAdFiEEgaxZH+nEtlxYBq/D8K9NRioL35IFAmpefA4ACgkQ8K9NRioL", "iQIzBAEBCAAdFiEEgaxZH+nEtlxYBq/D8K9NRioL35IFAmpefA4ACgkQ8K9NRioM" },
        // Text after the signature, which it does not cover and a careless parser would read.
        { "-----END PGP SIGNATURE-----", "-----END PGP SIGNATURE-----\n0000000000000000000000000000000000000000000000000000000000000000  monero-win-x64-v0.18.5.1.zip" },
        // Text before the signed block.
        { "-----BEGIN PGP SIGNED MESSAGE-----", "0000000000000000000000000000000000000000000000000000000000000000  monero-win-x64-v0.18.5.1.zip\n-----BEGIN PGP SIGNED MESSAGE-----" },
        // An unknown armor header; only Hash: is defined for signed messages.
        { "Hash: SHA256\n", "Hash: SHA256\nComment: trust me\n" },
        // The signature removed.
        { "-----BEGIN PGP SIGNATURE-----", "-----BEGIN PGP SIGNATURE----- (removed)" },
    };

    [Theory]
    [MemberData(nameof(Tampering))]
    public void TamperedHashListIsRefused(string original, string replacement)
    {
        string text = RealHashList.V0_18_5_1.Replace("\r\n", "\n");
        Assert.Contains(original, text);
        string tampered = text.Replace(original, replacement);

        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyClearSigned(tampered, MoneroSigningKeys.Trusted));
    }

    [Fact]
    public void GenuineListIsRefusedWhenItsSignerIsNotTrusted()
    {
        using var stranger = new TestPgp();
        Assert.Throws<SignatureCheckException>(
            () => OpenPgp.VerifyClearSigned(RealHashList.V0_18_5_1, [stranger.Key]));
    }

    [Fact]
    public void AValidSignatureByAnyOtherKeyIsRefused()
    {
        // An attacker can make a valid signature with their own key, and it must not count.
        using var attacker = new TestPgp();
        string forged = attacker.ClearSign(["0000000000000000000000000000000000000000000000000000000000000000  monero-win-x64-v0.18.5.1.zip"]);

        Assert.NotEmpty(OpenPgp.VerifyClearSigned(forged, [attacker.Key])); // valid on its own terms
        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyClearSigned(forged, MoneroSigningKeys.Trusted)); // but not made by binaryFate
    }

    [Fact]
    public void SignatureWithoutAnIssuerIsCheckedAgainstEveryTrustedKey()
    {
        using var signer = new TestPgp();
        using var other = new TestPgp();
        string signed = signer.ClearSign(["hello"], includeIssuer: false);

        Assert.Equal(new[] { "hello" }, OpenPgp.VerifyClearSigned(signed, [other.Key, signer.Key]));
        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyClearSigned(signed, [other.Key]));
    }

    [Fact]
    public void DashEscapedLinesComeBackUnescaped()
    {
        using var signer = new TestPgp();
        string signed = signer.ClearSign(["-----BEGIN PGP SIGNATURE-----", "- not a list item", "plain"]);

        Assert.Contains("- -----BEGIN PGP SIGNATURE-----", signed);
        Assert.Equal(new[] { "-----BEGIN PGP SIGNATURE-----", "- not a list item", "plain" },
            OpenPgp.VerifyClearSigned(signed, [signer.Key]));
    }

    [Fact]
    public void WeakHashHeaderIsRefusedEvenIfItMatches()
    {
        using var signer = new TestPgp();
        // The signer always uses SHA-256, and a list that declares only SHA1 is refused outright.
        string signed = signer.ClearSign(["x"], hashHeader: "SHA1");
        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyClearSigned(signed, [signer.Key]));
    }

    [Theory]
    [InlineData("")]
    [InlineData("hello")]
    [InlineData("-----BEGIN PGP SIGNED MESSAGE-----")]
    [InlineData("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\ntext\n-----BEGIN PGP SIGNATURE-----\n\n!!!!\n-----END PGP SIGNATURE-----")]
    [InlineData("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\ntext\n-----BEGIN PGP SIGNATURE-----\n\nAAAA\n")]
    [InlineData("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n-not escaped\n-----BEGIN PGP SIGNATURE-----\n\nwsBcBAEBCAAQBQJm\n-----END PGP SIGNATURE-----")]
    public void MalformedInputIsRefusedNotCrashedOn(string input) =>
        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyClearSigned(input, MoneroSigningKeys.Trusted));

    [Fact]
    public void CleartextSignaturesWithoutCreationTimeOrPastExpiryAreRefused()
    {
        using var signer = new TestPgp();
        uint now = (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        string missingTime = signer.ClearSign(["hello"], includeCreationTime: false);
        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyClearSigned(missingTime, [signer.Key]));

        string expired = signer.ClearSign(["hello"], createdUnixOverride: now - 120, sigValiditySeconds: 60);
        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyClearSigned(expired, [signer.Key]));
    }

    [Theory]
    [InlineData("Windows", "X64", "win-x64")]
    [InlineData("Windows", "Arm64", "win-x64")]
    [InlineData("Linux", "X64", "linux-x64")]
    [InlineData("Linux", "Arm64", "linux-armv8")]
    [InlineData("OSX", "Arm64", "mac-armv8")]
    [InlineData("OSX", "X64", "mac-x64")]
    [InlineData("OSX", "Arm", null)]
    public void EachSystemMapsToMonerosPlatformName(string os, string arch, string? expected)
    {
        var platform = System.Runtime.InteropServices.OSPlatform.Create(os.ToUpperInvariant());
        var architecture = Enum.Parse<System.Runtime.InteropServices.Architecture>(arch);
        Assert.Equal(expected, MoneroReleaseList.PlatformName(platform, architecture));
    }

    [Fact]
    public void WindowsBuildsShipAnExe()
    {
        Assert.Equal("monero-wallet-rpc.exe", MoneroReleaseList.WalletRpcFileName("win-x64"));
        Assert.Equal("monero-wallet-rpc", MoneroReleaseList.WalletRpcFileName("linux-x64"));
        Assert.Equal("monero-wallet-rpc", MoneroReleaseList.WalletRpcFileName("mac-armv8"));
    }
}
