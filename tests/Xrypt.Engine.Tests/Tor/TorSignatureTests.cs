using System.Text;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Tests.Provisioning;
using Xunit;

namespace Xrypt.Engine.Tests.Tor;

/// <summary>
/// Covers detached signatures as Tor Project publishes them, using real data: the 15.0.24 checksum list and its
/// .asc must verify with the key the app pins, and nothing else may.
/// </summary>
public sealed class TorSignatureTests
{
    // A Windows checkout may convert the raw strings to CRLF line endings, while the published bytes use LF.
    private static byte[] RealSums => Encoding.UTF8.GetBytes(RealTorChecksums.Sums.Replace("\r\n", "\n", StringComparison.Ordinal));

    private static string RealSignature => RealTorChecksums.Signature.Replace("\r\n", "\n", StringComparison.Ordinal);

    // A day after the real signature was made and before the pinned subkey expires, so the checks below do not depend
    // on today's date. TorSigningSubkeyExpiresAfter20281128 is the one test about the expiry itself.
    private static readonly DateTimeOffset WhileTheKeyIsValid = new(2027, 3, 14, 12, 0, 0, TimeSpan.Zero);

    private static void AtAFixedDate(Action check)
    {
        try
        {
            OpenPgp.ClockForTesting.Value = WhileTheKeyIsValid;
            check();
        }
        finally
        {
            OpenPgp.ClockForTesting.Value = null;
        }
    }

    [Fact]
    public void TheBundledKeyIsThePinnedTorBrowserSigningSubkey()
    {
        PgpRsaKey key = Assert.Single(TorSigningKeys.Trusted);
        Assert.Equal(TorSigningKeys.TorBrowserSigningSubkey, key.Fingerprint);
        Assert.Equal("022DA248432D2A0E0F54E65E316C1FACD62D07D9", key.Fingerprint);
    }

    [Fact]
    public void TheRealChecksumListVerifiesWithThePinnedKey()
    {
        AtAFixedDate(() => OpenPgp.VerifyDetached(RealSums, RealSignature, TorSigningKeys.Trusted, "Tor Project's checksum list", TorSigningKeys.SignerName));

        TorBundleArchive bundle = TorReleaseList.Select(Encoding.UTF8.GetString(RealSums).Split('\n'), "windows-x86_64", RealTorChecksums.Version);
        Assert.Equal(RealTorChecksums.ExpectedWindowsSha256, bundle.Sha256);
        Assert.Equal("tor-expert-bundle-windows-x86_64-15.0.24.tar.gz", bundle.FileName);
    }

    [Fact]
    public void OneChangedChecksumBreaksTheSignature()
    {
        string tampered = Encoding.UTF8.GetString(RealSums).Replace(RealTorChecksums.ExpectedWindowsSha256, new string('0', 64), StringComparison.Ordinal);

        AtAFixedDate(() =>
        {
            var ex = Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(
                Encoding.UTF8.GetBytes(tampered), RealSignature, TorSigningKeys.Trusted, "Tor Project's checksum list", TorSigningKeys.SignerName));
            Assert.Contains("no valid signature by the Tor Browser Developers signing key", ex.Message);
        });
    }

    [Fact]
    public void MoneroReleaseKeyDoesNotVouchForTorDownloads()
    {
        AtAFixedDate(() => Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(
            RealSums, RealSignature, MoneroSigningKeys.Trusted, "Tor Project's checksum list", TorSigningKeys.SignerName)));
    }

    [Fact]
    public void ADetachedSignatureVerifiesOnlyWithATrustedKey()
    {
        using var trusted = new TestPgp();
        using var stranger = new TestPgp();
        byte[] data = Encoding.UTF8.GetBytes("abc  tor-expert-bundle-linux-x86_64-15.0.30.tar.gz\n");

        OpenPgp.VerifyDetached(data, trusted.DetachedSign(data), [trusted.Key], "List", "the test key");
        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(data, stranger.DetachedSign(data), [trusted.Key], "List", "the test key"));
    }

    [Fact]
    public void ATextSignatureIsNotAcceptedAsAFileSignature()
    {
        using var signer = new TestPgp();
        byte[] data = "payload"u8.ToArray();

        var ex = Assert.Throws<SignatureCheckException>(() =>
            OpenPgp.VerifyDetached(data, signer.DetachedSign(data, signatureType: 0x01), [signer.Key], "List", "the test key"));
        Assert.Contains("not a signature over a file", ex.Message);
    }

    [Fact]
    public void TextAfterTheSignatureIsRefused()
    {
        using var signer = new TestPgp();
        byte[] data = "payload"u8.ToArray();
        string signature = signer.DetachedSign(data) + "\nsha256  something-else.tar.gz\n";

        var ex = Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(data, signature, [signer.Key], "List", "the test key"));
        Assert.Contains("text after the signature", ex.Message);
    }

    [Fact]
    public void ACleartextMessageIsNotADetachedSignature()
    {
        using var signer = new TestPgp();
        string clear = signer.ClearSign(["payload"]);

        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached("payload"u8, clear, [signer.Key], "List", "the test key"));
    }

    [Fact]
    public void TorSigningSubkeyExpiresAfter20281128()
    {
        PgpRsaKey key = Assert.Single(TorSigningKeys.Trusted);
        Assert.NotNull(key.ExpiresUnix);

        try
        {
            OpenPgp.ClockForTesting.Value = WhileTheKeyIsValid;
            OpenPgp.VerifyDetached(RealSums, RealSignature, TorSigningKeys.Trusted, "Tor Project's checksum list", TorSigningKeys.SignerName);

            OpenPgp.ClockForTesting.Value = new DateTimeOffset(2028, 11, 29, 0, 0, 0, TimeSpan.Zero);
            Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(
                RealSums, RealSignature, TorSigningKeys.Trusted, "Tor Project's checksum list", TorSigningKeys.SignerName));
        }
        finally
        {
            OpenPgp.ClockForTesting.Value = null;
        }
    }

    [Fact]
    public void ExpiredMissingCreationAndFutureSignaturesAreRefused()
    {
        byte[] data = "payload"u8.ToArray();
        using var signer = new TestPgp();
        uint now = (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        string noCreated = signer.DetachedSign(data, includeCreationTime: false);
        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(data, noCreated, [signer.Key], "List", "the test key"));

        string expired = signer.DetachedSign(data, createdUnixOverride: now - 120, sigValiditySeconds: 60);
        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(data, expired, [signer.Key], "List", "the test key"));

        string future = signer.DetachedSign(data, createdUnixOverride: now + 172_800);
        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(data, future, [signer.Key], "List", "the test key"));

        using var newerKey = new TestPgp(createdUnix: now);
        string predatesKey = newerKey.DetachedSign(data, createdUnixOverride: now - 600);
        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(data, predatesKey, [newerKey.Key], "List", "the test key"));
    }

    /// <summary>Checks that a clock years off produces a message naming the clock date and the fix instead of "no valid
    /// signature" for the real pinned signature. A signature by an untrusted key still says nothing about the clock.</summary>
    [Fact]
    public void AClockFarOffSaysSoInsteadOfABadSignature()
    {
        try
        {
            OpenPgp.ClockForTesting.Value = new DateTimeOffset(2019, 3, 1, 0, 0, 0, TimeSpan.Zero);
            var behind = Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(
                RealSums, RealSignature, TorSigningKeys.Trusted, "Tor Project's checksum list", TorSigningKeys.SignerName));
            Assert.StartsWith("Your computer's clock says 2019-03-01, earlier than the download was signed", behind.Message);
            Assert.Contains("Set the computer's date and time", behind.Message);

            OpenPgp.ClockForTesting.Value = new DateTimeOffset(2031, 1, 1, 0, 0, 0, TimeSpan.Zero);
            var ahead = Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(
                RealSums, RealSignature, TorSigningKeys.Trusted, "Tor Project's checksum list", TorSigningKeys.SignerName));
            Assert.StartsWith("Your computer's clock says 2031-01-01, after the signing key expired (2028-", ahead.Message);
            Assert.Contains("update Xrypt", ahead.Message);

            using var stranger = new TestPgp();
            var untrusted = Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(
                RealSums, RealSignature, [stranger.Key], "Tor Project's checksum list", TorSigningKeys.SignerName));
            Assert.DoesNotContain("clock", untrusted.Message);
        }
        finally
        {
            OpenPgp.ClockForTesting.Value = null;
        }

        // A signature whose own expiry has passed by the clock gets the same message, naming the signature.
        byte[] data = "payload"u8.ToArray();
        using var signer = new TestPgp();
        uint signed = (uint)new DateTimeOffset(2026, 1, 10, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds();
        string expiring = signer.DetachedSign(data, createdUnixOverride: signed, sigValiditySeconds: 86_400);
        try
        {
            OpenPgp.ClockForTesting.Value = new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero);
            var expired = Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(data, expiring, [signer.Key], "List", "the test key"));
            Assert.Equal("Your computer's clock says 2026-03-01, after the signature expired (2026-01-11), so downloads cannot be checked. "
                         + "If the clock is wrong, set the computer's date and time and try again; if it is right, update Xrypt.", expired.Message);

            OpenPgp.ClockForTesting.Value = new DateTimeOffset(2026, 1, 10, 12, 0, 0, TimeSpan.Zero);
            OpenPgp.VerifyDetached(data, expiring, [signer.Key], "List", "the test key"); // accepted within its day
        }
        finally
        {
            OpenPgp.ClockForTesting.Value = null;
        }
    }

    /// <summary>Checks that a co-signature this app cannot read (a newer packet version, a hash it does not accept) is
    /// skipped beside a good signature by the pinned key, and refused when it stands alone.</summary>
    [Fact]
    public void AnUnreadableCoSignatureIsSkippedWhenATrustedOneVerifies()
    {
        byte[] data = "payload"u8.ToArray();
        using var signer = new TestPgp();
        byte[] good = Dearmor(signer.DetachedSign(data));
        byte[] version6 = [0xC2, 6, 6, 0x00, 1, 10, 0, 0];
        byte[] sha1 = [0xC2, 6, 4, 0x00, 1, 2, 0, 0];
        foreach (byte[] packets in new byte[][] { [.. good, .. version6], [.. version6, .. good], [.. sha1, .. good] })
        {
            OpenPgp.VerifyDetached(data, Armor(packets), [signer.Key], "List", "the test key");
        }

        foreach (byte[] alone in new[] { version6, sha1 })
        {
            var ex = Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(data, Armor(alone), [signer.Key], "List", "the test key"));
            Assert.Contains("could not be checked", ex.Message);
        }

        using var stranger = new TestPgp();
        Assert.Throws<SignatureCheckException>(() => OpenPgp.VerifyDetached(data, Armor([.. good, .. version6]), [stranger.Key], "List", "the test key"));
    }

    private static byte[] Dearmor(string armored)
    {
        var b64 = new StringBuilder();
        bool body = false;
        foreach (string line in armored.Split('\n'))
        {
            if (line.StartsWith("-----BEGIN", StringComparison.Ordinal))
            {
                continue;
            }

            if (!body)
            {
                body = line.Length == 0;
                continue;
            }

            if (line.StartsWith('=') || line.StartsWith("-----END", StringComparison.Ordinal))
            {
                break;
            }

            b64.Append(line);
        }

        return Convert.FromBase64String(b64.ToString());
    }

    private static string Armor(byte[] packets)
    {
        int crc = OpenPgp.Crc24(packets);
        string b64 = Convert.ToBase64String(packets);
        var sb = new StringBuilder("-----BEGIN PGP SIGNATURE-----\n\n");
        for (int i = 0; i < b64.Length; i += 64)
        {
            sb.Append(b64, i, Math.Min(64, b64.Length - i)).Append('\n');
        }

        sb.Append('=').Append(Convert.ToBase64String([(byte)(crc >> 16), (byte)(crc >> 8), (byte)crc])).Append('\n');
        sb.Append("-----END PGP SIGNATURE-----\n");
        return sb.ToString();
    }
}
