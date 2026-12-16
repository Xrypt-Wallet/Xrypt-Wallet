using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Xrypt.Engine.Provisioning;

/// <summary>Reports that a download could not be proven authentic. The message is safe to display.</summary>
public sealed class SignatureCheckException(string message) : Exception(message);

/// <summary>
/// Holds an RSA public key from an OpenPGP key block (a primary key or a subkey), identified by its
/// version-4 fingerprint.
/// </summary>
public sealed class PgpRsaKey
{
    private readonly byte[] _fingerprint;
    private readonly byte[] _modulus;
    private readonly byte[] _exponent;

    internal PgpRsaKey(byte[] fingerprint, byte[] modulus, byte[] exponent, uint createdUnix = 0)
    {
        _fingerprint = fingerprint;
        _modulus = modulus;
        _exponent = exponent;
        CreatedUnix = createdUnix;
    }

    /// <summary>Gets the v4 fingerprint as 40 uppercase hex digits without spaces.</summary>
    public string Fingerprint => Convert.ToHexString(_fingerprint);

    internal ReadOnlySpan<byte> FingerprintBytes => _fingerprint;

    /// <summary>Gets the low 64 bits of the fingerprint, which is what an "issuer" subpacket names.</summary>
    internal ReadOnlySpan<byte> KeyId => _fingerprint.AsSpan(_fingerprint.Length - 8);

    internal int ModulusBits => (_modulus.Length * 8) - BitOperations.LeadingZeroCount((uint)_modulus[0]) + 24;

    internal uint CreatedUnix { get; }

    internal ulong? ExpiresUnix { get; set; }

    internal bool Revoked { get; set; }

    /// <summary>Verifies an RSASSA-PKCS1-v1_5 signature over <paramref name="digest"/> as OpenPGP applies it (RFC 4880 section 5.2.2).</summary>
    internal bool Verify(ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature, HashAlgorithmName hash)
    {
        // An MPI omits leading zero bytes, while PKCS#1 expects the signature at exactly the modulus length.
        int size = _modulus.Length;
        if (signature.Length > size)
        {
            return false;
        }

        byte[] padded = new byte[size];
        signature.CopyTo(padded.AsSpan(size - signature.Length));

        using RSA rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters { Modulus = _modulus, Exponent = _exponent });
        return rsa.VerifyHash(digest, padded, hash, RSASignaturePadding.Pkcs1);
    }
}

/// <summary>
/// Implements the small part of OpenPGP (RFC 4880) needed to check a release hash list as
/// <c>gpg --verify</c> would. It reads RSA public keys from an armored key block and verifies either a
/// cleartext-signed message ("-----BEGIN PGP SIGNED MESSAGE-----", as in Monero's hashes.txt) or a
/// detached signature over a file (an ".asc" beside it, as for Tor Project's checksum lists).
///
/// The scope is narrow on purpose and strict wherever possible: version-4 RSA keys and signatures, SHA-256
/// or SHA-512, and only the one signature type each format uses (canonical text for cleartext, binary for
/// detached). Anything else, such as another algorithm, a weak hash, an unknown critical feature or text
/// outside the signed block, is refused. A failure therefore always means "not proven" and never "accepted
/// on a lenient guess". Everything returned or accepted is exactly what the signature covers, and callers
/// parse nothing else.
/// </summary>
internal static class OpenPgp
{
    private const int TagSignature = 2;
    private const int TagPublicKey = 6;
    private const int TagUserId = 13;
    private const int TagPublicSubkey = 14;

    private const byte AlgoRsa = 1;
    private const byte AlgoRsaSignOnly = 3;
    private const byte SigTypeBinary = 0x00;
    private const byte SigTypeCanonicalText = 0x01;
    private const byte SigTypeCertGeneric = 0x10;
    private const byte SigTypeCertPositive = 0x13;
    private const byte SigTypeSubkeyBinding = 0x18;
    private const byte SigTypeDirectKey = 0x1F;
    private const byte SigTypeKeyRevocation = 0x20;
    private const byte SigTypeSubkeyRevocation = 0x28;

    private const ulong FutureCreationToleranceSeconds = 86_400;

    /// <summary>Overrides, in tests, the clock used for signature and key expiration checks.</summary>
    internal static readonly AsyncLocal<DateTimeOffset?> ClockForTesting = new();

    private static ulong NowUnix() =>
        (ulong)Math.Max(0L, (ClockForTesting.Value ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds());

    /// <summary>Signals a format problem found while parsing. The public entry points convert it into a
    /// <see cref="SignatureCheckException"/> that names what was being checked.</summary>
    private sealed class FormatProblem(string why) : Exception(why);

    private sealed class ParsedSubpackets
    {
        public byte[]? IssuerFingerprint;
        public byte[]? IssuerKeyId;
        public uint? HashedCreationTime;
        public uint? SigValiditySeconds;
        public uint? KeyValiditySeconds;
    }

    /// <summary>Returns every v4 RSA key (primary and subkeys) in an ASCII-armored public key block, with the
    /// self-signed expirations and revocations of keys and subkeys applied.</summary>
    public static IReadOnlyList<PgpRsaKey> ReadRsaKeys(string armoredKeyBlock)
    {
        try
        {
            return ReadRsaKeysCore(armoredKeyBlock);
        }
        catch (FormatProblem p)
        {
            throw new SignatureCheckException($"The signing key could not be read: {p.Message}.");
        }
    }

    private static List<PgpRsaKey> ReadRsaKeysCore(string armoredKeyBlock)
    {
        ArgumentNullException.ThrowIfNull(armoredKeyBlock);
        string[] lines = SplitLines(armoredKeyBlock);
        int i = SkipBlank(lines, 0);
        byte[] data = DecodeArmor(lines, ref i, "PUBLIC KEY BLOCK");

        var keys = new List<PgpRsaKey>();
        PgpRsaKey? primary = null;
        byte[]? primaryBody = null;
        uint primaryBindingTime = 0;
        byte[]? currentUserId = null;
        PgpRsaKey? currentSubkey = null;
        byte[]? currentSubkeyBody = null;
        uint subkeyBindingTime = 0;
        var blockKeys = new List<PgpRsaKey>();

        void FlushBlock()
        {
            if (primary is not null && !primary.Revoked)
            {
                foreach (PgpRsaKey k in blockKeys)
                {
                    if (k.Revoked)
                    {
                        continue;
                    }

                    if (primary.ExpiresUnix is ulong pExp && (k.ExpiresUnix is null || pExp < k.ExpiresUnix.Value))
                    {
                        k.ExpiresUnix = pExp;
                    }

                    keys.Add(k);
                }
            }

            primary = null;
            primaryBody = null;
            primaryBindingTime = 0;
            currentUserId = null;
            currentSubkey = null;
            currentSubkeyBody = null;
            subkeyBindingTime = 0;
            blockKeys.Clear();
        }

        foreach ((int tag, byte[] body) in ReadPackets(data))
        {
            switch (tag)
            {
                case TagPublicKey:
                    FlushBlock();
                    primary = ReadRsaKey(body);
                    if (primary is not null)
                    {
                        primaryBody = body;
                        blockKeys.Add(primary);
                    }

                    break;
                case TagUserId:
                    currentUserId = body;
                    break;
                case TagPublicSubkey:
                    currentSubkey = ReadRsaKey(body);
                    currentSubkeyBody = currentSubkey is not null ? body : null;
                    subkeyBindingTime = 0;
                    if (currentSubkey is not null)
                    {
                        blockKeys.Add(currentSubkey);
                    }

                    break;
                case TagSignature:
                    if (primary is not null && primaryBody is not null)
                    {
                        ApplySelfSignature(
                            body,
                            primary,
                            primaryBody,
                            currentUserId,
                            currentSubkey,
                            currentSubkeyBody,
                            ref primaryBindingTime,
                            ref subkeyBindingTime);
                    }

                    break;
            }
        }

        FlushBlock();
        return keys;
    }

    /// <summary>
    /// Verifies a cleartext-signed message against <paramref name="trustedKeys"/> and returns the signed lines
    /// with dash-escaping removed and trailing whitespace stripped, which is exactly what was signed.
    /// </summary>
    /// <exception cref="SignatureCheckException">The message is malformed, or no signature in it
    /// verifies with a trusted key.</exception>
    public static IReadOnlyList<string> VerifyClearSigned(string message, IReadOnlyList<PgpRsaKey> trustedKeys) =>
        VerifyClearSigned(message, trustedKeys, out _);

    /// <inheritdoc cref="VerifyClearSigned(string, IReadOnlyList{PgpRsaKey})"/>
    /// <param name="message">The cleartext-signed message.</param>
    /// <param name="trustedKeys">The keys a signature must come from.</param>
    /// <param name="signedAt">The hashed creation time of the newest signature that verified.</param>
    public static IReadOnlyList<string> VerifyClearSigned(string message, IReadOnlyList<PgpRsaKey> trustedKeys, out DateTimeOffset signedAt)
    {
        try
        {
            List<string> text = VerifyClearSignedCore(message, trustedKeys, out uint signedUnix);
            signedAt = DateTimeOffset.FromUnixTimeSeconds(signedUnix);
            return text;
        }
        catch (FormatProblem p)
        {
            throw new SignatureCheckException($"The signed release list could not be checked: {p.Message}.");
        }
    }

    /// <summary>
    /// Verifies a detached signature (<paramref name="armoredSignature"/>, the content of an ".asc" file) over
    /// the exact bytes of <paramref name="data"/> against <paramref name="trustedKeys"/>.
    /// </summary>
    /// <param name="subject">The item being checked, as named in messages ("Tor Project's checksum list").</param>
    /// <param name="signerName">The required signer, as named in messages ("the Tor Browser signing key").</param>
    /// <exception cref="SignatureCheckException">The signature is malformed, or none of its
    /// signatures verifies with a trusted key.</exception>
    public static void VerifyDetached(ReadOnlySpan<byte> data, string armoredSignature, IReadOnlyList<PgpRsaKey> trustedKeys,
        string subject, string signerName) =>
        VerifyDetached(data, armoredSignature, trustedKeys, subject, signerName, out _);

    /// <inheritdoc cref="VerifyDetached(ReadOnlySpan{byte}, string, IReadOnlyList{PgpRsaKey}, string, string)"/>
    /// <param name="data">The signed bytes.</param>
    /// <param name="armoredSignature">The content of the ".asc" file.</param>
    /// <param name="trustedKeys">The keys a signature must come from.</param>
    /// <param name="subject">The item being checked, as named in messages.</param>
    /// <param name="signerName">The required signer, as named in messages.</param>
    /// <param name="signedAt">The hashed creation time of the newest signature that verified.</param>
    public static void VerifyDetached(ReadOnlySpan<byte> data, string armoredSignature, IReadOnlyList<PgpRsaKey> trustedKeys,
        string subject, string signerName, out DateTimeOffset signedAt)
    {
        ArgumentNullException.ThrowIfNull(armoredSignature);
        ArgumentNullException.ThrowIfNull(trustedKeys);

        bool verified = false;
        uint signedUnix = 0;
        try
        {
            string[] lines = SplitLines(armoredSignature);
            int i = SkipBlank(lines, 0);
            byte[] signatureData = DecodeArmor(lines, ref i, "SIGNATURE");
            if (SkipBlank(lines, i) != lines.Length)
            {
                throw Fail("there is text after the signature");
            }

            var check = new SignatureSearch();
            foreach ((int tag, byte[] body) in ReadPackets(signatureData))
            {
                if (tag != TagSignature)
                {
                    throw Fail("the signature block holds something other than a signature");
                }

                try
                {
                    check.Verified |= VerifySignaturePacket(body, data, SigTypeBinary, declaredHashes: null, trustedKeys, check);
                }
                catch (FormatProblem problem)
                {
                    check.Note(problem);
                }
            }

            verified = check.Verified;
            signedUnix = check.SignedUnix;
            check.ThrowUnlessVerified();
        }
        catch (FormatProblem p)
        {
            throw new SignatureCheckException($"{subject} could not be checked: {p.Message}.");
        }

        if (!verified)
        {
            throw new SignatureCheckException($"{subject} has no valid signature by {signerName}.");
        }

        signedAt = DateTimeOffset.FromUnixTimeSeconds(signedUnix);
    }

    /// <summary>
    /// Collects the outcome of the signature packets in one block. One packet that verifies with a trusted key
    /// is enough, so a co-signature in a format this app does not read (a newer packet version, another hash)
    /// is skipped rather than failing the whole check. When none verifies, the result is the clock message if a
    /// trusted signature failed only on the computer's clock, and otherwise the first format problem.
    /// </summary>
    private sealed class SignatureSearch
    {
        private FormatProblem? _problem;

        public bool Verified { get; set; }

        /// <summary>Gets or sets the hashed creation time (Unix seconds) of the newest signature that verified, or 0.</summary>
        public uint SignedUnix { get; set; }

        /// <summary>Gets or sets the message used when a trusted signature verified but the clock placed it outside its validity.</summary>
        public string? ClockMessage { get; set; }

        /// <summary>Records a packet that could not be read as a signature this app checks.</summary>
        public void Note(FormatProblem problem) => _problem ??= problem;

        public void ThrowUnlessVerified()
        {
            if (Verified)
            {
                return;
            }

            if (ClockMessage is not null)
            {
                throw new SignatureCheckException(ClockMessage);
            }

            if (_problem is not null)
            {
                throw _problem;
            }
        }
    }

    private static string Day(ulong unix) =>
        DateTimeOffset.FromUnixTimeSeconds((long)Math.Min(unix, 253_402_300_799UL)).UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);

    private static string ClockBehind(ulong now, ulong signed) =>
        $"Your computer's clock says {Day(now)}, earlier than the download was signed ({Day(signed)}), so downloads cannot be checked. "
        + "Set the computer's date and time, then try again.";

    private static string ClockPast(ulong now, string what, ulong expired) =>
        $"Your computer's clock says {Day(now)}, after {what} expired ({Day(expired)}), so downloads cannot be checked. "
        + "If the clock is wrong, set the computer's date and time and try again; if it is right, update Xrypt.";

    private static List<string> VerifyClearSignedCore(string message, IReadOnlyList<PgpRsaKey> trustedKeys, out uint signedUnix)
    {
        signedUnix = 0;
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(trustedKeys);

        string[] lines = SplitLines(message);
        int i = SkipBlank(lines, 0);
        Expect(lines, i++, "-----BEGIN PGP SIGNED MESSAGE-----");

        // Armor headers follow; "Hash:" is the only one RFC 4880 section 7 defines for a signed message.
        var declaredHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (; i < lines.Length && lines[i].Length > 0; i++)
        {
            const string HashHeader = "Hash: ";
            if (!lines[i].StartsWith(HashHeader, StringComparison.Ordinal))
            {
                throw Fail("it has an unexpected header");
            }

            foreach (string name in lines[i][HashHeader.Length..].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                declaredHashes.Add(name);
            }
        }

        if (i >= lines.Length)
        {
            throw Fail("it has no signed text");
        }

        i++; // the blank line that ends the headers

        // The signed text is dash-unescaped (RFC 4880 section 7.1). Trailing spaces and tabs are not
        // part of what is signed.
        var text = new List<string>();
        for (; ; i++)
        {
            if (i >= lines.Length)
            {
                throw Fail("the signature is missing");
            }

            string line = lines[i];
            if (line == "-----BEGIN PGP SIGNATURE-----")
            {
                break;
            }

            if (line.StartsWith("- ", StringComparison.Ordinal))
            {
                line = line[2..];
            }
            else if (line.StartsWith('-'))
            {
                throw Fail("the signed text is malformed");
            }

            text.Add(line.TrimEnd(' ', '\t'));
        }

        byte[] signatureData = DecodeArmor(lines, ref i, "SIGNATURE");
        if (SkipBlank(lines, i) != lines.Length)
        {
            // The signature does not cover trailing text, and a caller reading the whole file could be misled
            // by it, so the message is refused rather than trimmed.
            throw Fail("there is text after the signature");
        }

        // Canonical text joins the lines with CRLF and has no line ending after the last line.
        byte[] canonical = Encoding.UTF8.GetBytes(string.Join("\r\n", text));

        var check = new SignatureSearch();
        foreach ((int tag, byte[] body) in ReadPackets(signatureData))
        {
            if (tag != TagSignature)
            {
                throw Fail("the signature block holds something other than a signature");
            }

            try
            {
                check.Verified |= VerifySignaturePacket(body, canonical, SigTypeCanonicalText, declaredHashes, trustedKeys, check);
            }
            catch (FormatProblem problem)
            {
                check.Note(problem);
            }
        }

        check.ThrowUnlessVerified();
        if (!check.Verified)
        {
            throw new SignatureCheckException(
                "The release list's signature is not valid, or was not made by Monero's release signing key.");
        }

        signedUnix = check.SignedUnix;
        return text;
    }

    /// <summary>Returns true when this v4 signature packet is a valid signature of type
    /// <paramref name="expectedSigType"/> over <paramref name="signedData"/> by one of <paramref name="trustedKeys"/>.
    /// <paramref name="declaredHashes"/> holds the cleartext "Hash:" header, and is null for a detached
    /// signature, which has no such header.</summary>
    private static bool VerifySignaturePacket(
        byte[] p, ReadOnlySpan<byte> signedData, byte expectedSigType, HashSet<string>? declaredHashes, IReadOnlyList<PgpRsaKey> trustedKeys,
        SignatureSearch search)
    {
        if (p.Length < 6 || p[0] != 4)
        {
            throw Fail("its signature format is not supported");
        }

        byte sigType = p[1];
        byte pubAlgo = p[2];
        byte hashAlgo = p[3];
        if (sigType != expectedSigType)
        {
            throw Fail(expectedSigType == SigTypeCanonicalText ? "it is not a signature over text" : "it is not a signature over a file");
        }

        (HashAlgorithmName hash, string hashName) = hashAlgo switch
        {
            8 => (HashAlgorithmName.SHA256, "SHA256"),
            10 => (HashAlgorithmName.SHA512, "SHA512"),
            _ => throw Fail("it uses a hash algorithm this app does not accept"),
        };

        if (declaredHashes is not null && !declaredHashes.Contains(hashName))
        {
            throw Fail("its Hash header does not match the signature");
        }

        if (pubAlgo is not (AlgoRsa or AlgoRsaSignOnly))
        {
            return false; // a non-RSA signature cannot come from any trusted key
        }

        int hashedLength = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(4));
        int o = 6;
        if (hashedLength > p.Length - o - 2)
        {
            throw Fail("its signature is truncated");
        }

        ReadOnlySpan<byte> hashedArea = p.AsSpan(o, hashedLength);
        o += hashedLength;
        int unhashedLength = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(o));
        o += 2;
        if (unhashedLength > p.Length - o - 2)
        {
            throw Fail("its signature is truncated");
        }

        ReadOnlySpan<byte> unhashedArea = p.AsSpan(o, unhashedLength);
        o += unhashedLength;
        byte left0 = p[o];
        byte left1 = p[o + 1];
        o += 2;
        byte[] signature = ReadMpi(p, ref o);
        if (o != p.Length)
        {
            throw Fail("its signature has unexpected trailing data");
        }

        // The issuer subpackets select which trusted key to try. The unhashed area is not covered by the
        // signature, which is acceptable because the RSA check below must still pass.
        var subpackets = new ParsedSubpackets();
        ReadSubpackets(hashedArea, hashed: true, allowKeySubpackets: false, subpackets);
        ReadSubpackets(unhashedArea, hashed: false, allowKeySubpackets: false, subpackets);

        if (subpackets.HashedCreationTime is not uint sigCreated || sigCreated == 0)
        {
            throw Fail("its signature has no creation time");
        }

        ulong nowUnix = NowUnix();

        // Digest = H(text || version..hashed subpackets || 0x04 0xFF || that length), per RFC 4880 section 5.2.4.
        using var h = IncrementalHash.CreateHash(hash);
        h.AppendData(signedData);
        h.AppendData(p, 0, 6 + hashedLength);
        Span<byte> trailer = stackalloc byte[6];
        trailer[0] = 4;
        trailer[1] = 0xFF;
        BinaryPrimitives.WriteUInt32BigEndian(trailer[2..], (uint)(6 + hashedLength));
        h.AppendData(trailer);
        byte[] digest = h.GetHashAndReset();

        if (digest[0] != left0 || digest[1] != left1)
        {
            return false; // the text differs from what was signed
        }

        foreach (PgpRsaKey key in trustedKeys)
        {
            if (key.Revoked || (key.CreatedUnix != 0 && sigCreated < key.CreatedUnix))
            {
                continue;
            }

            if (subpackets.IssuerFingerprint is not null ? !key.FingerprintBytes.SequenceEqual(subpackets.IssuerFingerprint)
                : subpackets.IssuerKeyId is not null && !key.KeyId.SequenceEqual(subpackets.IssuerKeyId))
            {
                continue;
            }

            if (!key.Verify(digest, signature, hash))
            {
                continue;
            }

            // A trusted key made this signature, so only the computer's clock can still refuse it. In that case the
            // user hears about the clock rather than "no valid signature", since a clock years off is the usual cause.
            if ((ulong)sigCreated > nowUnix + FutureCreationToleranceSeconds)
            {
                search.ClockMessage ??= ClockBehind(nowUnix, sigCreated);
                continue;
            }

            if (subpackets.SigValiditySeconds is > 0 && nowUnix >= (ulong)sigCreated + subpackets.SigValiditySeconds.Value)
            {
                search.ClockMessage ??= ClockPast(nowUnix, "the signature", (ulong)sigCreated + subpackets.SigValiditySeconds.Value);
                continue;
            }

            if (key.ExpiresUnix is ulong keyExpires && nowUnix >= keyExpires)
            {
                search.ClockMessage ??= ClockPast(nowUnix, "the signing key", keyExpires);
                continue;
            }

            search.SignedUnix = Math.Max(search.SignedUnix, sigCreated);
            return true;
        }

        return false;
    }

    private static void ApplySelfSignature(
        byte[] p,
        PgpRsaKey primary,
        byte[] primaryBody,
        byte[]? currentUserId,
        PgpRsaKey? currentSubkey,
        byte[]? currentSubkeyBody,
        ref uint primaryBindingTime,
        ref uint subkeyBindingTime)
    {
        if (p.Length < 6 || p[0] != 4)
        {
            return;
        }

        byte sigType = p[1];
        byte pubAlgo = p[2];
        byte hashAlgo = p[3];
        if (pubAlgo is not (AlgoRsa or AlgoRsaSignOnly))
        {
            return;
        }

        HashAlgorithmName? maybeHash = hashAlgo switch
        {
            8 => HashAlgorithmName.SHA256,
            9 => HashAlgorithmName.SHA384,
            10 => HashAlgorithmName.SHA512,
            _ => null,
        };
        if (maybeHash is not HashAlgorithmName hash)
        {
            return;
        }

        int hashedLength = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(4));
        int o = 6;
        if (hashedLength > p.Length - o - 2)
        {
            throw Fail("its signature is truncated");
        }

        ReadOnlySpan<byte> hashedArea = p.AsSpan(o, hashedLength);
        o += hashedLength;
        int unhashedLength = BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(o));
        o += 2;
        if (unhashedLength > p.Length - o - 2)
        {
            throw Fail("its signature is truncated");
        }

        ReadOnlySpan<byte> unhashedArea = p.AsSpan(o, unhashedLength);
        o += unhashedLength;
        byte left0 = p[o];
        byte left1 = p[o + 1];
        o += 2;
        byte[] signature = ReadMpi(p, ref o);
        if (o != p.Length)
        {
            throw Fail("its signature has unexpected trailing data");
        }

        var subpackets = new ParsedSubpackets();
        ReadSubpackets(hashedArea, hashed: true, allowKeySubpackets: true, subpackets);
        ReadSubpackets(unhashedArea, hashed: false, allowKeySubpackets: true, subpackets);
        if (subpackets.IssuerFingerprint is not null ? !primary.FingerprintBytes.SequenceEqual(subpackets.IssuerFingerprint)
            : subpackets.IssuerKeyId is not null && !primary.KeyId.SequenceEqual(subpackets.IssuerKeyId))
        {
            return; // a third-party signature
        }

        if (subpackets.HashedCreationTime is not uint sigCreated || sigCreated == 0)
        {
            return;
        }

        using var h = IncrementalHash.CreateHash(hash);
        AppendKeyDigestInput(h, primaryBody);
        if (sigType is >= SigTypeCertGeneric and <= SigTypeCertPositive)
        {
            if (currentUserId is null)
            {
                return;
            }

            Span<byte> uidHead = stackalloc byte[5];
            uidHead[0] = 0xB4;
            BinaryPrimitives.WriteUInt32BigEndian(uidHead[1..], (uint)currentUserId.Length);
            h.AppendData(uidHead);
            h.AppendData(currentUserId);
        }
        else if (sigType is SigTypeSubkeyBinding or SigTypeSubkeyRevocation)
        {
            if (currentSubkey is null || currentSubkeyBody is null)
            {
                return;
            }

            AppendKeyDigestInput(h, currentSubkeyBody);
        }
        else if (sigType is not (SigTypeDirectKey or SigTypeKeyRevocation))
        {
            return;
        }

        h.AppendData(p, 0, 6 + hashedLength);
        Span<byte> trailer = stackalloc byte[6];
        trailer[0] = 4;
        trailer[1] = 0xFF;
        BinaryPrimitives.WriteUInt32BigEndian(trailer[2..], (uint)(6 + hashedLength));
        h.AppendData(trailer);
        byte[] digest = h.GetHashAndReset();

        if (digest[0] != left0 || digest[1] != left1 || !primary.Verify(digest, signature, hash))
        {
            return;
        }

        switch (sigType)
        {
            case SigTypeKeyRevocation:
                primary.Revoked = true;
                break;
            case SigTypeSubkeyRevocation:
                currentSubkey!.Revoked = true;
                break;
            case SigTypeDirectKey:
            case >= SigTypeCertGeneric and <= SigTypeCertPositive:
                if (sigCreated >= primaryBindingTime)
                {
                    primaryBindingTime = sigCreated;
                    if (subpackets.KeyValiditySeconds is uint kExp)
                    {
                        primary.ExpiresUnix = kExp == 0 ? null : (ulong)primary.CreatedUnix + kExp;
                    }
                }

                break;
            case SigTypeSubkeyBinding:
                if (sigCreated >= subkeyBindingTime)
                {
                    subkeyBindingTime = sigCreated;
                    if (subpackets.KeyValiditySeconds is uint sExp)
                    {
                        currentSubkey!.ExpiresUnix = sExp == 0 ? null : (ulong)currentSubkey.CreatedUnix + sExp;
                    }
                }

                break;
        }
    }

    private static void AppendKeyDigestInput(IncrementalHash h, byte[] keyBody)
    {
        Span<byte> prefix = [0x99, (byte)(keyBody.Length >> 8), (byte)keyBody.Length];
        h.AppendData(prefix);
        h.AppendData(keyBody);
    }

    /// <summary>Reads signature subpackets (RFC 4880 section 5.2.3.1), picking out creation and expiration times
    /// and the issuer. An unknown critical subpacket in the hashed area is refused, as the RFC requires.</summary>
    private static void ReadSubpackets(ReadOnlySpan<byte> area, bool hashed, bool allowKeySubpackets, ParsedSubpackets parsed)
    {
        int o = 0;
        while (o < area.Length)
        {
            int first = area[o++];
            long length;
            if (first < 192)
            {
                length = first;
            }
            else if (first < 255)
            {
                if (o >= area.Length)
                {
                    throw Fail("its signature is malformed");
                }

                length = ((first - 192) << 8) + area[o++] + 192;
            }
            else
            {
                if (o + 4 > area.Length)
                {
                    throw Fail("its signature is malformed");
                }

                length = BinaryPrimitives.ReadUInt32BigEndian(area[o..]);
                o += 4;
            }

            if (length < 1 || length > area.Length - o)
            {
                throw Fail("its signature is malformed");
            }

            int type = area[o];
            ReadOnlySpan<byte> data = area.Slice(o + 1, (int)length - 1);
            o += (int)length;

            bool critical = (type & 0x80) != 0;
            switch (type & 0x7F)
            {
                case 2: // signature creation time
                    if (data.Length != 4)
                    {
                        throw Fail("its signature creation time is malformed");
                    }

                    if (hashed)
                    {
                        uint created = BinaryPrimitives.ReadUInt32BigEndian(data);
                        if (created == 0 || parsed.HashedCreationTime is not null)
                        {
                            throw Fail("its signature creation time is malformed");
                        }

                        parsed.HashedCreationTime = created;
                    }

                    break;
                case 3: // signature expiration time (seconds after creation)
                    if (data.Length != 4)
                    {
                        throw Fail("its signature expiration time is malformed");
                    }

                    if (hashed)
                    {
                        if (parsed.SigValiditySeconds is not null)
                        {
                            throw Fail("its signature expiration time is malformed");
                        }

                        parsed.SigValiditySeconds = BinaryPrimitives.ReadUInt32BigEndian(data);
                    }

                    break;
                case 9: // key expiration time (seconds after key creation)
                    if (!allowKeySubpackets)
                    {
                        if (critical && hashed)
                        {
                            throw Fail("its signature has a critical feature this app does not support");
                        }

                        break;
                    }

                    if (data.Length != 4)
                    {
                        throw Fail("its key expiration time is malformed");
                    }

                    if (hashed && parsed.KeyValiditySeconds is null)
                    {
                        parsed.KeyValiditySeconds = BinaryPrimitives.ReadUInt32BigEndian(data);
                    }

                    break;
                case 4:  // exportable certification
                case 5:  // trust signature
                case 7:  // revocable
                case 11: // preferred symmetric algorithms
                case 21: // preferred hash algorithms
                case 22: // preferred compression algorithms
                case 23: // key server preferences
                case 25: // primary user id
                case 27: // key flags
                case 29: // reason for revocation
                case 30: // features
                case 32: // embedded signature
                    if (!allowKeySubpackets && critical && hashed)
                    {
                        throw Fail("its signature has a critical feature this app does not support");
                    }

                    break;
                case 16: // issuer key ID
                    if (data.Length == 8)
                    {
                        parsed.IssuerKeyId ??= data.ToArray();
                    }

                    break;
                case 33: // issuer fingerprint: key version, then the fingerprint
                    if (data.Length == 21 && data[0] == 4)
                    {
                        parsed.IssuerFingerprint ??= data[1..].ToArray();
                    }

                    break;
                default:
                    if (critical && hashed)
                    {
                        throw Fail("its signature has a critical feature this app does not support");
                    }

                    break;
            }
        }
    }

    /// <summary>Reads a v4 RSA public key packet into a key, or returns null for any other kind of key.</summary>
    private static PgpRsaKey? ReadRsaKey(byte[] body)
    {
        // version (4) | creation time (4) | algorithm (1) | MPI n | MPI e
        if (body.Length < 6 || body[0] != 4 || body[5] is not (AlgoRsa or AlgoRsaSignOnly))
        {
            return null;
        }

        uint createdUnix = BinaryPrimitives.ReadUInt32BigEndian(body.AsSpan(1));
        if (createdUnix == 0)
        {
            throw Fail("the key has no creation time");
        }

        int o = 6;
        byte[] modulus = ReadMpi(body, ref o);
        byte[] exponent = ReadMpi(body, ref o);
        if (o != body.Length || body.Length > ushort.MaxValue)
        {
            throw Fail("the key is malformed");
        }

        // v4 fingerprint = SHA-1(0x99 || two-octet length || key packet body), per RFC 4880 section 12.2.
        // The format mandates SHA-1. Matching a fingerprint pinned in code would take a second preimage,
        // which the known SHA-1 weaknesses do not give.
        byte[] prefix = [0x99, (byte)(body.Length >> 8), (byte)body.Length];
#pragma warning disable CA5350 // SHA-1 is mandated by the OpenPGP v4 fingerprint format
        using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
#pragma warning restore CA5350
        sha1.AppendData(prefix);
        sha1.AppendData(body);
        return new PgpRsaKey(sha1.GetHashAndReset(), modulus, exponent, createdUnix);
    }

    /// <summary>Reads an OpenPGP multiprecision integer, which is a two-octet bit count followed by the bytes.</summary>
    private static byte[] ReadMpi(ReadOnlySpan<byte> p, ref int o)
    {
        if (o + 2 > p.Length)
        {
            throw Fail("a number in it is truncated");
        }

        int bits = BinaryPrimitives.ReadUInt16BigEndian(p[o..]);
        o += 2;
        int bytes = (bits + 7) / 8;
        if (bytes == 0 || bytes > p.Length - o)
        {
            throw Fail("a number in it is truncated");
        }

        byte[] value = p.Slice(o, bytes).ToArray();
        o += bytes;
        return value;
    }

    /// <summary>Splits binary OpenPGP data into (tag, body) packets in the old or new packet format.
    /// Indeterminate and partial lengths are refused, since neither occurs in keys or signatures.</summary>
    private static List<(int tag, byte[] body)> ReadPackets(byte[] data)
    {
        var packets = new List<(int, byte[])>();
        int o = 0;
        while (o < data.Length)
        {
            int ctb = data[o++];
            if ((ctb & 0x80) == 0)
            {
                throw Fail("it is not OpenPGP data");
            }

            int tag;
            long length;
            if ((ctb & 0x40) == 0)
            {
                // The old format keeps the tag in bits 5-2 and the length type in bits 1-0.
                tag = (ctb >> 2) & 0x0F;
                int lengthBytes = (ctb & 3) switch
                {
                    0 => 1,
                    1 => 2,
                    2 => 4,
                    _ => throw Fail("it uses an unsupported packet length"),
                };
                if (o + lengthBytes > data.Length)
                {
                    throw Fail("it is truncated");
                }

                length = lengthBytes switch
                {
                    1 => data[o],
                    2 => BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(o)),
                    _ => BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(o)),
                };
                o += lengthBytes;
            }
            else
            {
                // The new format keeps the tag in bits 5-0, followed by a one, two or five-octet length.
                tag = ctb & 0x3F;
                if (o >= data.Length)
                {
                    throw Fail("it is truncated");
                }

                int first = data[o++];
                if (first < 192)
                {
                    length = first;
                }
                else if (first < 224)
                {
                    if (o >= data.Length)
                    {
                        throw Fail("it is truncated");
                    }

                    length = ((first - 192) << 8) + data[o++] + 192;
                }
                else if (first == 255)
                {
                    if (o + 4 > data.Length)
                    {
                        throw Fail("it is truncated");
                    }

                    length = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(o));
                    o += 4;
                }
                else
                {
                    throw Fail("it uses an unsupported packet length");
                }
            }

            if (length > data.Length - o)
            {
                throw Fail("it is truncated");
            }

            packets.Add((tag, data.AsSpan(o, (int)length).ToArray()));
            o += (int)length;
        }

        return packets;
    }

    /// <summary>Decodes ASCII armor (RFC 4880 section 6.2) starting at <paramref name="i"/>: the BEGIN line,
    /// optional headers, the base64 body, an optional CRC-24 checksum (checked when present), and the END line.</summary>
    private static byte[] DecodeArmor(string[] lines, ref int i, string type)
    {
        Expect(lines, i++, $"-----BEGIN PGP {type}-----");

        // Armor headers ("Version: ...", "Comment: ...") run up to a blank line. A body that starts at once
        // is also accepted, since base64 never contains ": ".
        while (i < lines.Length && lines[i].Contains(": ", StringComparison.Ordinal))
        {
            i++;
        }

        var body = new StringBuilder();
        string? checksum = null;
        string end = $"-----END PGP {type}-----";
        for (; ; i++)
        {
            if (i >= lines.Length)
            {
                throw Fail("its armor is not terminated");
            }

            string line = lines[i].Trim();
            if (line == end)
            {
                break;
            }

            if (line.Length == 0)
            {
                continue;
            }

            if (checksum is not null)
            {
                throw Fail("its armor is malformed");
            }

            if (line.StartsWith('='))
            {
                checksum = line[1..];
                continue;
            }

            body.Append(line);
        }

        i++; // moves past the END line

        byte[] data;
        try
        {
            data = Convert.FromBase64String(body.ToString());
        }
        catch (FormatException)
        {
            throw Fail("its armor is not valid base64");
        }

        if (checksum is not null)
        {
            byte[] expected;
            try
            {
                expected = Convert.FromBase64String(checksum);
            }
            catch (FormatException)
            {
                throw Fail("its armor checksum is malformed");
            }

            int crc = Crc24(data);
            if (expected.Length != 3 || expected[0] != (byte)(crc >> 16) || expected[1] != (byte)(crc >> 8) || expected[2] != (byte)crc)
            {
                throw Fail("its armor checksum does not match, so the file is damaged");
            }
        }

        return data;
    }

    /// <summary>Computes the armor checksum (RFC 4880 section 6.1).</summary>
    internal static int Crc24(ReadOnlySpan<byte> data)
    {
        int crc = 0xB704CE;
        foreach (byte b in data)
        {
            crc ^= b << 16;
            for (int k = 0; k < 8; k++)
            {
                crc <<= 1;
                if ((crc & 0x1000000) != 0)
                {
                    crc ^= 0x1864CFB;
                }
            }
        }

        return crc & 0xFFFFFF;
    }

    private static string[] SplitLines(string s)
    {
        if (s.Length > 0 && s[0] == '﻿')
        {
            s = s[1..];
        }

        string[] lines = s.Split('\n');
        for (int k = 0; k < lines.Length; k++)
        {
            if (lines[k].EndsWith('\r'))
            {
                lines[k] = lines[k][..^1];
            }
        }

        return lines;
    }

    private static int SkipBlank(string[] lines, int i)
    {
        while (i < lines.Length && lines[i].Trim().Length == 0)
        {
            i++;
        }

        return i;
    }

    private static void Expect(string[] lines, int i, string expected)
    {
        if (i >= lines.Length || lines[i].TrimEnd() != expected)
        {
            throw Fail("it is not in the expected format");
        }
    }

    private static FormatProblem Fail(string why) => new(why);
}
