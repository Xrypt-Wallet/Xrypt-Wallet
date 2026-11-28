using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Xrypt.Engine.Provisioning;

namespace Xrypt.Engine.Tests.Provisioning;

/// <summary>
/// Provides a minimal OpenPGP signer for tests that makes RSA v4 canonical-text signatures, the format of
/// binaryFate's hashes.txt. Tests use it to sign lists with keys they control, both to drive the installer end
/// to end and to show that a valid signature by an untrusted key is refused. The real hash list tests check the
/// canonical-text rules against GnuPG, so a mistake shared by this signer and the verifier would still show.
/// </summary>
internal sealed class TestPgp : IDisposable
{
    private readonly RSA _rsa = RSA.Create(2048);

    public TestPgp(uint createdUnix = 0)
    {
        RSAParameters p = _rsa.ExportParameters(includePrivateParameters: false);
        Fingerprint = RandomNumberGenerator.GetBytes(20);
        Key = new PgpRsaKey(Fingerprint, p.Modulus!, p.Exponent!, createdUnix);
    }

    public byte[] Fingerprint { get; }

    /// <summary>Gets the public half in the form the verifier uses for a trusted key.</summary>
    public PgpRsaKey Key { get; }

    /// <summary>Returns a cleartext-signed message over <paramref name="lines"/>.</summary>
    /// <param name="hashHeader">The value the "Hash:" armor header claims.</param>
    /// <param name="includeIssuer">Whether the signature names the signing key, as gpg always does.</param>
    /// <param name="includeCreationTime">Whether to include hashed subpacket type 2 (creation time).</param>
    /// <param name="createdUnixOverride">A replacement for the hashed creation time, which defaults to the current UTC time.</param>
    /// <param name="sigValiditySeconds">An optional hashed subpacket type 3, the signature lifetime in seconds.</param>
    public string ClearSign(
        IEnumerable<string> lines,
        string hashHeader = "SHA256",
        bool includeIssuer = true,
        bool includeCreationTime = true,
        uint? createdUnixOverride = null,
        uint? sigValiditySeconds = null)
    {
        List<string> text = lines.ToList();
        byte[] canonical = Encoding.UTF8.GetBytes(string.Join("\r\n", text.Select(l => l.TrimEnd(' ', '\t'))));

        var hashed = new List<byte>();
        if (includeCreationTime)
        {
            hashed.AddRange([5, 2]);
            hashed.AddRange(BigEndian(createdUnixOverride ?? (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
        }

        if (sigValiditySeconds is uint validFor)
        {
            hashed.AddRange([5, 3]);
            hashed.AddRange(BigEndian(validFor));
        }

        if (includeIssuer)
        {
            hashed.AddRange([22, 33, 4]);
            hashed.AddRange(Fingerprint);
        }

        var head = new List<byte> { 4, 0x01, 1, 8 }; // v4, canonical text, RSA, SHA-256
        head.Add((byte)(hashed.Count >> 8));
        head.Add((byte)hashed.Count);
        head.AddRange(hashed);

        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        h.AppendData(canonical);
        h.AppendData(head.ToArray());
        h.AppendData([4, 0xFF]);
        h.AppendData(BigEndian((uint)head.Count));
        byte[] digest = h.GetHashAndReset();
        byte[] signature = _rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var body = new List<byte>(head);
        body.AddRange([0, 0]); // no unhashed subpackets
        body.Add(digest[0]);
        body.Add(digest[1]);
        body.AddRange(Mpi(signature));

        // A new-format packet with tag 2 and a two-octet length.
        int len = body.Count;
        var packet = new List<byte> { 0xC2, (byte)(((len - 192) >> 8) + 192), (byte)((len - 192) & 0xFF) };
        packet.AddRange(body);
        byte[] data = packet.ToArray();

        int crc = OpenPgp.Crc24(data);
        var sb = new StringBuilder();
        sb.Append("-----BEGIN PGP SIGNED MESSAGE-----\n");
        sb.Append("Hash: ").Append(hashHeader).Append("\n\n");
        foreach (string line in text)
        {
            sb.Append(line.StartsWith('-') ? "- " + line : line).Append('\n');
        }

        sb.Append("-----BEGIN PGP SIGNATURE-----\n\n");
        string b64 = Convert.ToBase64String(data);
        for (int i = 0; i < b64.Length; i += 64)
        {
            sb.Append(b64, i, Math.Min(64, b64.Length - i)).Append('\n');
        }

        sb.Append('=').Append(Convert.ToBase64String([(byte)(crc >> 16), (byte)(crc >> 8), (byte)crc])).Append('\n');
        sb.Append("-----END PGP SIGNATURE-----\n");
        return sb.ToString();
    }

    /// <summary>Returns a detached signature (".asc") over <paramref name="data"/> in the form Tor Project uses for
    /// its checksum lists: binary signature type and SHA-512.</summary>
    /// <param name="signatureType">0x00 (binary) normally, or 0x01 for a signature of the wrong type.</param>
    public string DetachedSign(
        byte[] data,
        byte signatureType = 0x00,
        bool includeCreationTime = true,
        uint? createdUnixOverride = null,
        uint? sigValiditySeconds = null)
    {
        var hashed = new List<byte>();
        if (includeCreationTime)
        {
            hashed.AddRange([5, 2]);
            hashed.AddRange(BigEndian(createdUnixOverride ?? (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
        }

        if (sigValiditySeconds is uint validFor)
        {
            hashed.AddRange([5, 3]);
            hashed.AddRange(BigEndian(validFor));
        }

        hashed.AddRange([22, 33, 4]);
        hashed.AddRange(Fingerprint);

        var head = new List<byte> { 4, signatureType, 1, 10 }; // v4, type, RSA, SHA-512
        head.Add((byte)(hashed.Count >> 8));
        head.Add((byte)hashed.Count);
        head.AddRange(hashed);

        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        h.AppendData(data);
        h.AppendData(head.ToArray());
        h.AppendData([4, 0xFF]);
        h.AppendData(BigEndian((uint)head.Count));
        byte[] digest = h.GetHashAndReset();
        byte[] signature = _rsa.SignHash(digest, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1);

        var body = new List<byte>(head);
        body.AddRange([0, 0]);
        body.Add(digest[0]);
        body.Add(digest[1]);
        body.AddRange(Mpi(signature));

        int len = body.Count;
        var packet = new List<byte> { 0xC2, (byte)(((len - 192) >> 8) + 192), (byte)((len - 192) & 0xFF) };
        packet.AddRange(body);
        byte[] bytes = packet.ToArray();

        int crc = OpenPgp.Crc24(bytes);
        var sb = new StringBuilder();
        sb.Append("-----BEGIN PGP SIGNATURE-----\n\n");
        string b64 = Convert.ToBase64String(bytes);
        for (int i = 0; i < b64.Length; i += 64)
        {
            sb.Append(b64, i, Math.Min(64, b64.Length - i)).Append('\n');
        }

        sb.Append('=').Append(Convert.ToBase64String([(byte)(crc >> 16), (byte)(crc >> 8), (byte)crc])).Append('\n');
        sb.Append("-----END PGP SIGNATURE-----\n");
        return sb.ToString();
    }

    private static byte[] BigEndian(uint v)
    {
        byte[] b = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, v);
        return b;
    }

    private static IEnumerable<byte> Mpi(byte[] value)
    {
        int skip = 0;
        while (skip < value.Length - 1 && value[skip] == 0)
        {
            skip++;
        }

        ReadOnlySpan<byte> v = value.AsSpan(skip);
        int bits = (v.Length * 8) - System.Numerics.BitOperations.LeadingZeroCount((uint)v[0]) + 24;
        return new byte[] { (byte)(bits >> 8), (byte)bits }.Concat(v.ToArray());
    }

    public void Dispose() => _rsa.Dispose();
}
