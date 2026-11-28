namespace Xrypt.Engine.Provisioning;

/// <summary>
/// Holds the keys trusted to sign Monero's release hash list, which belong to binaryFate, the Monero release
/// maintainer. The key material ships inside the app as binaryfate.asc, copied unchanged from
/// utils/gpg_keys/binaryfate.asc in the Monero source tree. The fingerprints below are pinned in code, and the
/// bundled file is accepted only when its keys hash to exactly these values, which match the fingerprints
/// published by getmonero.org and the Monero source repository.
///
/// Trust never depends on anything fetched, because a key served next to a download proves nothing.
/// </summary>
public static class MoneroSigningKeys
{
    /// <summary>binaryFate's primary key (RSA 4096, created 2019-12-12, no expiry).</summary>
    public const string BinaryFatePrimary = "81AC591FE9C4B65C5806AFC3F0AF4D462A0BDF92";

    /// <summary>binaryFate's signing subkey (RSA 4096, bound to the primary key).</summary>
    public const string BinaryFateSubkey = "AD564CDA8F1665ACE78B5DFD2593838EABB1F655";

    private const string ResourceName = "Xrypt.Engine.Provisioning.binaryfate.asc";

    private static readonly Lazy<IReadOnlyList<PgpRsaKey>> s_trusted = new(() => Load());

    /// <summary>Gets the pinned keys, read from the bundled key file.</summary>
    /// <exception cref="InvalidOperationException">The bundled file does not hold exactly the pinned keys.</exception>
    public static IReadOnlyList<PgpRsaKey> Trusted => s_trusted.Value;

    private static List<PgpRsaKey> Load()
    {
        using Stream stream = typeof(MoneroSigningKeys).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException("This build lacks the Monero release signing key.");
        using var reader = new StreamReader(stream);
        IReadOnlyList<PgpRsaKey> keys = OpenPgp.ReadRsaKeys(reader.ReadToEnd());

        List<PgpRsaKey> pinned = keys.Where(k => k.Fingerprint is BinaryFatePrimary or BinaryFateSubkey).ToList();
        if (pinned.Count != 2 || pinned[0].Fingerprint == pinned[1].Fingerprint)
        {
            throw new InvalidOperationException("The bundled Monero release signing key does not match its pinned fingerprints.");
        }

        return pinned;
    }
}
