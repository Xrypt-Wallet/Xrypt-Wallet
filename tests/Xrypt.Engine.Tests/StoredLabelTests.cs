using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Pins the derivations whose output is stored on disk to fixed answers. The domain labels inside them
/// (<c>wallet-files/1</c>, <c>cache/seal/1</c>, <c>cache/fingerprint/1</c>) are part of the stored-file contract: a
/// different label gives a different key, so files written by an earlier build no longer open. Any edit to a label,
/// the salt layout or the parameters fails here instead of orphaning those files silently. The expected values were
/// computed once from this code and match an independent HKDF, HMAC and Argon2id implementation.
/// </summary>
public class StoredLabelTests
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private const string Seed = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen";

    [Fact]
    public void FilePasswordMatchesKnownAnswer()
    {
        KeptWalletFiles.KdfForTesting.Value = FastArgon;
        try
        {
            using CharSecret password = KeptWalletFiles.DeriveFilePassword("tangerine meadow", Seed, MoneroNetwork.Stagenet);
            Assert.Equal("D9A358A144E6F9118FD5AD6783ECC93ED3712A05BB28766E3A1FA3D58EA26BB8", new string(password.Span));
        }
        finally
        {
            KeptWalletFiles.KdfForTesting.Value = null;
        }
    }

    [Fact]
    public void FilePasswordParametersArePinned() =>
        Assert.Equal(new VaultCipher.Argon2Parameters(262_144, 4, 4), KeptWalletFiles.Kdf);

    [Fact]
    public void SyncCacheKeysMatchKnownAnswer()
    {
        byte[] slotKey = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        using var keys = new ScanCache.RegionKeys(slotKey);
        Assert.Equal("3ea62c52fedc311cefc241dea02b0c849cc812f999d998952a12f300395bd4b5", Convert.ToHexStringLower(keys.Seal.Span));
        Assert.Equal("aff4a7b0b811e6e0ba64be0404e042e3c4c7bb1d81207a921ff839d2e8da449c", Convert.ToHexStringLower(keys.Fingerprint.Span));

        var wallet = new WalletCredentials
        {
            Network = MoneroNetwork.Stagenet,
            Mnemonic = Seed,
            SeedOffset = "tangerine meadow",
            EphemeralWalletPassword = "00112233445566778899aabbccddeeff",
        };
        Assert.Equal("09937c2b6e1b415017ed6906232e0eaffaf916e18dede7c0aea2941426882d47", Convert.ToHexStringLower(ScanCache.Fingerprint(keys, wallet)));
    }
}
