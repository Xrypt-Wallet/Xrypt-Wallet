using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Covers decoding public keys from an address for the wallet info view. The vectors use the published Monero
/// donation address, which contains only public keys, and addresses built from those keys under the other network
/// prefixes with an independent Base58 and Keccak-256 implementation.</summary>
public sealed class MoneroAddressKeysTests
{
    private const string Donation = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
    private const string DonationSpend = "42f18fc61586554095b0799b5c4b6f00cdeb26a93b20540d366932c6001617b7";
    private const string DonationView = "5db35109fbba7d5f275fef4b9c49e0cc1c84b219ec6ff652fda54f89f7f63c88";

    [Fact]
    public void KeccakMatchesKnownVectors()
    {
        Assert.Equal("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", Convert.ToHexStringLower(Keccak256.Hash([])));
        Assert.Equal("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45", Convert.ToHexStringLower(Keccak256.Hash("abc"u8)));
    }

    /// <summary>The first vectors of Monero's own Keccak-256 (cn_fast_hash) test file, tests/hash/tests-fast.txt in
    /// monero-project/monero, as "hash input" with "x" for the empty input.</summary>
    [Theory]
    [InlineData("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", "")]
    [InlineData("eead6dbfc7340a56caedc044696a168870549a6a7f6f56961e84a54bd9970b8a", "cc")]
    [InlineData("a8eaceda4d47b3281a795ad9e1ea2122b407baf9aabcb9e18b5717b7873537d2", "41fb")]
    [InlineData("627d7bc1491b2ab127282827b8de2d276b13d7d70fb4c5957fdf20655bc7ac30", "1f877c")]
    [InlineData("b149e766d7612eaf7d55f74e1a4fdd63709a8115b14f61fcd22aa4abc8b8e122", "c1ecfdfc")]
    [InlineData("67f05544dbe97d5d6417c1b1ea9bc0e3a99a541381d1cd9b08a9765687eb5bb4", "21f134ac57")]
    public void KeccakMatchesMoneroFastHashVectors(string expected, string inputHex) =>
        Assert.Equal(expected, Convert.ToHexStringLower(Keccak256.Hash(Convert.FromHexString(inputHex))));

    [Theory]
    [InlineData(135,"34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446", 0x61)]
    [InlineData(136, "b82d89d96e5575d11a9e1f4cabb2a45e60899e69a19a724cd796bdcf13511018", 0xa3)]
    [InlineData(200, "3a57666b048777f2c953dc4456f45a2588e1cb6f2da760122d530ac2ce607d4a", 0xa3)]
    public void KeccakHandlesInputAroundBlockSize(int length, string expected, int fill)
    {
        byte[] data = [.. Enumerable.Repeat((byte)fill, length)];
        Assert.Equal(expected, Convert.ToHexStringLower(Keccak256.Hash(data)));
    }

    [Fact]
    public void DonationAddressDecodesToKnownKeys()
    {
        MoneroAddressKeys? keys = MoneroAddressKeys.TryDecode(Donation);
        Assert.NotNull(keys);
        Assert.Equal(MoneroNetwork.Mainnet, keys.Network);
        Assert.Equal(MoneroAddressKind.Standard, keys.Kind);
        Assert.Equal(DonationSpend, keys.PublicSpendKey);
        Assert.Equal(DonationView, keys.PublicViewKey);
        Assert.Equal(string.Empty, keys.PaymentId);
    }

    [Fact]
    public void TryDecodeTrimsWhitespace()
    {
        Assert.Equal(DonationSpend, MoneroAddressKeys.TryDecode("  " + Donation + "\n")?.PublicSpendKey);
    }

    [Theory]
    [InlineData("54NHLfzi6KNBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGRtzGna", MoneroNetwork.Stagenet, MoneroAddressKind.Standard)]
    [InlineData("9uhnk5k1j5NBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGRySiok", MoneroNetwork.Testnet, MoneroAddressKind.Standard)]
    [InlineData("84zPbCjb38gBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGMwZRBo", MoneroNetwork.Mainnet, MoneroAddressKind.Subaddress)]
    public void PrefixByteGivesNetworkAndKind(string address, MoneroNetwork network, MoneroAddressKind kind)
    {
        MoneroAddressKeys? keys = MoneroAddressKeys.TryDecode(address);
        Assert.NotNull(keys);
        Assert.Equal(network, keys.Network);
        Assert.Equal(kind, keys.Kind);
        Assert.Equal(DonationSpend, keys.PublicSpendKey);
        Assert.Equal(DonationView, keys.PublicViewKey);
    }

    [Theory]
    [InlineData("4DrvGduF3ynBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVPkQhNkvcj1x1ziWUt9", MoneroNetwork.Mainnet)]
    [InlineData("5E4xMUpChatBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVPkQhNkvcj1x1zLZFQa", MoneroNetwork.Stagenet)]
    public void IntegratedAddressGivesPaymentId(string address, MoneroNetwork network)
    {
        MoneroAddressKeys? keys = MoneroAddressKeys.TryDecode(address);
        Assert.NotNull(keys);
        Assert.Equal(network, keys.Network);
        Assert.Equal(MoneroAddressKind.Integrated, keys.Kind);
        Assert.Equal(DonationSpend, keys.PublicSpendKey);
        Assert.Equal("0102030405060708", keys.PaymentId);
    }

    [Fact]
    public void AlteredCharacterFailsChecksum()
    {
        // Length and alphabet are unchanged, so only the Keccak-256 checksum can catch it.
        string typo = Donation[..40] + (Donation[40] == 'A' ? 'B' : 'A') + Donation[41..];
        Assert.Null(MoneroAddressKeys.TryDecode(typo));
        Assert.Null(MoneroAddressKeys.TryDecode(Donation[..^1] + (Donation[^1] == '1' ? '2' : '1')));
    }

    /// <summary>Checks the test a payment passes before it is built: an address whose shape is right but whose checksum
    /// fails, or which belongs to another network, is refused with one message.</summary>
    [Fact]
    public void ChecksumProblemRefusesBrokenOrForeignAddress()
    {
        string broken = Donation[..40] + (Donation[40] == 'A' ? 'B' : 'A') + Donation[41..];
        Assert.Null(MoneroAddress.Problem(broken, MoneroNetwork.Mainnet)); // the shape check alone lets it through
        Assert.Equal(MoneroAddress.NotValidText, MoneroAddress.ChecksumProblem(broken, MoneroNetwork.Mainnet));
        Assert.Null(MoneroAddress.ChecksumProblem(Donation, MoneroNetwork.Mainnet));
        Assert.Null(MoneroAddress.ChecksumProblem(" " + Donation + "\n", MoneroNetwork.Mainnet));
        Assert.Null(MoneroAddress.ChecksumProblem("5E4xMUpChatBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVPkQhNkvcj1x1zLZFQa", MoneroNetwork.Stagenet));
        Assert.Equal(MoneroAddress.NotValidText, MoneroAddress.ChecksumProblem(Donation, MoneroNetwork.Stagenet));
        Assert.Equal(MoneroAddress.NotValidText, MoneroAddress.ChecksumProblem(string.Empty, MoneroNetwork.Mainnet));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not an address")]
    [InlineData("44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3")] // 94 characters, which no block size produces
    [InlineData("44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP30")] // 0 is not Base58
    [InlineData("4PZbHSijfFJBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGRDzfek")] // valid checksum with a prefix no network uses
    [InlineData("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")] // a block whose value overflows its bytes
    public void TryDecodeRejectsMalformedInput(string? text)
    {
        Assert.Null(MoneroAddressKeys.TryDecode(text));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(94)]
    [InlineData(96)]
    [InlineData(105)]
    [InlineData(107)]
    [InlineData(100_000)]
    public void TryDecodeRejectsWrongLength(int length)
    {
        // base58 text of the wrong length (standard addresses and subaddresses have 95 characters, integrated ones 106)
        Assert.Null(MoneroAddressKeys.TryDecode(new string('z', length)));
        Assert.Null(MoneroAddressKeys.TryDecode(new string('1', length)));
    }
}
