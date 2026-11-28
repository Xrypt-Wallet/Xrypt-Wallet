using Xrypt.Engine.Logging;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Covers the redactor, which is the final barrier keeping the seed and the seed offset out of any JSON that could
/// reach the log file or the status shown on screen.
/// </summary>
public class LogScrubberTests
{
    [Fact]
    public void RestoreRequestLosesSeedOffsetAndPassword()
    {
        // The wallet-rpc restore request, which an RPC error message would otherwise echo with the seed and offset.
        string payload =
            "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"method\":\"restore_deterministic_wallet\"," +
            "\"params\":{\"filename\":\"w\",\"password\":\"ephemeral-pw\"," +
            "\"seed\":\"forbid gawk aztec ... twenty five words\"," +
            "\"restore_height\":123,\"seed_offset\":\"my secret passphrase\",\"autosave_current\":true}}";

        string red = LogScrubber.Redact(payload);

        Assert.DoesNotContain("twenty five words", red);
        Assert.DoesNotContain("my secret passphrase", red);
        Assert.DoesNotContain("ephemeral-pw", red);
        // Fields that are not secret remain, so the message still helps with diagnosis.
        Assert.Contains("restore_deterministic_wallet", red);
        Assert.Contains("restore_height", red);
        Assert.Contains("123", red);
    }

    [Fact]
    public void KeyInQueryKeyReplyIsBlanked()
    {
        // Replies can carry secrets too: query_key and get_tx_key answer with "key".
        string resp = "{\"id\":\"1\",\"jsonrpc\":\"2.0\",\"result\":{\"key\":\"deadbeefseedmaterial\"}}";
        string red = LogScrubber.Redact(resp);
        Assert.DoesNotContain("deadbeefseedmaterial", red);
        Assert.Contains("result", red);
    }

    [Fact]
    public void TextThatIsNotJsonPassesThrough()
    {
        // HTTP or HTML error bodies carry no RPC secrets and are kept for diagnosis.
        const string html = "<html><body>502 Bad Gateway</body></html>";
        Assert.Equal(html, LogScrubber.Redact(html));
    }

    [Theory]
    [InlineData("{\"id\":\"1\",\"jsonrpc\":\"2.0\",\"result\":{\"key\":\"forbid gawk aztec seed words cut sh")]
    [InlineData("  [{\"result\":{\"mnemonic\":\"forbid gawk aztec seed words\"}},")]
    [InlineData("garbage before {\"seed\" : \"forbid gawk aztec seed words\"")]
    [InlineData("{\"params\":{\"seed_offset\":\"forbid gawk aztec seed words\",}}")]
    public void UnparsableBodyThatMayHoldSecretIsReplacedWhole(string body)
    {
        string red = LogScrubber.Redact(body);
        Assert.DoesNotContain("forbid gawk aztec", red);
        Assert.Equal("(redacted)", red);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void NullOrEmptyInputGivesEmptyString(string? input)
    {
        Assert.Equal(string.Empty, LogScrubber.Redact(input));
    }

    [Fact]
    public void SignedTransactionBlobsAreBlanked()
    {
        // relay_tx sends the signed transaction as "hex", and transfer replies may include "tx_metadata". Either
        // blob lets its holder broadcast the transaction, so neither may appear in an error message.
        string relayReq = "{\"jsonrpc\":\"2.0\",\"id\":\"3\",\"method\":\"relay_tx\",\"params\":{\"hex\":\"deadbeefcafe0123\"}}";
        string red = LogScrubber.Redact(relayReq);
        Assert.DoesNotContain("deadbeefcafe0123", red);
        Assert.Contains("relay_tx", red);

        string prepResp = "{\"id\":\"4\",\"jsonrpc\":\"2.0\",\"result\":{\"fee\":123,\"tx_metadata\":\"aabbccdd\",\"tx_hash\":\"hash1\"}}";
        string red2 = LogScrubber.Redact(prepResp);
        Assert.DoesNotContain("aabbccdd", red2);
        Assert.Contains("123", red2);      // the fee remains and still helps with diagnosis
        Assert.Contains("hash1", red2);    // a transaction hash is public
    }

    [Fact]
    public void SweepAllListFieldsAreBlanked()
    {
        string sweepResp = "{\"id\":\"5\",\"jsonrpc\":\"2.0\",\"result\":{\"amount_list\":[7],\"fee_list\":[1]," +
                           "\"tx_hash_list\":[\"h1\"],\"tx_key_list\":[\"secretkey1\"],\"tx_metadata_list\":[\"metablob1\"]}}";
        string red = LogScrubber.Redact(sweepResp);
        Assert.DoesNotContain("secretkey1", red);
        Assert.DoesNotContain("metablob1", red);
        Assert.Contains("h1", red); // transaction hashes are public
    }

    [Fact]
    public void FieldNamesMatchIgnoringCaseAtAnyDepth()
    {
        string json = "{\"outer\":{\"Seed\":\"a b c\",\"note\":\"keep\"},\"list\":[{\"password\":\"pw\"}]}";
        string red = LogScrubber.Redact(json);
        Assert.DoesNotContain("a b c", red);
        Assert.DoesNotContain("pw", red);
        Assert.Contains("keep", red);
    }

    [Fact]
    public void CamelCaseFieldsOfAppModelsAreBlanked()
    {
        string json = "{\"seedOffset\":\"my passphrase\",\"ephemeralWalletPassword\":\"pw-ephemeral\"," +
                      "\"txKey\":\"k1\",\"txMetadataList\":[\"m1\"],\"restoreHeight\":42}";
        string red = LogScrubber.Redact(json);
        Assert.DoesNotContain("my passphrase", red);
        Assert.DoesNotContain("pw-ephemeral", red);
        Assert.DoesNotContain("k1", red);
        Assert.DoesNotContain("m1", red);
        Assert.Contains("42", red);
    }
}
