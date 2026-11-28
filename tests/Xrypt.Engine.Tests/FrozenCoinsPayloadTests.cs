using System.Text;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that frozen coins are kept in the vault, because the wallet file is shredded at lock, in a field that
/// every slot carries whatever it holds, so the field says nothing about which password is real.
/// </summary>
public sealed class FrozenCoinsPayloadTests
{
    private static readonly string KeyImageA = new('a', 64);
    private static readonly string KeyImageB = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    [Fact]
    public void FrozenKeyImagesSurviveRoundTrip()
    {
        var wallet = new WalletCredentials { Mnemonic = "words", FrozenKeyImages = { KeyImageA, KeyImageB } };

        WalletProfile back = SlotContent.Deserialize(SlotContent.Serialize(WalletProfile.OfOne(wallet)), out int version);

        Assert.Equal(SlotContent.CurrentVersion, version);
        Assert.Equal(new[] { KeyImageA, KeyImageB }, back.Wallets[0].FrozenKeyImages);
    }

    [Fact]
    public void FrozenFieldIsWrittenWhenEmpty()
    {
        string json = Encoding.UTF8.GetString(SlotContent.Serialize(WalletProfile.OfOne(new WalletCredentials { Mnemonic = "w" })));
        Assert.Contains("\"frozen\":[]", json, StringComparison.Ordinal);
    }

    [Fact]
    public void PayloadWithoutFrozenFieldOpensWithNoneFrozen()
    {
        byte[] old = Encoding.UTF8.GetBytes("""{"v":1,"wipeOther":false,"active":"x","wallets":[{"id":"x","name":"W","type":0,"network":1,"mnemonic":"m","notes":{}}],"contacts":[]}""");

        WalletProfile p = SlotContent.Deserialize(old, out _);

        Assert.Empty(p.Wallets[0].FrozenKeyImages);
    }

    [Fact]
    public void EntriesThatAreNotKeyImagesAreDropped()
    {
        string junk = "{\"v\":1,\"active\":\"x\",\"wallets\":[{\"id\":\"x\",\"type\":0,\"network\":1,\"mnemonic\":\"m\",\"frozen\":[" +
                      $"\"{KeyImageA}\",\"{KeyImageA}\",\"{KeyImageA.ToUpperInvariant()}\",\"short\",\"{new string('g', 64)}\",\"--freeze\",\"{KeyImageB}\"" +
                      "]}],\"contacts\":[]}";

        WalletProfile p = SlotContent.Deserialize(Encoding.UTF8.GetBytes(junk), out _);

        Assert.Equal(new[] { KeyImageA, KeyImageB }, p.Wallets[0].FrozenKeyImages);
    }

    [Theory]
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true)]
    [InlineData("0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef", false)]
    [InlineData("0123456789abcdef", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void KeyImageFormIsLowercaseHex64(string? value, bool ok) => Assert.Equal(ok, SlotContent.IsKeyImage(value));
}
