using System.Text;
using System.Text.Json.Nodes;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks the first restore height the vault keeps, so that a raise can be taken back.</summary>
public sealed class FirstRestoreHeightTests
{
    [Fact]
    public void FirstHeightStaysWhenRaisedAndFollowsWhenLowered()
    {
        var wallet = new WalletCredentials { RestoreHeight = 500 };
        Assert.Equal(500UL, wallet.LowestRestoreHeight);
        wallet.MoveRestoreHeight(2_000);
        wallet.MoveRestoreHeight(9_000);
        Assert.Equal((9_000UL, 500UL), (wallet.RestoreHeight, wallet.LowestRestoreHeight));
        wallet.MoveRestoreHeight(400);
        wallet.MoveRestoreHeight(7_000);
        Assert.Equal((7_000UL, 400UL), (wallet.RestoreHeight, wallet.LowestRestoreHeight));
    }

    [Fact]
    public void FirstHeightSurvivesTheVault()
    {
        var wallet = new WalletCredentials { Mnemonic = "words", RestoreHeight = 500 };
        wallet.MoveRestoreHeight(9_000);
        WalletCredentials back = SlotContent.Deserialize(SlotContent.Serialize(WalletProfile.OfOne(wallet)), out _).Wallets[0];
        Assert.Equal((9_000UL, 500UL), (back.RestoreHeight, back.LowestRestoreHeight));
    }

    /// <summary>A slot of 1.0.9 has no first height, also once 1.0.9 opened a vault that had one, because
    /// opening seals the slot again. The height it has is then the lowest known.</summary>
    [Fact]
    public void SlotWithoutFirstHeightCountsItsRestoreHeight()
    {
        byte[] old = Encoding.UTF8.GetBytes(
            """{"v":1,"active":"x","wallets":[{"id":"x","type":0,"network":1,"mnemonic":"m","restoreHeight":700,"daemonAddress":"http://127.0.0.1:38081"}],"contacts":[]}""");
        WalletCredentials wallet = SlotContent.Deserialize(old, out _).Wallets[0];
        Assert.Equal((700UL, 700UL), (wallet.RestoreHeight, wallet.LowestRestoreHeight));
    }

    /// <summary>The slot of a password that was not used since an update is still in the form of the earlier version. A name
    /// that this version put into every slot would show there, to whoever holds that password, that another one was used
    /// since. So a slot sealed now has the names that 1.0.9 wrote, and every later field stays out of it until it says
    /// something. A new field that fails this test needs that rule, not a new name here.</summary>
    [Fact]
    public void ASlotSealedNowHasTheNamesOfOneSealedBy109()
    {
        var wallet = new WalletCredentials { Mnemonic = "words", RestoreHeight = 500 };
        wallet.Payments[new string('a', 64)] = new SentPayment
        {
            TxKey = new string('b', 64),
            Destinations = [new SentDestination { Address = "address", Amount = 1 }],
        };
        WalletProfile profile = WalletProfile.OfOne(wallet);
        profile.Contacts.Add(new Contact { Name = "name", Address = "address" });

        JsonObject slot = JsonNode.Parse(SlotContent.Serialize(profile))!.AsObject();
        JsonObject sealedWallet = slot["wallets"]![0]!.AsObject();
        JsonObject payment = sealedWallet["payments"]!.AsObject().Single().Value!.AsObject();
        Assert.Equal(["v", "wipeOther", "active", "wallets", "contacts"], Names(slot));
        Assert.Equal(
            ["id", "name", "type", "network", "mnemonic", "seedOffset", "address", "viewKey", "spendKey", "restoreHeight", "daemonAddress", "nodes", "pins", "unchecked",
             "ephemeralWalletPassword", "subaddresses", "labels", "accountLabels", "notes", "frozen", "payments"],
            Names(sealedWallet));
        Assert.Equal(["txKey", "destinations", "needsCheck"], Names(payment));
        Assert.Equal(["address", "amount"], Names(payment["destinations"]![0]!.AsObject()));
        Assert.Equal(["id", "name", "address", "note"], Names(slot["contacts"]![0]!.AsObject()));
    }

    /// <summary>1.0.10 to 1.1.1 wrote the first height for every wallet. Such a slot keeps it when this version seals it again,
    /// and one without it stays without, so neither form shows whether this version has opened the slot.</summary>
    [Theory]
    [InlineData("")]
    [InlineData(",\"firstRestoreHeight\":700")]
    public void OpeningASlotDoesNotChangeItsNames(string first)
    {
        byte[] stored = Encoding.UTF8.GetBytes(
            $$"""{"v":1,"wipeOther":false,"active":"x","wallets":[{"id":"x","type":0,"network":1,"mnemonic":"m","restoreHeight":700{{first}},"daemonAddress":"http://127.0.0.1:38081"}],"contacts":[]}""");
        byte[] again = SlotContent.Serialize(SlotContent.Deserialize(stored, out _));
        Assert.Equal(first.Length > 0, Names(JsonNode.Parse(again)!["wallets"]![0]!.AsObject()).Contains("firstRestoreHeight"));
    }

    private static string[] Names(JsonObject json) => [.. json.Select(p => p.Key)];

    /// <summary>A seed backup holds the height of a new seed, which is the first height of the wallet it becomes, whatever
    /// is done to that wallet later.</summary>
    [Fact]
    public void SeedBackupAndVaultCopyLeadToTheFirstHeight()
    {
        string words = string.Join(' ', Enumerable.Repeat("abbey", 25));
        var wallet = new WalletCredentials { Mnemonic = words, RestoreHeight = 500 };
        wallet.MoveRestoreHeight(9_000);
        string text = SeedBackupText.Format(words, wallet.LowestRestoreHeight, MoneroNetwork.Mainnet, needsPassphrase: false, new DateTime(2026, 12, 21, 0, 0, 0, DateTimeKind.Utc));
        using PinnedSecret password = PinnedSecret.FromPassword("backup-passphrase-1".ToCharArray());
        byte[] file = EncryptedSeedBackup.Seal(password, Encoding.UTF8.GetBytes(text), MoneroNetwork.Mainnet);
        using PinnedSecret? plain = EncryptedSeedBackup.TryOpen(password, file, out _);
        Assert.Equal(500UL, SeedBackupText.Parse(plain!.Span)!.RestoreHeight);
    }
}
