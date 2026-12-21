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

    /// <summary>The field is in every slot, so its presence tells neither a decoy nor a raised wallet apart.</summary>
    [Fact]
    public void EverySlotHasTheSameFields()
    {
        var raised = new WalletCredentials { Mnemonic = "real", RestoreHeight = 500 };
        raised.MoveRestoreHeight(9_000);
        var untouched = new WalletCredentials { Mnemonic = "decoy", RestoreHeight = 9_000 };
        Assert.Equal(Fields(raised), Fields(untouched));
        Assert.Contains("firstRestoreHeight", Fields(untouched));

        static string[] Fields(WalletCredentials wallet)
        {
            JsonNode slot = JsonNode.Parse(SlotContent.Serialize(WalletProfile.OfOne(wallet)))!;
            return slot["wallets"]![0]!.AsObject().Select(p => p.Key).ToArray();
        }
    }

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
