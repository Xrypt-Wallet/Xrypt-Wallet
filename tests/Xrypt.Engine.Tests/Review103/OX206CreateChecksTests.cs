using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>OX2-06 (d) and OX2-09: Create refuses an empty duress password and a decoy that wipes whose payload would
/// not fit once the flag is cleared, and a duress open still wipes when its re-seal cannot fit.</summary>
public class OX206CreateChecksTests : IDisposable
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-ox206-").FullName;

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private static WalletCredentials Wallet(string words, bool wipe = false) => new()
    {
        Network = MoneroNetwork.Stagenet, Mnemonic = words, DaemonAddress = "http://127.0.0.1:38081", EphemeralWalletPassword = "ABCDEF",
        WipeOtherSlotOnUnlock = wipe,
    };

    /// <summary>Returns a decoy profile whose payload with the wipe flag set is exactly <paramref name="bytes"/> long.</summary>
    private static WalletProfile DecoyOfSize(int bytes)
    {
        WalletProfile profile = WalletProfile.OfOne(Wallet("decoy seed words"));
        profile.WipeOtherSlotOnUnlock = true;
        profile.Contacts.Add(new Contact { Name = "pad", Address = "5pad", Note = string.Empty });
        int now = SlotContent.Serialize(profile).Length;
        profile.Contacts[0].Note = new string('x', bytes - now);
        Assert.Equal(bytes, SlotContent.Serialize(profile).Length);
        return profile;
    }

    [Fact]
    public void EmptyDuressPasswordIsRefused()
    {
        using PinnedSecret main = Pw("main-password-123");
        using PinnedSecret empty = Pw(string.Empty);
        ArgumentException refused = Assert.Throws<ArgumentException>(() =>
            VaultStore.Create(VaultPath, main, Wallet("real seed words"), empty, Wallet("decoy seed words"), FastArgon));
        Assert.Equal("duressPassword", refused.ParamName);
        Assert.False(File.Exists(VaultPath));
    }

    [Fact]
    public void WipingDecoyThatWouldNotFitWithoutItsFlagIsRefused()
    {
        using PinnedSecret main = Pw("main-password-123");
        using PinnedSecret duress = Pw("duress-password-456");
        Assert.Throws<VaultFullException>(() => VaultStore.Create(VaultPath, main, WalletProfile.OfOne(Wallet("real seed words")),
            duress, DecoyOfSize(VaultImage.MaxPayloadBytes), FastArgon));

        // One byte less fits, and its first open wipes as it should.
        VaultStore.Create(VaultPath, main, WalletProfile.OfOne(Wallet("real seed words")), duress, DecoyOfSize(VaultImage.MaxPayloadBytes - 1), FastArgon);
        Assert.NotNull(VaultStore.Load(VaultPath).Unlock(duress));
        Assert.Null(VaultStore.Load(VaultPath).Unlock(main));
    }

    [Fact]
    public void DuressOpenWipesEvenWhenTheClearedFlagNoLongerFits()
    {
        // Written past Create's check, as a vault an older engine caller made could be.
        using PinnedSecret main = Pw("main-password-123");
        using PinnedSecret duress = Pw("duress-password-456");
        VaultImage image = VaultImage.CreateEmpty(FastArgon);
        image.WriteSlot(0, main, SlotContent.Serialize(WalletProfile.OfOne(Wallet("real seed words"))));
        image.WriteSlot(1, duress, SlotContent.Serialize(DecoyOfSize(VaultImage.MaxPayloadBytes)));
        File.WriteAllBytes(VaultPath, image.Serialize());

        using (OpenVault? decoy = VaultStore.Load(VaultPath).OpenSession(duress))
        {
            Assert.NotNull(decoy);
        }

        Assert.Null(VaultStore.Load(VaultPath).Unlock(main)); // the real slot is gone
        Assert.NotNull(VaultStore.Load(VaultPath).Unlock(duress));
    }

    /// <summary>The slot cannot be sealed under the new password, so the change fails before it writes anything. The wipe is
    /// written all the same.</summary>
    [Fact]
    public void ARefusedPasswordChangeWritesTheWipe()
    {
        using PinnedSecret main = Pw("main-password-123"), duress = Pw("duress-password-456"), next = Pw("another-duress-789");
        VaultImage image = VaultImage.CreateEmpty(FastArgon);
        image.WriteSlot(0, main, SlotContent.Serialize(WalletProfile.OfOne(Wallet("real seed words"))));
        image.WriteSlot(1, duress, SlotContent.Serialize(DecoyOfSize(VaultImage.MaxPayloadBytes)));
        File.WriteAllBytes(VaultPath, image.Serialize());

        Assert.Throws<VaultFullException>(() => VaultStore.Load(VaultPath).ChangePassword(duress, next, new AttemptLimiter(VaultPath + ".attempts.json")));

        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath); // the program was stopped
        Assert.Null(VaultStore.Load(VaultPath).Unlock(main));
        Assert.NotNull(VaultStore.Load(VaultPath).Unlock(duress));
    }
}
