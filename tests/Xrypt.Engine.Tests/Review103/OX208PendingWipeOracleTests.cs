using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>OX2-08: after a duress unlock whose write failed, the session's password change no longer tests a new
/// password against the slot the wipe destroyed in memory, so the collision refusal cannot confirm the real
/// password.</summary>
public class OX208PendingWipeOracleTests : IDisposable
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-ox208-").FullName;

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

    [Fact]
    public void PasswordChangeAfterAnUnwrittenWipeDoesNotAnswerForTheWipedSlot()
    {
        using (PinnedSecret mp = Pw("main-password-123"))
        using (PinnedSecret dp = Pw("duress-password-456"))
        {
            VaultStore.Create(VaultPath, mp, Wallet("real seed words"), dp, Wallet("decoy seed words", wipe: true), FastArgon);
        }

        Directory.CreateDirectory(VaultPath + ".tmp"); // blocks every write, so the wipe stays pending
        using PinnedSecret duress = Pw("duress-password-456");
        using OpenVault decoy = VaultStore.Load(VaultPath).OpenSession(duress)!;

        using PinnedSecret guess = Pw("main-password-123");
        Exception refused = Assert.ThrowsAny<Exception>(() => decoy.ChangePassword(duress, guess));
        Assert.IsNotType<ArgumentException>(refused); // no collision message: only the blocked write refuses
        Assert.True(refused is IOException or UnauthorizedAccessException, refused.GetType().Name);
    }
}
