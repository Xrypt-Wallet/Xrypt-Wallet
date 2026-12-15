using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>OX2-11: a new vault password may not hold an unpaired surrogate, which UTF-8 turns into U+FFFD so that
/// such passwords collide, while a vault already keyed from one still opens with it.</summary>
public class OX211UnpairedSurrogateTests : IDisposable
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private const string Lone = "main-pass\uD800word-123";
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-ox211-").FullName;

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

    private static WalletCredentials Wallet(string words) => new()
    {
        Network = MoneroNetwork.Stagenet, Mnemonic = words, DaemonAddress = "http://127.0.0.1:38081", EphemeralWalletPassword = "ABCDEF",
    };

    // Built in code: an attribute argument is stored as UTF-8, which would turn a lone surrogate into U+FFFD.
    public static TheoryData<string, bool> Samples => new()
    {
        { "xy" + (char)0xD800, true },
        { "xy" + (char)0xDBFF, true },
        { (char)0xDC00 + "xy", true },
        { "x" + (char)0xD83D + (char)0xDE00 + "y", false },
        { "plain-password", false },
    };

    [Theory]
    [MemberData(nameof(Samples))]
    public void UnpairedSurrogatesAreNoticed(string text, bool unpaired)
    {
        using PinnedSecret pw = Pw(text);
        Assert.Equal(unpaired, pw.HasUnpairedSurrogate);
    }

    [Fact]
    public void NewVaultPasswordsMayNotHoldOne()
    {
        using PinnedSecret lone = Pw(Lone);
        ArgumentException refused = Assert.Throws<ArgumentException>(() => VaultStore.Create(VaultPath, lone, Wallet("real seed words"), argon: FastArgon));
        Assert.Equal(PinnedSecret.UnstorableMessage + " (Parameter 'mainPassword')", refused.Message);

        using PinnedSecret main = Pw("main-password-123");
        Assert.Throws<ArgumentException>(() => VaultStore.Create(VaultPath, main, Wallet("real seed words"), lone, Wallet("decoy seed words"), FastArgon));
        Assert.False(File.Exists(VaultPath));

        VaultStore.Create(VaultPath, main, Wallet("real seed words"), argon: FastArgon);
        Assert.Throws<ArgumentException>(() => VaultStore.Load(VaultPath).ChangePassword(main, lone, new AttemptLimiter(VaultPath + ".attempts.json")));
        using OpenVault session = VaultStore.Load(VaultPath).OpenSession(main)!;
        Assert.Throws<ArgumentException>(() => session.ChangePassword(main, lone));
    }

    [Fact]
    public void VaultKeyedFromOneStillOpens()
    {
        // As a vault made before this check could be.
        using PinnedSecret lone = Pw(Lone);
        VaultImage image = VaultImage.CreateEmpty(FastArgon);
        image.WriteSlot(0, lone, SlotContent.Serialize(WalletProfile.OfOne(Wallet("real seed words"))));
        File.WriteAllBytes(VaultPath, image.Serialize());

        using PinnedSecret again = Pw(Lone);
        Assert.Equal("real seed words", VaultStore.Load(VaultPath).Unlock(again)!.Secrets.Mnemonic);

        // Its owner can move to a password without one.
        using PinnedSecret next = Pw("main-password-456");
        using PinnedSecret current = Pw(Lone);
        Assert.True(VaultStore.Load(VaultPath).ChangePassword(current, next, new AttemptLimiter(VaultPath + ".attempts.json")).IsRight);
    }
}
