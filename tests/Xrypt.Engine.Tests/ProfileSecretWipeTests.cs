using System.Reflection;
using System.Security.Cryptography;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that the seeds, passphrases, keys and file passwords of an open profile are overwritten where they lie once its
/// session has closed, and never before, nor in a text that something else still uses.</summary>
public sealed class ProfileSecretWipeTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "xrypt-wipe-" + Guid.NewGuid().ToString("N"));
    private readonly string _path;
    private readonly string _mnemonic = string.Join(' ', Enumerable.Range(0, 25).Select(_ => Random(4)));
    private readonly string _offset = Random(9);
    private readonly string _viewKey = Random(32);
    private readonly string _spendKey = Random(32);
    private readonly string _filePassword = Random(24);

    public ProfileSecretWipeTests()
    {
        Directory.CreateDirectory(_dir);
        _path = Path.Combine(_dir, "wallets.dat");
        using PinnedSecret pw = Pw();
        VaultStore.Create(_path, pw, New(), argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static string Random(int bytes) => Convert.ToHexString(RandomNumberGenerator.GetBytes(bytes)).ToLowerInvariant();

    private static PinnedSecret Pw() => PinnedSecret.FromPassword("wipe-password-123".ToCharArray());

    private WalletCredentials New() => new()
    {
        Mnemonic = _mnemonic,
        SeedOffset = _offset,
        ViewKey = _viewKey,
        SpendKey = _spendKey,
        EphemeralWalletPassword = _filePassword,
    };

    private OpenVault Open()
    {
        using PinnedSecret pw = Pw();
        return VaultStore.Load(_path).OpenSession(pw)!;
    }

    private static string[] Secrets(WalletCredentials w) => [w.Mnemonic, w.SeedOffset, w.ViewKey, w.SpendKey, w.EphemeralWalletPassword];

    private static bool AllOverwritten(string[] texts) => Array.TrueForAll(texts, t => t.Length > 0 && t.All(c => c == '\0'));

    private void AssertWhole(string[] texts) => Assert.Equal([_mnemonic, _offset, _viewKey, _spendKey, _filePassword], texts);

    [Fact]
    public void ClosingTheSessionOverwritesTheSecretsAndTheVaultKeepsThem()
    {
        OpenVault session = Open();
        string[] held = Secrets(session.Profile.Wallets[0]);
        AssertWhole(held);
        session.Save();
        AssertWhole(held); // a save leaves the open profile alone

        session.Dispose();

        Assert.True(AllOverwritten(held));
        Assert.Throws<ObjectDisposedException>(session.Save); // or the overwritten seed would replace the stored one
        Assert.Throws<ObjectDisposedException>(() => { _ = session.SaveAsync(); });
        using OpenVault again = Open();
        AssertWhole(Secrets(again.Profile.Wallets[0]));
        AssertWhole([_mnemonic, _offset, _viewKey, _spendKey, _filePassword]); // the texts the vault was made from are no part of the profile
    }

    [Fact]
    public void TheSaveBeforeSleepReturnsWithTheSecretsOverwritten()
    {
        OpenVault session = Open();
        session.Profile.Wallets[0].Name = "before sleep";
        string[] held = Secrets(session.Profile.Wallets[0]);

        Assert.Equal(FinalSave.Saved, session.SaveThenDispose(TimeSpan.FromSeconds(10)));

        Assert.True(AllOverwritten(held));
        using OpenVault again = Open();
        Assert.Equal("before sleep", again.Profile.Wallets[0].Name);
        AssertWhole(Secrets(again.Profile.Wallets[0]));
    }

    /// <summary>A write that is still running when the sleep is answered can be followed by another save, so nothing may be
    /// overwritten before the session has closed.</summary>
    [Fact]
    public void NothingIsOverwrittenWhileAWriteStillRuns()
    {
        OpenVault session = Open();
        string[] held = Secrets(session.Profile.Wallets[0]);
        lock (Field(session, "_stateLock")) // the write waits for it, as for a slow disk
        {
            Assert.Equal(FinalSave.NotInTime, session.SaveThenDispose(TimeSpan.FromMilliseconds(100)));
            AssertWhole(held);
        }

        Assert.True(SpinWait.SpinUntil(() => AllOverwritten(held), TimeSpan.FromSeconds(30)));
        using OpenVault again = Open();
        AssertWhole(Secrets(again.Profile.Wallets[0]));
    }

    /// <summary>Work on the sync cache ties each wallet's files to its secrets, so the overwriting waits for it, and closing the
    /// session does not.</summary>
    [Fact]
    public void WorkOnTheSyncCacheReadsWholeSecrets()
    {
        OpenVault session = Open();
        string[] held = Secrets(session.Profile.Wallets[0]);
        lock (Field(session, "_cacheLock"))
        {
            var closing = new Thread(session.Dispose);
            closing.Start();
            Assert.True(closing.Join(TimeSpan.FromSeconds(30)));
            AssertWhole(held);
        }

        Assert.True(SpinWait.SpinUntil(() => AllOverwritten(held), TimeSpan.FromSeconds(30)));
    }

    /// <summary>A password change on the lock screen, and a restore that cannot be written, open a profile that nobody gets. Its
    /// texts are overwritten once the work is over, however it ends.</summary>
    [Theory]
    [InlineData("changed")]
    [InlineData("refused")] // the new password opens the other slot
    [InlineData("not written")]
    [InlineData("not restored")]
    public void AProfileOpenedForNobodyIsOverwritten(string outcome)
    {
        File.Delete(_path);
        var limiter = new AttemptLimiter(Path.Combine(_dir, "attempts.json"));
        using PinnedSecret pw = Pw(), next = PinnedSecret.FromPassword("next-password-456".ToCharArray());
        VaultStore.Create(_path, pw, New(), outcome == "refused" ? next : null, outcome == "refused" ? new WalletCredentials { Mnemonic = "decoy" } : null,
            new VaultCipher.Argon2Parameters(19_456, 2, 1));
        Open().Dispose(); // makes the recovery copy
        if (outcome == "not restored")
        {
            File.Delete(_path);
        }

        WalletProfile? opened = null;
        VaultStore.OpenedForTesting.Value = profile => opened = profile;
        if (outcome.StartsWith("not", StringComparison.Ordinal))
        {
            Directory.CreateDirectory(_path + ".tmp"); // makes every write fail
        }

        Exception? failed = Record.Exception(() => outcome == "not restored"
            ? VaultStore.RecoverSession(_path, pw, limiter).Check
            : VaultStore.Load(_path).ChangePassword(pw, next, limiter));
        VaultStore.OpenedForTesting.Value = null;

        Assert.Equal(outcome == "changed", failed is null);
        Assert.True(AllOverwritten(Secrets(opened!.Wallets[0])));
        if (outcome.StartsWith("not", StringComparison.Ordinal))
        {
            Directory.Delete(_path + ".tmp");
        }

        using OpenVault again = VaultStore.Load(outcome == "not restored" ? VaultStore.RecoveryPath(_path) : _path).OpenSession(outcome == "changed" ? next : pw)!;
        AssertWhole(Secrets(again.Profile.Wallets[0]));
    }

    /// <summary>A removed wallet loses its own texts only: the seed a secure wallet took from it stays, and so do texts the runtime
    /// shares, which other code would find changed.</summary>
    [Fact]
    public void SharedTextsStay()
    {
        WalletCredentials removed = New(), secure = new() { Mnemonic = removed.Mnemonic };
        char[] seed = removed.Mnemonic.ToCharArray(); // the characters, since the text itself is what might change
        removed.WipeSecrets(removed, secure);
        Assert.Equal(seed, secure.Mnemonic.ToCharArray());
        Assert.True(AllOverwritten(Secrets(removed)[1..]));

        var literal = new WalletCredentials { Mnemonic = "a literal of this program", SeedOffset = string.Empty };
        char[] letters = literal.Mnemonic.ToCharArray();
        literal.WipeSecrets();
        Assert.Equal(letters, literal.Mnemonic.ToCharArray());
    }

    [Theory]
    [InlineData("alpha bravo", " Alpha\r\n\tBRAVO ", true)]
    [InlineData("alpha bravo", "alpha", false)]
    [InlineData("alpha", "alpha bravo", false)]
    [InlineData("alpha bravo", "alphabravo", false)]
    [InlineData("", "  ", true)]
    public void SeedsCompareByTheirWords(string a, string b, bool same)
    {
        Assert.Equal(same, WalletCredentials.SameSeedWords(a, b));
        Assert.Equal(same, WalletCredentials.SameSeedWords(b, a));
    }

    private static object Field(OpenVault session, string name) =>
        typeof(OpenVault).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(session)!;
}
