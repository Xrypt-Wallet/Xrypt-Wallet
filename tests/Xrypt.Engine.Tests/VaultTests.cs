using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks authenticated encryption of vault slots.</summary>
public class VaultCipherTests
{
    // Light Argon2 settings that keep the suite fast; they are far too weak for real vaults.
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(MemoryKib: 19_456, Iterations: 2, Parallelism: 1);

    [Fact]
    public void EncryptedDataDecryptsToOriginal()
    {
        using var pw = PinnedSecret.FromPassword("correct horse battery".ToCharArray());
        byte[] salt = VaultCipher.RandomBytes(VaultCipher.SaltSizeBytes);
        using var key = VaultCipher.DeriveKey(pw, salt, FastArgon);

        byte[] plaintext = "top secret seed"u8.ToArray();
        byte[] blob = VaultCipher.Encrypt(key, plaintext, ReadOnlySpan<byte>.Empty);

        using var dec = VaultCipher.TryDecrypt(key, blob, ReadOnlySpan<byte>.Empty);
        Assert.NotNull(dec);
        Assert.Equal(plaintext, dec!.Span.ToArray());
    }

    [Fact]
    public void WrongKeyFailsTagCheckAndReturnsNull()
    {
        byte[] salt = VaultCipher.RandomBytes(VaultCipher.SaltSizeBytes);
        using var right = PinnedSecret.FromPassword("right".ToCharArray());
        using var wrong = PinnedSecret.FromPassword("wrong".ToCharArray());
        using var rightKey = VaultCipher.DeriveKey(right, salt, FastArgon);
        using var wrongKey = VaultCipher.DeriveKey(wrong, salt, FastArgon);

        byte[] blob = VaultCipher.Encrypt(rightKey, "data"u8, ReadOnlySpan<byte>.Empty);
        Assert.Null(VaultCipher.TryDecrypt(wrongKey, blob, ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void AlteredCiphertextIsRejected()
    {
        byte[] salt = VaultCipher.RandomBytes(VaultCipher.SaltSizeBytes);
        using var pw = PinnedSecret.FromPassword("pw".ToCharArray());
        using var key = VaultCipher.DeriveKey(pw, salt, FastArgon);

        byte[] blob = VaultCipher.Encrypt(key, "data"u8, ReadOnlySpan<byte>.Empty);
        blob[^1] ^= 0xFF; // flips the bits of the last ciphertext byte
        Assert.Null(VaultCipher.TryDecrypt(key, blob, ReadOnlySpan<byte>.Empty));
    }
}

/// <summary>Checks unlocking, password changes and sessions across the real and decoy slots.</summary>
public class VaultStoreTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"xrttest_{Guid.NewGuid():N}.dat");
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    [Fact]
    public void PasswordChangesShareTheUnlockBudgetAndOldPasswordsStillOpen()
    {
        using var old = Pw("x");
        using var next = Pw("new-vault-password");
        using var wrong = Pw("different");
        var guard = new AttemptLimiter(_path + ".attempts.json");
        VaultStore.Create(_path, old, new WalletCredentials { Mnemonic = "sample" }, argon: FastArgon);
        VaultStore store = VaultStore.Load(_path);
        Assert.True(store.CheckPassword(old));
        Assert.Equal(CheckVerdict.Wrong, store.ChangePassword(wrong, next, guard).Verdict);
        Assert.Equal(1, guard.Failures);
        Assert.Equal(CheckVerdict.Wrong, guard.Check(wrong, store.CheckPassword).Verdict);
        Assert.Equal(2, guard.Failures);
        Assert.Equal(2, new AttemptLimiter(_path + ".attempts.json").Failures);
    }

    [Fact]
    public void MainPasswordOpensRealProfile()
    {
        var main = new WalletCredentials { Mnemonic = "seed words real" };
        using (var mp = Pw("main-pass-123"))
        {
            VaultStore.Create(_path, mp, main, argon: FastArgon);
        }

        var mgr = VaultStore.Load(_path);
        using var mp2 = Pw("main-pass-123");
        UnlockResult? r = mgr.Unlock(mp2);

        Assert.NotNull(r);
        Assert.Equal("seed words real", r!.Secrets.Mnemonic);
    }

    [Fact]
    public void DuressPasswordOpensDecoyProfile()
    {
        var main = new WalletCredentials { Mnemonic = "real seed" };
        var decoy = new WalletCredentials { Mnemonic = "decoy seed" };

        using (var mp = Pw("main-pass-123"))
        using (var dp = Pw("duress-pass-456"))
        {
            VaultStore.Create(_path, mp, main, dp, decoy, FastArgon);
        }

        var mgr = VaultStore.Load(_path);
        using var dp2 = Pw("duress-pass-456");
        UnlockResult? r = mgr.Unlock(dp2);

        Assert.NotNull(r);
        Assert.Equal("decoy seed", r!.Secrets.Mnemonic);
    }

    [Fact]
    public void WrongPasswordOpensNothing()
    {
        var main = new WalletCredentials { Mnemonic = "real seed" };
        using (var mp = Pw("main-pass-123"))
        {
            VaultStore.Create(_path, mp, main, argon: FastArgon);
        }

        var mgr = VaultStore.Load(_path);
        using var bad = Pw("not-the-password");
        Assert.Null(mgr.Unlock(bad));
    }

    [Fact]
    public void DuressUnlockWithWipeDestroysRealSlot()
    {
        var main = new WalletCredentials { Mnemonic = "real seed" };
        var decoy = new WalletCredentials { Mnemonic = "decoy seed", WipeOtherSlotOnUnlock = true };

        using (var mp = Pw("main-pass-123"))
        using (var dp = Pw("duress-pass-456"))
        {
            VaultStore.Create(_path, mp, main, dp, decoy, FastArgon);
        }

        // The duress unlock reads the wipe policy from inside the encrypted decoy payload.
        var mgr = VaultStore.Load(_path);
        using (var dp2 = Pw("duress-pass-456"))
        {
            Assert.Equal("decoy seed", mgr.Unlock(dp2)!.Secrets.Mnemonic);
        }

        // The real password no longer opens anything.
        var reopened = VaultStore.Load(_path);
        using var mp3 = Pw("main-pass-123");
        Assert.Null(reopened.Unlock(mp3));

        // The duress password still does.
        using var dp3 = Pw("duress-pass-456");
        Assert.Equal("decoy seed", reopened.Unlock(dp3)!.Secrets.Mnemonic);
    }

    [Fact]
    public void PasswordChangeWorksAlikeForBothSlots()
    {
        // The duress password changes its own slot exactly as the main password does. A rule that only the real
        // password works here would tell a coercer holding the duress password that a real wallet exists.
        var main = new WalletCredentials { Mnemonic = "real seed" };
        var decoy = new WalletCredentials { Mnemonic = "decoy seed" };
        using (var mp = Pw("old-main"))
        using (var dp = Pw("duress-x"))
        {
            VaultStore.Create(_path, mp, main, dp, decoy, FastArgon);
        }

        using (var dp = Pw("duress-x"))
        using (var np = Pw("new-duress"))
        {
            Assert.True(VaultStore.Load(_path).ChangePassword(dp, np, new AttemptLimiter(_path + ".attempts.json")).IsRight);
        }

        using (var mp = Pw("old-main"))
        using (var np = Pw("new-main"))
        {
            Assert.True(VaultStore.Load(_path).ChangePassword(mp, np, new AttemptLimiter(_path + ".attempts.json")).IsRight);
        }

        using (var oldDuress = Pw("duress-x"))
        {
            Assert.Null(VaultStore.Load(_path).Unlock(oldDuress));
        }

        using (var newDuress = Pw("new-duress"))
        {
            Assert.Equal("decoy seed", VaultStore.Load(_path).Unlock(newDuress)!.Secrets.Mnemonic);
        }

        using var newMain = Pw("new-main");
        Assert.Equal("real seed", VaultStore.Load(_path).Unlock(newMain)!.Secrets.Mnemonic);
    }

    [Fact]
    public void PasswordChangeWithWrongCurrentReturnsFalse()
    {
        using (var mp = Pw("main-pass-123"))
        {
            VaultStore.Create(_path, mp, new WalletCredentials { Mnemonic = "real seed" }, argon: FastArgon);
        }

        using var bad = Pw("not-the-password");
        using var np = Pw("whatever-new");
        Assert.False(VaultStore.Load(_path).ChangePassword(bad, np, new AttemptLimiter(_path + ".attempts.json")).IsRight);
    }

    [Fact]
    public void SessionSavesNodeChangeAndKeepsOtherFields()
    {
        var main = new WalletCredentials
        {
            Mnemonic = "real seed",
            Network = MoneroNetwork.Stagenet,
            RestoreHeight = 12345,
            DaemonAddress = "http://127.0.0.1:38081",
        };
        using (var mp = Pw("main-pass-123"))
        {
            VaultStore.Create(_path, mp, main, argon: FastArgon);
        }

        using (var mp = Pw("main-pass-123"))
        using (OpenVault session = VaultStore.Load(_path).OpenSession(mp)!)
        {
            session.Profile.ActiveWallet!.DaemonAddress = "http://node.example:38089";
            session.Save();
        }

        using var mp2 = Pw("main-pass-123");
        WalletCredentials s = VaultStore.Load(_path).Unlock(mp2)!.Secrets;
        Assert.Equal("http://node.example:38089", s.DaemonAddress);
        // Every other field survives the re-seal unchanged.
        Assert.Equal("real seed", s.Mnemonic);
        Assert.Equal(MoneroNetwork.Stagenet, s.Network);
        Assert.Equal(12345UL, s.RestoreHeight);
    }

    [Fact]
    public void SessionNeedsTheRightPassword()
    {
        var main = new WalletCredentials { Mnemonic = "real seed", DaemonAddress = "http://a:1" };
        using (var mp = Pw("main-pass-123"))
        {
            VaultStore.Create(_path, mp, main, argon: FastArgon);
        }

        using var bad = Pw("not-the-password");
        Assert.Null(VaultStore.Load(_path).OpenSession(bad));
    }

    [Fact]
    public void DecoySessionLeavesRealSlotUntouched()
    {
        // A change saved under the duress password touches only the decoy slot and leaves the real slot intact (and
        // the reverse), so the operation reveals nothing.
        var main = new WalletCredentials { Mnemonic = "real seed", DaemonAddress = "http://real:1" };
        var decoy = new WalletCredentials { Mnemonic = "decoy seed", DaemonAddress = "http://decoy:1" };
        using (var mp = Pw("main-pass-123"))
        using (var dp = Pw("duress-pass-456"))
        {
            VaultStore.Create(_path, mp, main, dp, decoy, FastArgon);
        }

        using (var dp = Pw("duress-pass-456"))
        using (OpenVault session = VaultStore.Load(_path).OpenSession(dp)!)
        {
            session.Profile.ActiveWallet!.DaemonAddress = "http://decoy:2";
            session.Save();
        }

        var reopened = VaultStore.Load(_path);
        using (var dp = Pw("duress-pass-456"))
        {
            UnlockResult? r = reopened.Unlock(dp);
            Assert.Equal("http://decoy:2", r!.Secrets.DaemonAddress);
            Assert.Equal("decoy seed", r.Secrets.Mnemonic);
        }

        using (var mp = Pw("main-pass-123"))
        {
            UnlockResult? r = reopened.Unlock(mp);
            Assert.Equal("http://real:1", r!.Secrets.DaemonAddress);
            Assert.Equal("real seed", r.Secrets.Mnemonic);
        }
    }

    public void Dispose()
    {
        if (File.Exists(_path))
        {
            File.Delete(_path + ".attempts.json");
            File.Delete(_path);
        }
    }
}
