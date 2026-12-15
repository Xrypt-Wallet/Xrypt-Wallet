using System.Text;
using System.Text.Json.Nodes;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks what an examiner can learn from the vault file and the duress password, which is exactly what a coercer
/// holds. The tests decrypt slots as such an examiner would, the format being public, and find nothing.
/// </summary>
public class DeniabilityTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"xrttest_{Guid.NewGuid():N}.dat");
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);

    // The header is magic (4), version (1), slot count (1), reserved (2) and three uint32 values; a slot is salt, nonce,
    // tag and padded payload.
    private const int HeaderBytes = 20;
    private const int SlotBytes = VaultCipher.SaltSizeBytes + VaultCipher.NonceSizeBytes + VaultCipher.TagSizeBytes + VaultImage.PaddedPlaintextBytes;

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private static WalletCredentials Secrets(string mnemonic, bool wipe = false) => new()
    {
        Network = MoneroNetwork.Stagenet,
        Mnemonic = mnemonic,
        RestoreHeight = 1234,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
        WipeOtherSlotOnUnlock = wipe,
    };

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RecoveryRequiresConsentAndPasswordAndHonorsWipe(bool wipe)
    {
        CreateVault(withDecoy: true, decoyWipes: wipe);
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        using var wrong = Pw("not the password");
        byte[] previous = File.ReadAllBytes(_path);
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        Assert.Equal(previous, File.ReadAllBytes(VaultStore.RecoveryPath(_path)));
        Assert.False(VaultStore.CanRecover(_path));
        Assert.Throws<IOException>(() => VaultStore.RecoverSession(_path, main, limiter));

        byte[] damaged = File.ReadAllBytes(_path);
        damaged[HeaderBytes] ^= 1;
        File.WriteAllBytes(_path, damaged);
        Assert.Throws<InvalidDataException>(() => VaultStore.Load(_path));
        Assert.True(VaultStore.CanRecover(_path));
        Assert.Equal(0, limiter.Failures);

        var refused = VaultStore.RecoverSession(_path, wrong, limiter);
        Assert.Null(refused.Session);
        Assert.Equal(CheckVerdict.Wrong, refused.Check.Verdict);
        Assert.Equal(1, limiter.Failures);
        Assert.Equal(damaged, File.ReadAllBytes(_path));

        var result = VaultStore.RecoverSession(_path, wipe ? duress : main, limiter);
        using OpenVault? session = result.Session;
        Assert.True(result.Check.IsRight);
        Assert.NotNull(session);
        Assert.False(VaultStore.CanRecover(_path));
        Assert.Equal(!wipe, VaultStore.Load(_path).CheckPassword(main));
        Assert.Equal(!wipe, File.Exists(VaultStore.RecoveryPath(_path)));
        Assert.Equal(1, limiter.Failures);
    }

    [Fact]
    public void PasswordChangeRetiresRecoveryAndDamageInRecoveryIsRejected()
    {
        CreateVault(withDecoy: false);
        using var main = Pw("main-password-123");
        using var replacement = Pw("another secure passphrase");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        string recovery = VaultStore.RecoveryPath(_path);
        Assert.True(File.Exists(recovery));
        var guard = new AttemptLimiter(_path + ".attempts.json");
        Assert.True(VaultStore.Load(_path).ChangePassword(main, replacement, guard).IsRight);
        Assert.False(File.Exists(recovery));
        Assert.NotNull(VaultStore.Load(_path).Unlock(replacement));
        File.WriteAllBytes(_path, []);
        Assert.True(VaultStore.CanRecover(_path));
        File.WriteAllBytes(recovery, []);
        Assert.False(VaultStore.CanRecover(_path));
        Assert.Throws<InvalidDataException>(() => VaultStore.RecoverSession(_path, replacement, guard));
        Assert.Equal(0, guard.Failures);
    }

    private void CreateVault(bool withDecoy, bool decoyWipes = false)
    {
        using var mp = Pw("main-password-123");
        if (!withDecoy)
        {
            VaultStore.Create(_path, mp, Secrets("real seed words"), argon: FastArgon);
            return;
        }

        using var dp = Pw("duress-password-456");
        VaultStore.Create(_path, mp, Secrets("real seed words"), dp, Secrets("decoy seed words", decoyWipes), FastArgon);
    }

    /// <summary>Returns what an examiner sees, the raw JSON of whichever slot the password decrypts.</summary>
    private (JsonObject json, int slot) OpenPayload(string password)
    {
        VaultImage file = VaultImage.Deserialize(File.ReadAllBytes(_path));
        using var pw = Pw(password);
        var hit = file.TryUnlock(pw) ?? throw new Xunit.Sdk.XunitException("password opened nothing");
        try
        {
            return (JsonNode.Parse(Encoding.UTF8.GetString(hit.plaintext.Span))!.AsObject(), hit.slotIndex);
        }
        finally
        {
            hit.plaintext.Dispose();
        }
    }

    private static string Shape(JsonObject o) => string.Join(",", o.Select(kv => kv.Key));

    [Fact]
    public void DecoyPayloadMatchesSingleProfileShape()
    {
        CreateVault(withDecoy: false);
        string singleWalletShape = Shape(OpenPayload("main-password-123").json);
        File.Delete(_path);

        CreateVault(withDecoy: true);
        JsonObject real = OpenPayload("main-password-123").json;
        JsonObject decoy = OpenPayload("duress-password-456").json;

        Assert.Equal(singleWalletShape, Shape(real));
        Assert.Equal(singleWalletShape, Shape(decoy));
        foreach (JsonObject o in new[] { real, decoy })
        {
            Assert.False(o.ContainsKey("kind"));
            Assert.False(o.ContainsKey("label"));
            Assert.False(o.ContainsKey("duressWipeReal"));
            Assert.Equal(1, (int)o["v"]!);
            Assert.False((bool)o["wipeOther"]!);
        }
    }

    [Fact]
    public void WipeFlagIsClearedSoSurvivorLooksSingleProfile()
    {
        CreateVault(withDecoy: true, decoyWipes: true);

        // The one known exception is that an offline examiner can see the flag until the wipe fires.
        Assert.True((bool)OpenPayload("duress-password-456").json["wipeOther"]!);

        using (var dp = Pw("duress-password-456"))
        {
            Assert.Equal("decoy seed words", VaultStore.Load(_path).Unlock(dp)!.Secrets.Mnemonic);
        }

        JsonObject after = OpenPayload("duress-password-456").json;
        Assert.False((bool)after["wipeOther"]!);

        using var mp = Pw("main-password-123");
        Assert.Null(VaultStore.Load(_path).Unlock(mp));
    }

    [Fact]
    public void WipeFiresOnPasswordChangeWithDuressPassword()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        using (var dp = Pw("duress-password-456"))
        using (var np = Pw("coercer-chosen-pw"))
        {
            Assert.True(VaultStore.Load(_path).ChangePassword(dp, np, new AttemptLimiter(_path + ".attempts.json")).IsRight);
        }

        using (var mp = Pw("main-password-123"))
        {
            Assert.Null(VaultStore.Load(_path).Unlock(mp));
        }

        Assert.False((bool)OpenPayload("coercer-chosen-pw").json["wipeOther"]!);
    }

    [Fact]
    public void WipeFiresWhenDuressPasswordOpensSession()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        using (var dp = Pw("duress-password-456"))
        using (OpenVault? session = VaultStore.Load(_path).OpenSession(dp))
        {
            Assert.Equal("decoy seed words", session!.Profile.ActiveWallet!.Mnemonic);
        }

        using var mp = Pw("main-password-123");
        Assert.Null(VaultStore.Load(_path).Unlock(mp));
    }

    [Theory]
    [InlineData("main-password-123")]
    [InlineData("duress-password-456")]
    public void UnlockWithoutWipeResealsOnlyOpenedSlot(string password)
    {
        // Every unlock writes, since a duress unlock must write to wipe, so both kinds leave the same trace on disk.
        // Only the opened slot changes (new nonce, same salt), while the other slot and the header stay byte for byte.
        CreateVault(withDecoy: true);
        byte[] before = File.ReadAllBytes(_path);
        using (var pw = Pw(password))
        {
            Assert.NotNull(VaultStore.Load(_path).Unlock(pw));
        }

        byte[] after = File.ReadAllBytes(_path);
        Assert.Equal(before.Length, after.Length);
        Assert.Equal(before.AsSpan(0, HeaderBytes).ToArray(), after.AsSpan(0, HeaderBytes).ToArray());

        int changed = 0;
        for (int slot = 0; slot < 2; slot++)
        {
            byte[] b = before.AsSpan(HeaderBytes + slot * SlotBytes, SlotBytes).ToArray();
            byte[] a = after.AsSpan(HeaderBytes + slot * SlotBytes, SlotBytes).ToArray();
            if (!b.AsSpan().SequenceEqual(a))
            {
                changed++;
                Assert.Equal(b.AsSpan(0, VaultCipher.SaltSizeBytes).ToArray(), a.AsSpan(0, VaultCipher.SaltSizeBytes).ToArray());
            }
        }

        Assert.Equal(1, changed);
    }

    [Theory]
    [InlineData("main-password-123")]
    [InlineData("duress-password-456")]
    public void PasswordCheckWritesNothingAndNeverWipes(string password)
    {
        // Turning Enhanced Security off asks for a password with no profile open. Either password passes and a wrong
        // one fails, in the same way for both, and the file stays byte for byte.
        CreateVault(withDecoy: true, decoyWipes: true);
        byte[] before = File.ReadAllBytes(_path);
        VaultStore vault = VaultStore.Load(_path);
        using (var pw = Pw(password))
        {
            Assert.True(vault.CheckPassword(pw));
        }

        using (var wrong = Pw("not-the-password-789"))
        {
            Assert.False(vault.CheckPassword(wrong));
        }

        Assert.Equal(before, File.ReadAllBytes(_path));
        Assert.True((bool)OpenPayload("duress-password-456").json["wipeOther"]!);
        using var mp = Pw("main-password-123");
        Assert.NotNull(VaultStore.Load(_path).Unlock(mp));
    }

    [Fact]
    public void WipeResealUsesAlreadyDerivedKey()
    {
        // A duress unlock may not take longer than a normal one, so the re-seal after the wipe reuses the key derived
        // while opening (same salt) instead of running Argon2 again.
        CreateVault(withDecoy: true, decoyWipes: true);
        int decoySlot = OpenPayload("duress-password-456").slot;
        byte[] saltBefore = File.ReadAllBytes(_path).AsSpan(HeaderBytes + decoySlot * SlotBytes, VaultCipher.SaltSizeBytes).ToArray();

        using (var dp = Pw("duress-password-456"))
        {
            Assert.NotNull(VaultStore.Load(_path).Unlock(dp));
        }

        byte[] saltAfter = File.ReadAllBytes(_path).AsSpan(HeaderBytes + decoySlot * SlotBytes, VaultCipher.SaltSizeBytes).ToArray();
        Assert.Equal(saltBefore, saltAfter);
    }

    [Fact]
    public void DuressWipeDestroysRestoreLeftovers()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        string copy = _path + ".replaced-20260101-000000";
        File.Copy(_path, copy);

        using (var dp = Pw("duress-password-456"))
        {
            Assert.NotNull(VaultStore.Load(_path).Unlock(dp));
        }

        Assert.False(File.Exists(copy));
    }

    [Fact]
    public void NormalUnlockKeepsRestoreLeftovers()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        string copy = _path + ".replaced-20260101-000000";
        File.Copy(_path, copy);

        using (var mp = Pw("main-password-123"))
        {
            Assert.NotNull(VaultStore.Load(_path).Unlock(mp));
        }

        Assert.True(File.Exists(copy));
    }

    [Fact]
    public void CreateRefusesMainWalletWithWipeFlag()
    {
        using var mp = Pw("main-password-123");
        Assert.Throws<ArgumentException>(() =>
            VaultStore.Create(_path, mp, Secrets("real seed words", wipe: true), argon: FastArgon));
        Assert.False(File.Exists(_path));
    }

    // Payload versions.

    [Fact]
    public void PayloadWithNewerVersionIsRefused()
    {
        var file = VaultImage.CreateEmpty(FastArgon);
        using (var pw = Pw("main-password-123"))
        {
            file.WriteSlot(0, pw, Encoding.UTF8.GetBytes("{\"v\":2,\"mnemonic\":\"future\"}"));
        }

        File.WriteAllBytes(_path, file.Serialize());
        using var mp = Pw("main-password-123");
        Assert.Throws<InvalidDataException>(() => VaultStore.Load(_path).Unlock(mp));
    }

    [Theory]
    [InlineData("{\"wipeOther\":false,\"active\":\"a\",\"wallets\":[{\"id\":\"a\",\"mnemonic\":\"no version\"}]}")]
    [InlineData("{\"v\":0,\"active\":\"a\",\"wallets\":[{\"id\":\"a\",\"mnemonic\":\"version zero\"}]}")]
    public void PayloadWithoutCurrentVersionIsRefused(string payload)
    {
        // A slot that opens but carries no version, or an unknown one, is refused rather than guessed at.
        var file = VaultImage.CreateEmpty(FastArgon);
        using (var pw = Pw("main-password-123"))
        {
            file.WriteSlot(0, pw, Encoding.UTF8.GetBytes(payload));
        }

        File.WriteAllBytes(_path, file.Serialize());
        using var mp = Pw("main-password-123");
        Assert.Throws<InvalidDataException>(() => VaultStore.Load(_path).Unlock(mp));
    }

    // The re-seal primitive of VaultImage.

    [Fact]
    public void ResealKeepsSaltChangesNonceAndOpens()
    {
        var file = VaultImage.CreateEmpty(FastArgon);
        using (var pw = Pw("alpha-pass"))
        {
            file.WriteSlot(1, pw, "original"u8);
        }

        byte[] before = file.Serialize();
        using (var pw = Pw("alpha-pass"))
        using (OpenedSlot opened = file.TryOpen(pw)!)
        {
            Assert.Equal(1, opened.SlotIndex);
            file.ResealSlot(opened, "replaced"u8);
        }

        byte[] after = file.Serialize();
        int slot1 = HeaderBytes + SlotBytes;
        Assert.Equal(before.AsSpan(slot1, VaultCipher.SaltSizeBytes).ToArray(), after.AsSpan(slot1, VaultCipher.SaltSizeBytes).ToArray());
        Assert.NotEqual(
            before.AsSpan(slot1 + VaultCipher.SaltSizeBytes, VaultCipher.NonceSizeBytes).ToArray(),
            after.AsSpan(slot1 + VaultCipher.SaltSizeBytes, VaultCipher.NonceSizeBytes).ToArray());

        using var again = Pw("alpha-pass");
        var hit = VaultImage.Deserialize(after).TryUnlock(again);
        Assert.Equal("replaced", Encoding.UTF8.GetString(hit!.Value.plaintext.Span));
        hit.Value.plaintext.Dispose();
    }

    [Fact]
    public void FailedPasswordChangeKeepsOldPasswordAndPendingWipe()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        VaultStore mgr = VaultStore.Load(_path);
        string blocker = _path + ".tmp";
        Directory.CreateDirectory(blocker);
        try
        {
            using var dp = Pw("duress-password-456");
            using var np = Pw("coercer-chosen-pw");
            Exception writeFailed = Assert.ThrowsAny<Exception>(() => mgr.ChangePassword(dp, np, new AttemptLimiter(_path + ".attempts.json")));
            Assert.True(writeFailed is IOException or UnauthorizedAccessException, writeFailed.GetType().Name);
            Assert.Null(mgr.Unlock(np)); // the copy in memory was not switched to the new password
        }
        finally
        {
            if (Directory.Exists(blocker))
            {
                Directory.Delete(blocker);
            }
        }

        // The old password still unlocks the same VaultStore and completes the armed wipe.
        using (var dp = Pw("duress-password-456"))
        {
            Assert.Equal("decoy seed words", mgr.Unlock(dp)!.Secrets.Mnemonic);
        }

        using var mp = Pw("main-password-123");
        Assert.Null(VaultStore.Load(_path).Unlock(mp));
        Assert.False((bool)OpenPayload("duress-password-456").json["wipeOther"]!);
    }

    [Fact]
    public void UnwrittenDuressUnlockRetriesWipeNextTime()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        byte[] before = File.ReadAllBytes(_path);
        VaultStore mgr = VaultStore.Load(_path);
        string blocker = _path + ".tmp";
        Directory.CreateDirectory(blocker);
        try
        {
            using var dp = Pw("duress-password-456");
            Assert.Equal("decoy seed words", mgr.Unlock(dp)!.Secrets.Mnemonic);
        }
        finally
        {
            if (Directory.Exists(blocker))
            {
                Directory.Delete(blocker);
            }
        }

        // Nothing could be written at the first unlock, yet the wipe holds for the rest of the run, also in a store
        // loaded later, and the next unlock on the same store writes it.
        Assert.Equal(before, File.ReadAllBytes(_path));
        using (var mp = Pw("main-password-123"))
        {
            Assert.Null(VaultStore.Load(_path).Unlock(mp));
        }

        using (var dp = Pw("duress-password-456"))
        {
            Assert.Equal("decoy seed words", mgr.Unlock(dp)!.Secrets.Mnemonic);
        }

        using (var mp = Pw("main-password-123"))
        {
            Assert.Null(VaultStore.Load(_path).Unlock(mp));
        }

        Assert.False((bool)OpenPayload("duress-password-456").json["wipeOther"]!);
    }

    [Fact]
    public void BareDuressUnlockLeavesCacheAndKeepsDecoy()
    {
        CreateVault(withDecoy: true, decoyWipes: false);
        using (var dp = Pw("duress-password-456"))
        using (OpenVault decoySession = VaultStore.Load(_path).OpenSession(dp)!)
        {
            using var decoyFiles = new WalletFiles([0x11, 0x22], [0x33, 0x44], "5decoy");
            decoySession.SaveSync([(decoySession.Profile.ActiveWallet!, decoyFiles)]);
            decoySession.Profile.WipeOtherSlotOnUnlock = true;
            decoySession.Save();
        }

        using (var mp = Pw("main-password-123"))
        using (OpenVault mainSession = VaultStore.Load(_path).OpenSession(mp)!)
        {
            using var mainFiles = new WalletFiles([0xAA, 0xBB], [0xCC, 0xDD], "5real");
            mainSession.SaveSync([(mainSession.Profile.ActiveWallet!, mainFiles)]);
        }

        string syncPath = ScanCache.PathFor(_path);
        string syncPrev = syncPath + ".prev";
        File.WriteAllBytes(syncPrev, "stale sync"u8.ToArray());
        byte[] cacheBefore = File.ReadAllBytes(syncPath);

        // A coerced unlock through Unlock alone, without OpenSession or SaveSync.
        using (var dp = Pw("duress-password-456"))
        {
            Assert.Equal("decoy seed words", VaultStore.Load(_path).Unlock(dp)!.Secrets.Mnemonic);
        }

        Assert.True(File.Exists(syncPath));
        Assert.Equal(ScanCache.FileBytes, new FileInfo(syncPath).Length);
        Assert.False(File.Exists(syncPrev));

        // The unlock does not rewrite wallets.cache, as a normal unlock does not (OX2-01). The main region is
        // unreadable already, because its keys came from the slot just wiped.
        Assert.Equal(cacheBefore, File.ReadAllBytes(syncPath));
        using (var mp = Pw("main-password-123"))
        {
            Assert.Null(VaultStore.Load(_path).Unlock(mp));
        }

        // The decoy's own region survives byte for byte.
        using (var dp = Pw("duress-password-456"))
        using (OpenVault decoyAgain = VaultStore.Load(_path).OpenSession(dp)!)
        using (WalletFiles? kept = decoyAgain.ReadSync(decoyAgain.Profile.ActiveWallet!))
        {
            Assert.NotNull(kept);
            Assert.Equal(new byte[] { 0x33, 0x44 }, kept!.Cache);
        }
    }

    [Fact]
    public void DuressUnlockCreatesNoCacheWhenAbsent()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        string syncPath = ScanCache.PathFor(_path);
        Assert.False(File.Exists(syncPath));

        using var dp = Pw("duress-password-456");
        Assert.Equal("decoy seed words", VaultStore.Load(_path).Unlock(dp)!.Secrets.Mnemonic);
        Assert.False(File.Exists(syncPath));
    }

    public void Dispose()
    {
        try
        {
            string dir = Path.GetDirectoryName(_path)!;
            foreach (string f in Directory.EnumerateFiles(dir, Path.GetFileName(_path) + "*"))
            {
                File.Delete(f);
            }
        }
        catch
        {
            // Only temporary files are involved.
        }
    }
}
