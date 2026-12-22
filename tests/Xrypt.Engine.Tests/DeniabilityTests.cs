using System.Text;
using System.Text.Json.Nodes;
using Xrypt.Engine.Files;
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
        Assert.NotEqual(previous, File.ReadAllBytes(_path));
        Assert.Equal(File.ReadAllBytes(_path), File.ReadAllBytes(VaultStore.RecoveryPath(_path)));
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
        Assert.True(File.Exists(VaultStore.RecoveryPath(_path))); // after a wipe too, as after a normal restore
        Assert.Equal(!wipe, CopyOpensWith(VaultStore.RecoveryPath(_path), main));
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

    [Theory]
    [InlineData(HeaderBytes)]                 // a salt bit of the first slot
    [InlineData(HeaderBytes + SlotBytes + 3)] // a salt bit of the second slot
    [InlineData(9)]                           // a key derivation parameter
    [InlineData(-1)]                          // a truncated file
    public void DamageAfterLoadIsNeitherAWrongPasswordNorADestroy(int offset)
    {
        CreateVault(withDecoy: true);
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        limiter.ConfigureNowForTesting(Slowdown.Off, 5);
        VaultStore store = VaultStore.Load(_path);
        for (int i = 0; i < 4; i++)
        {
            using var wrongBefore = Pw("wrong before " + i);
            Assert.Equal(CheckVerdict.Wrong, limiter.Check(wrongBefore, store.CheckPassword).Verdict);
        }

        // The file changes after Load and before the password is tried, as a failing disk or a sync client would.
        byte[] bytes = File.ReadAllBytes(_path);
        if (offset < 0)
        {
            bytes = bytes[..^1];
        }
        else
        {
            bytes[offset] ^= 1;
        }

        File.WriteAllBytes(_path, bytes);
        using var main = Pw("main-password-123");
        using var wrong = Pw("not the password");
        using var next = Pw("a fresh passphrase 1");
        Assert.Throws<InvalidDataException>(() => limiter.Check(main, p => store.OpenSession(p) is { } s && Close(s)));
        Assert.Throws<InvalidDataException>(() => limiter.Check(wrong, p => store.OpenSession(p) is { } s && Close(s)));
        Assert.Throws<InvalidDataException>(() => store.ChangePassword(main, next, limiter));
        Assert.Contains("damaged", Assert.Throws<InvalidDataException>(() => VaultStore.Load(_path)).Message, StringComparison.Ordinal);
        Assert.Equal(4, limiter.Failures);
        Assert.False(limiter.DestroyPending);
        Assert.Equal(bytes, File.ReadAllBytes(_path));

        static bool Close(OpenVault session)
        {
            session.Dispose();
            return true;
        }
    }

    [Fact]
    public void ADamagedVaultIsNeverForceOpened()
    {
        CreateVault(withDecoy: false); // never unlocked, so no recovery copy exists
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        using var main = Pw("main-password-123");
        byte[] damaged = File.ReadAllBytes(_path);
        damaged[HeaderBytes] ^= 1;
        File.WriteAllBytes(_path, damaged);
        Assert.Throws<InvalidDataException>(() => VaultStore.Load(_path));
        Assert.False(VaultStore.CanRecover(_path));
        Assert.Throws<IOException>(() => VaultStore.RecoverSession(_path, main, limiter));
        Assert.Equal(damaged, File.ReadAllBytes(_path));
        Assert.Equal(0, limiter.Failures);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RecoveryWithEitherPasswordKeepsTheOtherSlot(bool duressFirst)
    {
        CreateVault(withDecoy: true);
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        Assert.NotNull(VaultStore.Load(_path).Unlock(duressFirst ? main : duress));
        Damage();

        var result = VaultStore.RecoverSession(_path, duressFirst ? duress : main, limiter);
        result.Session?.Dispose();
        Assert.True(result.Check.IsRight);
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
    }

    [Fact]
    public void ARevokedPasswordCannotBeRestored()
    {
        CreateVault(withDecoy: true);
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        limiter.ConfigureNowForTesting(Slowdown.Off, 0);
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        using var replacement = Pw("another secure passphrase");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        Assert.True(VaultStore.Load(_path).ChangePassword(main, replacement, limiter).IsRight);

        // Damage right after the change finds no copy at all, so the old password has nothing to restore.
        byte[] changed = File.ReadAllBytes(_path);
        Damage();
        Assert.False(VaultStore.CanRecover(_path));
        Assert.Throws<IOException>(() => VaultStore.RecoverSession(_path, main, limiter));
        File.WriteAllBytes(_path, changed);

        Assert.NotNull(VaultStore.Load(_path).Unlock(replacement)); // a new recovery copy, under the new password
        Assert.True(File.Exists(VaultStore.RecoveryPath(_path)));
        Damage();

        var revoked = VaultStore.RecoverSession(_path, main, limiter);
        Assert.Null(revoked.Session);
        Assert.Equal(CheckVerdict.Wrong, revoked.Check.Verdict);
        var other = VaultStore.RecoverSession(_path, duress, limiter);
        other.Session?.Dispose();
        Assert.True(other.Check.IsRight);
        Assert.Null(VaultStore.Load(_path).Unlock(main));
        Assert.NotNull(VaultStore.Load(_path).Unlock(replacement));
    }

    [Fact]
    public void DuressWipeRetiresTheRecoveryCopy()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        string recovery = VaultStore.RecoveryPath(_path);
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        Assert.True(File.Exists(recovery));
        Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
        Assert.True(File.Exists(recovery)); // a fresh copy, as a normal unlock leaves, without the wiped profile
        Assert.False(CopyOpensWith(recovery, main));
        Assert.True(CopyOpensWith(recovery, duress));
        Damage();
        var restored = VaultStore.RecoverSession(_path, main, limiter);
        Assert.Null(restored.Session);
        Assert.Equal(CheckVerdict.Wrong, restored.Check.Verdict);
        Assert.Null(VaultStore.Load(_path + ".replaced-recovery").Unlock(main));
    }

    [Fact]
    public void ARecoveryCopyHeldDuringADuressWipeIsNeverRestored()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        string recovery = VaultStore.RecoveryPath(_path);
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        AtomicReplace.CopyHeldForTesting.Value = c => string.Equals(c, recovery, StringComparison.OrdinalIgnoreCase);
        try
        {
            Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
        }
        finally
        {
            AtomicReplace.CopyHeldForTesting.Value = null;
        }

        Assert.True(File.Exists(recovery)); // another program holds it, so it waits
        Damage();
        Assert.False(VaultStore.CanRecover(_path));
        Assert.Throws<IOException>(() => VaultStore.RecoverSession(_path, main, limiter));
        VaultStore.FinishPendingDuressWork(_path);
        Assert.False(File.Exists(recovery));
        Assert.Equal(0, limiter.Failures);
    }

    [Fact]
    public void ADuressRecoveryThatCannotBeWrittenStillRetiresTheCopy()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        string recovery = VaultStore.RecoveryPath(_path);
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        string kept = _path + ".replaced-20260101-000000"; // a copy an earlier restore kept, real profile included
        File.Copy(_path, kept);
        Damage();
        Directory.CreateDirectory(_path + ".tmp"); // the restored vault cannot be written
        try
        {
            Exception? error = Record.Exception(() => VaultStore.RecoverSession(_path, duress, limiter));
            Assert.True(error is IOException or UnauthorizedAccessException, error?.ToString());
        }
        finally
        {
            Directory.Delete(_path + ".tmp");
        }

        Assert.False(File.Exists(kept));
        Assert.True(File.Exists(recovery)); // put back without the wiped profile, as a failed restore keeps it
        Assert.False(CopyOpensWith(recovery, main));
        Assert.True(CopyOpensWith(recovery, duress));
        Assert.Equal(0, limiter.Failures);
        VaultStore.ForgetPendingDuressWorkForTesting(_path); // as after a restart
        var restored = VaultStore.RecoverSession(_path, main, limiter);
        Assert.Null(restored.Session);
        Assert.Equal(CheckVerdict.Wrong, restored.Check.Verdict);
    }

    [Fact]
    public void ASaveSucceedsWhileTheRecoveryCopyIsHeld()
    {
        CreateVault(withDecoy: false);
        using var main = Pw("main-password-123");
        using OpenVault session = VaultStore.Load(_path).OpenSession(main)!;
        string recovery = VaultStore.RecoveryPath(_path);
        byte[] kept = File.ReadAllBytes(recovery);
        byte[] before = File.ReadAllBytes(_path);
        AtomicReplace.CopyHeldForTesting.Value = c => string.Equals(c, recovery, StringComparison.OrdinalIgnoreCase);
        try
        {
            session.Save();
        }
        finally
        {
            AtomicReplace.CopyHeldForTesting.Value = null;
        }

        Assert.NotEqual(before, File.ReadAllBytes(_path));
        Assert.Equal(kept, File.ReadAllBytes(recovery)); // the older generation stays until it can be replaced
        Assert.False(File.Exists(recovery + ".tmp"));
    }

    [Fact]
    public void TheFolderAfterADuressUnlockLooksLikeTheFolderAfterANormalUnlock()
    {
        string Trace(bool duressUnlock)
        {
            string vault = NewVaultInOwnFolder(decoyWipes: true);
            using var main = Pw("main-password-123");
            using var duress = Pw("duress-password-456");
            Assert.NotNull(VaultStore.Load(vault).Unlock(main)); // earlier use
            Assert.NotNull(VaultStore.Load(vault).Unlock(duressUnlock ? duress : main));
            string recovery = VaultStore.RecoveryPath(vault);
            if (duressUnlock)
            {
                Assert.Null(VaultStore.Load(vault).Unlock(main));
                Assert.False(CopyOpensWith(recovery, main));
            }

            return FolderTrace(vault);
        }

        string normal = Trace(duressUnlock: false);
        Assert.Contains(".replaced-recovery:", normal, StringComparison.Ordinal);
        Assert.Equal(normal, Trace(duressUnlock: true));
    }

    [Fact]
    public void AFailedDuressRestoreLeavesTheFolderOfAFailedNormalRestore()
    {
        string Trace(bool duressRestore)
        {
            string vault = NewVaultInOwnFolder(decoyWipes: true);
            var limiter = new AttemptLimiter(Path.Combine(Path.GetDirectoryName(vault)!, "attempts.json"));
            using var main = Pw("main-password-123");
            using var duress = Pw("duress-password-456");
            Assert.NotNull(VaultStore.Load(vault).Unlock(main));
            string recovery = VaultStore.RecoveryPath(vault);
            DateTime copyTime = new(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);
            File.SetLastWriteTimeUtc(recovery, copyTime);
            byte[] damaged = File.ReadAllBytes(vault);
            damaged[HeaderBytes] ^= 1;
            File.WriteAllBytes(vault, damaged);
            Directory.CreateDirectory(vault + ".tmp");
            try
            {
                Exception? error = Record.Exception(() => VaultStore.RecoverSession(vault, duressRestore ? duress : main, limiter));
                Assert.True(error is IOException or UnauthorizedAccessException, error?.ToString());
            }
            finally
            {
                Directory.Delete(vault + ".tmp");
            }

            Assert.Equal(copyTime, File.GetLastWriteTimeUtc(recovery));
            Assert.Equal(!duressRestore, CopyOpensWith(recovery, main));
            return FolderTrace(vault, compareSlots: false); // the live file is damaged, so its slots say nothing
        }

        Assert.Equal(Trace(duressRestore: false), Trace(duressRestore: true));
    }

    [Fact]
    public void AFailedDuressRestoreOverwritesTheWipedSlotInTheDamagedFile()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        int mainSlot;
        using (OpenedSlot opened = VaultImage.Deserialize(File.ReadAllBytes(_path)).TryOpen(main)!)
        {
            mainSlot = opened.SlotIndex;
        }

        Damage();
        byte[] before = File.ReadAllBytes(_path);
        DateTime time = File.GetLastWriteTimeUtc(_path);
        Directory.CreateDirectory(_path + ".tmp"); // the restored vault cannot be written
        try
        {
            Exception? error = Record.Exception(() => VaultStore.RecoverSession(_path, duress, limiter));
            Assert.True(error is IOException or UnauthorizedAccessException, error?.ToString());
        }
        finally
        {
            Directory.Delete(_path + ".tmp");
        }

        // The pending wipe is memory only: after a restart the damaged file must not still hold the real slot.
        byte[] after = File.ReadAllBytes(_path);
        Assert.Equal(before.Length, after.Length);
        Assert.Equal(time, File.GetLastWriteTimeUtc(_path));
        (int offset, int length) = VaultImage.SlotRange(mainSlot);
        Assert.False(before.AsSpan(offset, length).SequenceEqual(after.AsSpan(offset, length)));
        (int otherOffset, int otherLength) = VaultImage.SlotRange(1 - mainSlot);
        Assert.True(before.AsSpan(otherOffset, otherLength).SequenceEqual(after.AsSpan(otherOffset, otherLength)));
        Assert.True(before.AsSpan(0, HeaderBytes).SequenceEqual(after.AsSpan(0, HeaderBytes)));
    }

    [Fact]
    public void AFailedNormalRestoreLeavesTheDamagedFileAsItWas()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        using var main = Pw("main-password-123");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        Damage();
        byte[] before = File.ReadAllBytes(_path);
        Directory.CreateDirectory(_path + ".tmp");
        try
        {
            Assert.NotNull(Record.Exception(() => VaultStore.RecoverSession(_path, main, limiter)));
        }
        finally
        {
            Directory.Delete(_path + ".tmp");
        }

        Assert.Equal(before, File.ReadAllBytes(_path));
    }

    [Theory]
    [InlineData(3)]
    [InlineData(255)]
    public void AFileWithoutTheMagicIsDamagedWhateverItsFifthByte(byte fifth)
    {
        CreateVault(withDecoy: false);
        using var main = Pw("main-password-123");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main)); // a recovery copy now exists
        byte[] junk = new byte[64];
        junk[4] = fifth;
        File.WriteAllBytes(_path, junk);
        Assert.True(VaultStore.CanRecover(_path)); // not "Update Xrypt": the recovery copy is offered

        // A real vault of a newer format is still never replaced.
        byte[] newer = File.ReadAllBytes(VaultStore.RecoveryPath(_path));
        newer[4] = fifth;
        File.WriteAllBytes(_path, newer);
        Assert.False(VaultStore.CanRecover(_path));
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        Assert.Contains("Update Xrypt", Assert.Throws<IOException>(() => VaultStore.RecoverSession(_path, main, limiter)).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void APasswordChangeOnAHostileHeaderStopsBeforeAnyDerivation()
    {
        CreateVault(withDecoy: true);
        byte[] bytes = File.ReadAllBytes(_path);
        // 1 GiB and 2 passes: within the unlock total (four derivations), beyond it for a change (eight).
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(8), 1024 * 1024);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(12), 2);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(6), VaultImage.HeaderCheck(bytes));
        int body = bytes.Length - 16;
        System.Security.Cryptography.SHA256.HashData(bytes.AsSpan(0, body)).AsSpan(0, 16).CopyTo(bytes.AsSpan(body));
        File.WriteAllBytes(_path, bytes);

        VaultStore store = VaultStore.Load(_path); // an unlock is still allowed
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        using var main = Pw("main-password-123");
        using var next = Pw("a fresh passphrase 1");
        var watch = System.Diagnostics.Stopwatch.StartNew();
        Assert.Throws<InvalidOperationException>(() => store.ChangePassword(main, next, limiter));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(1), watch.Elapsed.ToString());
        Assert.Equal(0, limiter.Failures);
        Assert.Equal(bytes, File.ReadAllBytes(_path));
    }

    [Fact]
    public void ADelayedWipeWrittenByASaveLeavesTheTraceOfANormalSave()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        OpenVault? session;
        Directory.CreateDirectory(_path + ".tmp"); // the wipe cannot be written at unlock
        try
        {
            session = VaultStore.Load(_path).OpenSession(duress);
        }
        finally
        {
            Directory.Delete(_path + ".tmp");
        }

        Assert.NotNull(session);
        using (session)
        {
            session!.Save(); // writes the pending wipe
        }

        string recovery = VaultStore.RecoveryPath(_path);
        Assert.Null(VaultStore.Load(_path).Unlock(main));
        Assert.True(File.Exists(recovery));
        Assert.False(CopyOpensWith(recovery, main));
        string trace = FolderTrace(_path);
        Assert.Contains(".replaced-recovery:", trace, StringComparison.Ordinal);
        Assert.Contains("|0|", trace, StringComparison.Ordinal);
    }

    [Fact]
    public void AnImageOfTheFolderDoesNotShowWhichSlotWasUsedLast()
    {
        CreateVault(withDecoy: true);
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        string recovery = VaultStore.RecoveryPath(_path);
        Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
        Assert.Equal(File.ReadAllBytes(_path), File.ReadAllBytes(recovery));
        using (OpenVault session = VaultStore.Load(_path).OpenSession(main)!)
        {
            Assert.Equal(File.ReadAllBytes(_path), File.ReadAllBytes(recovery));
            session.Save();
        }

        // A slot that differed would be the one of the password used last, whoever holds the other one.
        Assert.Equal(File.ReadAllBytes(_path), File.ReadAllBytes(recovery));

        Damage();
        var limiter = new AttemptLimiter(_path + ".attempts.json");
        VaultStore.RecoverSession(_path, main, limiter).Session!.Dispose();
        Assert.Equal(File.ReadAllBytes(_path), File.ReadAllBytes(recovery));
    }

    [Fact]
    public void AWipeRemovesTheCopiesBeforeItUsesUpItsFlag()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        string kept = _path + ".replaced-20260101-000000";
        File.Copy(_path, kept);
        byte[] before = File.ReadAllBytes(_path);
        var vaultWhenShredded = new List<bool>();
        AtomicReplace.CopyHeldForTesting.Value = copy =>
        {
            vaultWhenShredded.Add(File.ReadAllBytes(_path).SequenceEqual(before));
            return false;
        };
        try
        {
            Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
        }
        finally
        {
            AtomicReplace.CopyHeldForTesting.Value = null;
        }

        // Stopped at this moment, the vault still has the flag, so the next use of the password finishes the wipe.
        Assert.True(vaultWhenShredded.Count >= 2);
        Assert.True(vaultWhenShredded[0] && vaultWhenShredded[1]);
        Assert.False(File.Exists(kept));
        Assert.False(CopyOpensWith(_path, main));
        Assert.False(CopyOpensWith(VaultStore.RecoveryPath(_path), main));
    }

    [Fact]
    public void AMissingVaultIsRestoredFromItsCopy()
    {
        CreateVault(withDecoy: false);
        using var main = Pw("main-password-123");
        using var wrong = Pw("not the password");
        Assert.False(VaultStore.IsMissingWithRecovery(_path));
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        Assert.False(VaultStore.IsMissingWithRecovery(_path));
        File.Delete(_path);
        Assert.True(VaultStore.IsMissingWithRecovery(_path));

        var limiter = new AttemptLimiter(_path + ".attempts.json");
        Assert.Equal(CheckVerdict.Wrong, VaultStore.RecoverSession(_path, wrong, limiter).Check.Verdict);
        Assert.False(File.Exists(_path));
        using (OpenVault session = VaultStore.RecoverSession(_path, main, limiter).Session!)
        {
            Assert.Equal("real seed words", session.Profile.Wallets[0].Mnemonic);
        }

        Assert.True(VaultStore.Load(_path).CheckPassword(main));
        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(_path)!, Path.GetFileName(_path) + ".replaced-2*"));
        Assert.False(VaultStore.IsMissingWithRecovery(_path));
    }

    [Fact]
    public void ARestoreRemovesTheCopiesBeforeItUsesUpTheFlag()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        string recovery = VaultStore.RecoveryPath(_path), kept = _path + ".replaced-20260101-000000";
        byte[] copy = File.ReadAllBytes(recovery);
        File.Copy(_path, kept);
        Damage();
        var vaultWhenShredded = new List<bool>();
        AtomicReplace.CopyHeldForTesting.Value = shredded =>
        {
            vaultWhenShredded.Add(File.ReadAllBytes(_path).SequenceEqual(copy));
            return false;
        };
        try
        {
            using OpenVault? decoy = VaultStore.RecoverSession(_path, duress, new AttemptLimiter(_path + ".attempts.json")).Session;
            Assert.Equal("decoy seed words", decoy!.Profile.Wallets[0].Mnemonic);
        }
        finally
        {
            AtomicReplace.CopyHeldForTesting.Value = null;
        }

        // Three copies hold the real profile: the earlier one, the damaged file and the recovery copy. Stopped at any of
        // them, the restored vault still has the flag.
        Assert.True(vaultWhenShredded.Count >= 3);
        Assert.Equal([true, true, true], vaultWhenShredded.Take(3));
        Assert.Equal([Path.GetFileName(recovery)], Directory.GetFiles(Path.GetDirectoryName(_path)!, Path.GetFileName(_path) + ".replaced-*").Select(Path.GetFileName));
        Assert.Equal(File.ReadAllBytes(_path), File.ReadAllBytes(recovery));
        Assert.False(CopyOpensWith(_path, main));
    }

    [Theory]
    [InlineData(0)] // one byte flipped
    [InlineData(1)] // a block of zeros
    [InlineData(2)] // an earlier version of the vault, damaged in its checksum
    public void AFailedDuressRestoreLeavesTheTwoFilesDifferentWhereTheyWere(int damage)
    {
        List<int>[] places = [.. new[] { false, true }.Select(duressRestore =>
        {
            string vault = NewVaultInOwnFolder(decoyWipes: true);
            using var main = Pw("main-password-123");
            using var duress = Pw("duress-password-456");
            byte[] earlier = File.ReadAllBytes(vault);
            Assert.NotNull(VaultStore.Load(vault).Unlock(main));
            byte[] damaged = File.ReadAllBytes(vault);
            int mainSlot;
            using (OpenedSlot opened = VaultImage.Deserialize(damaged).TryOpen(main)!)
            {
                mainSlot = opened.SlotIndex;
            }

            (int slot, int length) = VaultImage.SlotRange(mainSlot);
            byte[] real = damaged[slot..(slot + length)];
            if (damage == 0)
            {
                damaged[slot + 5000] ^= 0x10;
            }
            else if (damage == 1)
            {
                damaged.AsSpan(slot + 4096, 4096).Clear();
            }
            else
            {
                damaged = earlier;
                damaged[^1] ^= 1;
            }

            File.WriteAllBytes(vault, damaged);
            Directory.CreateDirectory(vault + ".tmp"); // the restored vault cannot be written
            Assert.NotNull(Record.Exception(() => VaultStore.RecoverSession(vault, duressRestore ? duress : main, new AttemptLimiter(vault + ".attempts.json"))));
            Directory.Delete(vault + ".tmp");
            byte[] left = File.ReadAllBytes(vault), copy = File.ReadAllBytes(VaultStore.RecoveryPath(vault));
            if (duressRestore)
            {
                Assert.InRange(left.AsSpan(slot, length).ToArray().Zip(real).Count(p => p.First == p.Second && p.First != 0), 0, length / 64);
                Assert.InRange(left.AsSpan(slot, length).ToArray().Zip(damaged.AsSpan(slot, length).ToArray()).Count(p => p.First == p.Second && p.First != 0), 0, length / 64);
            }

            Assert.Throws<InvalidDataException>(() => VaultImage.Deserialize(left)); // still damaged
            return Enumerable.Range(0, left.Length).Where(i => left[i] != copy[i]).Select(i => i < slot || i >= slot + length ? i - left.Length : i - slot).ToList();
        })];

        // An earlier version differs by chance in all but about one byte in 256, and so do the random bytes.
        Assert.InRange(Math.Abs(places[0].Count - places[1].Count), 0, damage == 0 ? 0 : damage == 1 ? 60 : 400);
        if (damage == 0)
        {
            Assert.Equal(places[0].Where(i => i >= 0), places[1].Where(i => i >= 0));
        }
    }

    /// <summary>The wipe could not be written at the unlock, so the exit writes it. The copy then follows as after any
    /// save.</summary>
    [Fact]
    public void AWipeWrittenAtExitLeavesACopyEqualToTheVault()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        Directory.CreateDirectory(_path + ".tmp"); // nothing can be written
        Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
        Assert.True(CopyOpensWith(_path, main));
        Directory.Delete(_path + ".tmp");
        VaultStore.FinishPendingDuressWork(_path);
        Assert.False(CopyOpensWith(_path, main));
        Assert.Equal(File.ReadAllBytes(_path), File.ReadAllBytes(VaultStore.RecoveryPath(_path)));
    }

    /// <summary>A stop between the two steps leaves the new vault under its temporary name. The copy already has its dated name
    /// then, so the next start does not take it for what the new vault displaced.</summary>
    [Theory]
    [InlineData("whole")]
    [InlineData("damaged")]
    [InlineData("newer")]
    public void TheCopyOfAMissingVaultIsKeptWhateverItsState(string state)
    {
        CreateVault(withDecoy: false);
        using var main = Pw("main-password-123");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        File.Delete(_path);
        string recovery = VaultStore.RecoveryPath(_path);
        byte[] copy = File.ReadAllBytes(recovery);
        copy[state == "newer" ? 4 : 900] ^= state == "whole" ? (byte)0 : (byte)0x40;
        File.WriteAllBytes(recovery, copy);

        // The new vault cannot be written: the copy has its name again, and the lock screen can still offer it.
        using var next = Pw("another secure passphrase");
        Directory.CreateDirectory(_path + ".tmp");
        Assert.NotNull(Record.Exception(() => VaultStore.Create(_path, next, Secrets("new seed words"), argon: FastArgon)));
        Directory.Delete(_path + ".tmp");
        Assert.Equal(copy, File.ReadAllBytes(recovery));
        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(_path)!, Path.GetFileName(_path) + ".replaced-2*"));

        VaultStore.Create(_path, next, Secrets("new seed words"), argon: FastArgon);
        Assert.NotNull(VaultStore.Load(_path).Unlock(next));
        string kept = Assert.Single(Directory.GetFiles(Path.GetDirectoryName(_path)!, Path.GetFileName(_path) + ".replaced-2*"));
        Assert.Equal(copy, File.ReadAllBytes(kept));
        File.Delete(kept);
    }

    [Fact]
    public void TheCopyIsRenamedBeforeTheNewVaultIsWritten()
    {
        CreateVault(withDecoy: false);
        using var main = Pw("main-password-123");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        File.Delete(_path);
        Assert.True(VaultStore.IsLockedHere(_path));
        using var wrong = Pw("not the password");
        Assert.True(VaultStore.LoadForPasswordCheck(_path).CheckPassword(main)); // the gate before Settings asks the copy
        Assert.False(VaultStore.LoadForPasswordCheck(_path).CheckPassword(wrong));
        Assert.False(File.Exists(_path));

        string kept = VaultStore.KeepRecoveryOfMissingVault(_path)!;
        Assert.False(VaultStore.IsLockedHere(_path));
        string made = _path + ".made";
        using var next = Pw("another secure passphrase");
        VaultStore.Create(made, next, Secrets("new seed words"), argon: FastArgon);
        File.Move(made, _path + ".tmp"); // stopped here
        VaultStore.RecoverInterruptedSwap(_path);
        Assert.NotNull(VaultStore.Load(_path).Unlock(next));
        Assert.True(CopyOpensWith(kept, main));
        File.Delete(kept);
    }

    [Fact]
    public void ANewVaultKeepsTheCopyOfAMissingOne()
    {
        CreateVault(withDecoy: false);
        using var main = Pw("main-password-123");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        File.Delete(_path);
        using var next = Pw("another secure passphrase");
        VaultStore.Create(_path, next, Secrets("new seed words"), argon: FastArgon);
        Assert.NotNull(VaultStore.Load(_path).Unlock(next)); // writes the recovery copy of the new vault
        string kept = Assert.Single(Directory.GetFiles(Path.GetDirectoryName(_path)!, Path.GetFileName(_path) + ".replaced-2*"));
        try
        {
            Assert.True(CopyOpensWith(kept, main));
            Assert.False(CopyOpensWith(VaultStore.RecoveryPath(_path), main));
        }
        finally
        {
            File.Delete(kept);
        }
    }

    [Fact]
    public void AFailedDuressRestoreStillOffersTheCopyAsAFailedNormalOneDoes()
    {
        foreach (bool duressRestore in new[] { false, true })
        {
            string vault = NewVaultInOwnFolder(decoyWipes: true);
            using var main = Pw("main-password-123");
            using var duress = Pw("duress-password-456");
            Assert.NotNull(VaultStore.Load(vault).Unlock(main));
            byte[] damaged = File.ReadAllBytes(vault);
            damaged[HeaderBytes] ^= 1;
            File.WriteAllBytes(vault, damaged);
            var limiter = new AttemptLimiter(vault + ".attempts.json");
            Directory.CreateDirectory(vault + ".tmp"); // the restored vault cannot be written
            Assert.NotNull(Record.Exception(() => VaultStore.RecoverSession(vault, duressRestore ? duress : main, limiter)));
            Directory.Delete(vault + ".tmp");
            Assert.True(VaultStore.CanRecover(vault)); // a button that went away would show that a wipe happened

            if (duressRestore)
            {
                // The wipe holds in the running program, and the decoy still opens.
                Assert.Equal(CheckVerdict.Wrong, VaultStore.RecoverSession(vault, main, limiter).Check.Verdict);
                using OpenVault? decoy = VaultStore.RecoverSession(vault, duress, limiter).Session;
                Assert.Equal("decoy seed words", decoy!.Profile.Wallets[0].Mnemonic);
            }
        }
    }

    [Fact]
    public void ACopyThatStillHoldsAWipedProfileIsNotOffered()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        using var main = Pw("main-password-123");
        using var duress = Pw("duress-password-456");
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        string recovery = VaultStore.RecoveryPath(_path);
        AtomicReplace.CopyHeldForTesting.Value = c => string.Equals(c, recovery, StringComparison.OrdinalIgnoreCase);
        try
        {
            Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
        }
        finally
        {
            AtomicReplace.CopyHeldForTesting.Value = null;
        }

        Assert.True(CopyOpensWith(recovery, main)); // it could not be shredded yet
        Damage();
        Assert.False(VaultStore.CanRecover(_path));
        VaultStore.FinishPendingDuressWork(_path);
        Assert.False(File.Exists(recovery) && CopyOpensWith(recovery, main));
    }

    /// <summary>Creates a vault named wallets.dat alone in a new folder below this test's file name.</summary>
    private string NewVaultInOwnFolder(bool decoyWipes)
    {
        string dir = _path + ".dir-" + Guid.NewGuid().ToString("N")[..8];
        Directory.CreateDirectory(dir);
        _folders.Add(dir);
        string vault = Path.Combine(dir, "wallets.dat");
        using var mp = Pw("main-password-123");
        using var dp = Pw("duress-password-456");
        VaultStore.Create(vault, mp, Secrets("real seed words"), dp, Secrets("decoy seed words", decoyWipes), FastArgon);
        return vault;
    }

    private readonly List<string> _folders = [];

    /// <summary>Describes what the folder shows about the vault: each file beside it (name and size), how many slots
    /// differ between the recovery copy and the vault, and the order of their modification times.</summary>
    private static string FolderTrace(string vault, bool compareSlots = true)
    {
        string dir = Path.GetDirectoryName(vault)!;
        string name = Path.GetFileName(vault);
        var files = new DirectoryInfo(dir).EnumerateFiles(name + "*")
            .OrderBy(f => f.Name, StringComparer.Ordinal)
            .Select(f => $"{f.Name[name.Length..]}:{f.Length}");
        string recovery = VaultStore.RecoveryPath(vault);
        if (!File.Exists(recovery) || !compareSlots)
        {
            return string.Join(",", files) + "|-|-";
        }

        byte[] copy = File.ReadAllBytes(recovery);
        byte[] live = File.ReadAllBytes(vault);
        int changed = Enumerable.Range(0, VaultImage.SlotCount).Count(i =>
            !copy.AsSpan(HeaderBytes + (i * SlotBytes), SlotBytes).SequenceEqual(live.AsSpan(HeaderBytes + (i * SlotBytes), SlotBytes)));
        // Every write sets the vault's time first (its temporary file) and the copy's after it. File times can be as
        // coarse as a few milliseconds, so equal times count as that order too.
        string order = File.GetLastWriteTimeUtc(recovery) >= File.GetLastWriteTimeUtc(vault) ? "copy-not-older" : "copy-older";
        return string.Join(",", files) + $"|{changed}|{order}";
    }

    /// <summary>Returns whether <paramref name="password"/> opens a slot of the vault file at <paramref name="file"/>.</summary>
    private static bool CopyOpensWith(string file, PinnedSecret password)
    {
        var hit = VaultImage.Deserialize(File.ReadAllBytes(file)).TryUnlock(password);
        hit?.plaintext.Dispose();
        return hit is not null;
    }

    /// <summary>Damages the live vault so that it reads as damaged and the recovery copy can be offered.</summary>
    private void Damage()
    {
        byte[] damaged = File.ReadAllBytes(_path);
        damaged[HeaderBytes] ^= 1;
        File.WriteAllBytes(_path, damaged);
        Assert.Throws<InvalidDataException>(() => VaultStore.Load(_path));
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
        foreach (string folder in _folders)
        {
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch
            {
                // Only temporary files are involved.
            }
        }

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
