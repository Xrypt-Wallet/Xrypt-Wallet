using System.Text;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks the vault file container: slot round trips, fixed size and header validation.</summary>
public class VaultImageTests
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    [Fact]
    public void SlotsSurviveSerializeRoundTrip()
    {
        var file = VaultImage.CreateEmpty(FastArgon);
        using (var a = Pw("alpha-pass"))
        using (var b = Pw("bravo-pass"))
        {
            file.WriteSlot(0, a, Encoding.UTF8.GetBytes("real-payload"));
            file.WriteSlot(1, b, Encoding.UTF8.GetBytes("decoy-payload"));
        }

        byte[] bytes = file.Serialize();
        VaultImage reloaded = VaultImage.Deserialize(bytes);

        using (var a = Pw("alpha-pass"))
        {
            var hit = reloaded.TryUnlock(a);
            Assert.NotNull(hit);
            Assert.Equal("real-payload", Encoding.UTF8.GetString(hit!.Value.plaintext.Span));
            hit.Value.plaintext.Dispose();
        }

        using (var wrong = Pw("nope"))
        {
            Assert.Null(reloaded.TryUnlock(wrong));
        }
    }

    [Fact]
    public void FileSizeDoesNotDependOnPayload()
    {
        var file = VaultImage.CreateEmpty(FastArgon);
        using (var a = Pw("x"))
        {
            file.WriteSlot(0, a, Encoding.UTF8.GetBytes("tiny"));
        }
        // Slot 1 is still random filler, and the serialized size is the same either way.
        int withOneSlot = file.Serialize().Length;

        using (var b = Pw("y"))
        {
            file.WriteSlot(1, b, Encoding.UTF8.GetBytes(new string('z', 2000)));
        }
        int withTwoSlots = file.Serialize().Length;

        Assert.Equal(withOneSlot, withTwoSlots);
    }

    [Fact]
    public void PayloadLargerThanSlotIsRejected()
    {
        var file = VaultImage.CreateEmpty(FastArgon);
        using var a = Pw("x");
        byte[] tooBig = new byte[VaultImage.PaddedPlaintextBytes]; // leaves no room for the 4-byte length prefix
        Assert.Throws<ArgumentException>(() => file.WriteSlot(0, a, tooBig));
    }

    [Fact]
    public void WrongMagicIsRejected()
    {
        byte[] bytes = VaultImage.CreateEmpty(FastArgon).Serialize();
        bytes[0] ^= 0xFF;
        Assert.Throws<InvalidDataException>(() => VaultImage.Deserialize(bytes));
    }

    [Fact]
    public void ShortenedFileIsRejected()
    {
        byte[] bytes = VaultImage.CreateEmpty(FastArgon).Serialize();
        byte[] shorter = bytes[..^1];
        Assert.Throws<InvalidDataException>(() => VaultImage.Deserialize(shorter));
    }

    [Fact]
    public void AlteredKdfMemoryIsRejected()
    {
        byte[] bytes = VaultImage.CreateEmpty(FastArgon).Serialize();
        // argonMem sits at offset 8, after magic (4), version (1), slot count (1) and the header check (2). An absurd value goes there.
        bytes[8] = 0xFF; bytes[9] = 0xFF; bytes[10] = 0xFF; bytes[11] = 0xFF;
        Assert.Throws<InvalidDataException>(() => VaultImage.Deserialize(bytes));
    }

    [Fact]
    public void AnyChangedHeaderByteIsRejectedBeforeAPasswordIsTried()
    {
        byte[] bytes = VaultImage.CreateEmpty(FastArgon).Serialize();
        Assert.NotNull(VaultImage.Deserialize(bytes));
        for (int i = 0; i < 20; i++)
        {
            for (int bit = 0; bit < 8; bit++)
            {
                byte[] flipped = (byte[])bytes.Clone();
                flipped[i] ^= (byte)(1 << bit);
                Assert.Throws<InvalidDataException>(() => VaultImage.Deserialize(flipped));
            }
        }
    }

    [Fact]
    public void ChangedKdfSettingsWithARecomputedCheckParse()
    {
        // Someone who edits the header and recomputes the check gets a file that parses; the key derived under the
        // new settings then fails every tag, which is the documented "both passwords fail" outcome.
        byte[] bytes = VaultImage.CreateEmpty(FastArgon).Serialize();
        bytes[12]++;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(6), VaultImage.HeaderCheck(bytes));
        Assert.Throws<InvalidDataException>(() => VaultImage.Deserialize(bytes));
        System.Security.Cryptography.SHA256.HashData(bytes.AsSpan(0, bytes.Length - 16)).AsSpan(0, 16).CopyTo(bytes.AsSpan(^16));
        VaultImage image = VaultImage.Deserialize(bytes);
        Assert.NotEqual(FastArgon, image.Argon);
    }
}

/// <summary>Checks the bounds on Argon2 settings read from a vault header.</summary>
public class Argon2ParameterTests
{
    [Theory]
    [InlineData(1024, 4, 4)]        // memory too low
    [InlineData(5_000_000, 4, 4)]   // memory too high
    [InlineData(65_536, 1, 4)]      // iterations too low
    [InlineData(65_536, 4, 0)]      // parallelism too low
    public void OutOfRangeParametersThrow(int mem, int it, int par)
    {
        var p = new VaultCipher.Argon2Parameters(mem, it, par);
        Assert.Throws<ArgumentOutOfRangeException>(() => p.Validate());
    }

    [Fact]
    public void DefaultParametersPassValidation()
    {
        VaultCipher.Argon2Parameters.Default.Validate(); // passes when it does not throw
    }

    /// <summary>The separate bounds alone would admit 4 GiB by 64 passes, and an unlock derives up to four keys, so memory
    /// multiplied by passes is capped at 8 GiB, eight times the default.</summary>
    [Theory]
    [InlineData(1_048_577, 2, 1)]
    [InlineData(4_194_304, 64, 1)]
    [InlineData(4_194_304, 3, 4)]
    [InlineData(2_097_153, 4, 4)]
    [InlineData(262_145, 32, 4)]
    public void ExcessiveTotalWorkThrows(int mem, int it, int par) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new VaultCipher.Argon2Parameters(mem, it, par).Validate());

    [Theory]
    [InlineData(262_144, 4, 4)]    // the setting the app writes
    [InlineData(19_456, 2, 1)]     // the smallest accepted
    [InlineData(1_048_576, 8, 1)]  // independent derivation, not a full vault unlock
    [InlineData(262_144, 32, 4)]
    [InlineData(19_456, 64, 64)]
    public void WorkWithinBoundPassesValidation(int mem, int it, int par) =>
        new VaultCipher.Argon2Parameters(mem, it, par).Validate();

    [Fact]
    public void UnlockLimitIncludesEverySlotAndBothPasswordForms()
    {
        VaultImage.ValidateUnlockWork(VaultCipher.Argon2Parameters.Default);
        VaultImage.ValidateUnlockWork(new(1_048_576, 2, 4));
        Assert.Throws<ArgumentOutOfRangeException>(() => VaultImage.ValidateUnlockWork(new(1_048_576, 3, 4)));
        Assert.Throws<ArgumentOutOfRangeException>(() => VaultImage.ValidateUnlockWork(new(262_145, 8, 4)));
    }

    [Fact]
    public void ChangeLimitCoversEveryDerivationOfAPasswordChange()
    {
        Assert.Equal(8, VaultImage.ChangeDerivations); // unlock 4, other slot 3 forms, new key 1
        VaultImage.ValidateChangeWork(VaultCipher.Argon2Parameters.Default); // the setting the app writes fits exactly
        VaultImage.ValidateChangeWork(new(19_456, 2, 1));
        Assert.Throws<InvalidOperationException>(() => VaultImage.ValidateChangeWork(new(1_048_576, 2, 4)));
        Assert.Throws<InvalidOperationException>(() => VaultImage.ValidateChangeWork(new(262_145, 4, 4)));
    }

    [Fact]
    public void HeaderDemandingHugeWorkOrWithAWrongCheckIsRejected()
    {
        byte[] bytes = VaultImage.CreateEmpty(new VaultCipher.Argon2Parameters(19_456, 2, 1)).Serialize();
        byte[] heavy = (byte[])bytes.Clone();
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(heavy.AsSpan(8), 4 * 1024 * 1024);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(heavy.AsSpan(12), 64);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(heavy.AsSpan(6), VaultImage.HeaderCheck(heavy)); // valid check, absurd work
        Assert.Throws<InvalidDataException>(() => VaultImage.Deserialize(heavy));

        Assert.NotNull(VaultImage.Deserialize(bytes));
        foreach (int reserved in new[] { 6, 7 })
        {
            byte[] odd = (byte[])bytes.Clone();
            odd[reserved] = 1;
            Assert.Throws<InvalidDataException>(() => VaultImage.Deserialize(odd));
        }
    }
}

/// <summary>Checks that password buffers wipe their source and refuse use after disposal.</summary>
public class PinnedSecretTests
{
    [Fact]
    public void FromPasswordWipesSourceCharacters()
    {
        char[] chars = "hunter2".ToCharArray();
        using PinnedSecret buf = PinnedSecret.FromPassword(chars);

        Assert.All(chars, c => Assert.Equal('\0', c));
        Assert.Equal(Encoding.UTF8.GetBytes("hunter2"), buf.ToArray());
    }

    [Fact]
    public void AccessAfterDisposeThrows()
    {
        var buf = new PinnedSecret(16);
        buf.Dispose();
        Assert.Throws<ObjectDisposedException>(() => buf.Span.ToArray());
    }
}

/// <summary>Checks the password strength estimate against common patterns and genuine passphrases.</summary>
public class PasswordStrengthTests
{
    [Fact]
    public void EmptyPasswordRatesEmpty() =>
        Assert.Equal(StrengthLevel.Empty, PasswordStrength.Evaluate("").level);

    [Fact]
    public void ShortSimplePasswordRatesWeak()
    {
        StrengthLevel level = PasswordStrength.Evaluate("abcd").level;
        Assert.True(level is StrengthLevel.VeryWeak or StrengthLevel.Weak);
    }

    [Fact]
    public void LongComplexPasswordRatesStrong()
    {
        StrengthLevel level = PasswordStrength.Evaluate("Tr0ub4dour&3xploreLongPhrase!").level;
        Assert.True(level is StrengthLevel.Strong or StrengthLevel.VeryStrong);
    }

    [Theory]
    [InlineData("password")]
    [InlineData("Password123!")]   // a common word with the usual suffix
    [InlineData("Monero2026")]
    [InlineData("aaaaaaaaaaaa")]   // repeats
    [InlineData("12345678")]       // sequence
    [InlineData("abcdefghijk")]
    [InlineData("qwertyuiop")]     // keyboard run
    [InlineData("9876543210")]     // descending
    [InlineData("11111111")]
    [InlineData("!password1")]     // decoration at the front is trimmed as well
    [InlineData("2026Monero!")]
    [InlineData("#1letmein")]
    public void CommonPatternsRateVeryWeak(string pw) =>
        Assert.Equal(StrengthLevel.VeryWeak, PasswordStrength.Evaluate(pw).level);

    [Theory]
    [InlineData("correct horse battery staple")]
    [InlineData("vT9#mQ2!xL4p")]
    [InlineData("granite-otter-lantern-41")]
    public void GenuinePassphrasesRateAtLeastFair(string pw) =>
        Assert.True(PasswordStrength.Evaluate(pw).level >= StrengthLevel.Fair);

    [Fact]
    public void PatternScoresBelowRandomTextOfSameShape()
    {
        double pattern = PasswordStrength.Evaluate("abcdefgh1234").bitsEstimate;
        double random = PasswordStrength.Evaluate("hqzbwmte7391").bitsEstimate;
        Assert.True(pattern < random / 2, $"pattern {pattern:0} vs random {random:0}");
    }
}

/// <summary>Checks that creating a vault never replaces one that appeared while the keys were derived, which takes
/// seconds of Argon2 after the check that no vault existed.</summary>
public sealed class VaultCreateRaceTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"xrtrace_{Guid.NewGuid():N}.dat");

    public void Dispose()
    {
        foreach (string p in new[] { _path, _path + ".tmp" })
        {
            try { File.Delete(p); } catch (IOException) { }
        }
    }

    private static Vault.WalletCredentials Wallet(string words) => new()
    {
        Network = Vault.MoneroNetwork.Stagenet,
        Mnemonic = words,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = "ABCDEF",
    };

    [Fact]
    public void VaultAppearingDuringDerivationIsNotReplaced()
    {
        byte[] other = Encoding.UTF8.GetBytes("another copy's vault");
        try
        {
            VaultStore.BeforeCreatePlacedForTesting.Value = path => File.WriteAllBytes(path, other);
            using PinnedSecret main = PinnedSecret.FromPassword("main-password-123".ToCharArray());
            var ex = Assert.Throws<IOException>(() => VaultStore.Create(_path, main, Wallet("real seed words"), argon: new(19_456, 2, 1)));
            Assert.Contains("already exists", ex.Message, StringComparison.Ordinal);
        }
        finally
        {
            VaultStore.BeforeCreatePlacedForTesting.Value = null;
        }

        Assert.Equal(other, File.ReadAllBytes(_path));
        Assert.False(File.Exists(_path + ".tmp"));

        // With nothing in the way, creation succeeds normally.
        File.Delete(_path);
        using PinnedSecret again = PinnedSecret.FromPassword("main-password-123".ToCharArray());
        VaultStore.Create(_path, again, Wallet("real seed words"), argon: new(19_456, 2, 1));
        using PinnedSecret open = PinnedSecret.FromPassword("main-password-123".ToCharArray());
        Assert.Equal("real seed words", VaultStore.Load(_path).Unlock(open)?.Secrets.Mnemonic);
    }
}
