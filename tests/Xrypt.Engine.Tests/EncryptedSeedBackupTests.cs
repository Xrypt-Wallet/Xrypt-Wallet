using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>The encrypted seed backup: it round-trips, refuses a wrong passphrase and any changed byte with one answer,
/// holds nothing readable in the clear, and follows the layout PUBLIC-API.md documents, so it can be opened without the
/// program. A cheap Argon2 setting (the smallest the vault allows) keeps the byte-by-byte checks quick; the layout holds
/// the same at the real cost.</summary>
public class EncryptedSeedBackupTests
{
    private const string Words =
        "tavern piety mobile ruling tuxedo kidneys jubilee ahead hairy pairing pawnshop bamboo "
        + "yearbook ordinary vulture eggs lexicon shipped sidekick jaunt amaze tasked enmity enigma tavern";

    // A made-up main address, to look for in the file.
    private const string Address = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge";

    private static readonly VaultCipher.Argon2Parameters Cheap = new(MemoryKib: 19_456, Iterations: 2, Parallelism: 1);

    private static PinnedSecret Password(string text) => PinnedSecret.FromPassword(text.ToCharArray());

    private static byte[] Plain(ulong height = 3_150_000, bool needsPassphrase = false) =>
        Encoding.UTF8.GetBytes(SeedBackupText.Format(Words, height, MoneroNetwork.Stagenet, needsPassphrase, new DateTime(2026, 12, 12, 8, 30, 0, DateTimeKind.Utc)));

    private static byte[] Seal(string password = "a long passphrase, kept apart", MoneroNetwork network = MoneroNetwork.Stagenet, byte[]? plain = null)
    {
        using PinnedSecret key = Password(password);
        return EncryptedSeedBackup.Seal(key, plain ?? Plain(), network, Cheap);
    }

    [Fact]
    public void RoundTripsTheBackupText()
    {
        byte[] file = Seal();
        using PinnedSecret key = Password("a long passphrase, kept apart");
        using PinnedSecret? opened = EncryptedSeedBackup.TryOpen(key, file, out MoneroNetwork network);
        Assert.NotNull(opened);
        Assert.Equal(MoneroNetwork.Stagenet, network);
        Assert.Equal(Plain(), opened!.Span.ToArray());

        SeedBackupText.Content? content = SeedBackupText.Parse(opened.Span);
        Assert.NotNull(content);
        Assert.Equal(Words, content!.Mnemonic);
        Assert.Equal(3_150_000UL, content.RestoreHeight);
        Assert.Equal(MoneroNetwork.Stagenet, content.Network);
        Assert.False(content.NeedsPassphrase);
    }

    [Theory]
    [InlineData(MoneroNetwork.Mainnet)]
    [InlineData(MoneroNetwork.Stagenet)]
    [InlineData(MoneroNetwork.Testnet)]
    public void TheHeaderNamesTheNetwork(MoneroNetwork network)
    {
        byte[] file = Seal(network: network);
        Assert.Equal((byte)network, file[8]);
        using PinnedSecret key = Password("a long passphrase, kept apart");
        using PinnedSecret? opened = EncryptedSeedBackup.TryOpen(key, file, out MoneroNetwork got);
        Assert.NotNull(opened);
        Assert.Equal(network, got);
    }

    [Fact]
    public void AWrongPassphraseOpensNothing()
    {
        byte[] file = Seal();
        foreach (string wrong in new[] { "a long passphrase, kept apart.", "A long passphrase, kept apart", "x", string.Empty })
        {
            using PinnedSecret key = Password(wrong);
            Assert.Null(EncryptedSeedBackup.TryOpen(key, file, out _));
        }
    }

    [Fact]
    public void AnyChangedHeaderByteOpensNothing()
    {
        byte[] file = Seal();
        using PinnedSecret key = Password("a long passphrase, kept apart");
        for (int i = 0; i < EncryptedSeedBackup.HeaderBytes; i++)
        {
            byte[] changed = (byte[])file.Clone();
            changed[i] ^= 0x01;
            Assert.Null(EncryptedSeedBackup.TryOpen(key, changed, out _));
        }
    }

    [Fact]
    public void AChangedNonceTagOrCiphertextByteOpensNothing()
    {
        byte[] file = Seal();
        using PinnedSecret key = Password("a long passphrase, kept apart");
        var places = new List<int> { EncryptedSeedBackup.HeaderBytes, EncryptedSeedBackup.HeaderBytes + 11, EncryptedSeedBackup.HeaderBytes + 12,
            EncryptedSeedBackup.HeaderBytes + 27, EncryptedSeedBackup.HeaderBytes + 28, file.Length - 2, file.Length - 1 };
        for (int i = EncryptedSeedBackup.HeaderBytes + 28; i < file.Length; i += 37)
        {
            places.Add(i);
        }

        foreach (int i in places)
        {
            foreach (byte flip in new byte[] { 0x01, 0x80, 0xFF })
            {
                byte[] changed = (byte[])file.Clone();
                changed[i] ^= flip;
                Assert.Null(EncryptedSeedBackup.TryOpen(key, changed, out _));
            }
        }
    }

    [Fact]
    public void ATruncatedLongerOrForeignFileOpensNothing()
    {
        byte[] file = Seal();
        using PinnedSecret key = Password("a long passphrase, kept apart");
        Assert.Null(EncryptedSeedBackup.TryOpen(key, [], out _));
        Assert.Null(EncryptedSeedBackup.TryOpen(key, file.AsSpan(0, file.Length - 1), out _));
        Assert.Null(EncryptedSeedBackup.TryOpen(key, file.AsSpan(0, EncryptedSeedBackup.HeaderBytes + 20), out _));
        Assert.Null(EncryptedSeedBackup.TryOpen(key, file.Concat(new byte[] { 0 }).ToArray(), out _));
        Assert.Null(EncryptedSeedBackup.TryOpen(key, Plain(), out _));
        Assert.Null(EncryptedSeedBackup.TryOpen(key, new byte[EncryptedSeedBackup.MaxFileBytes + 1], out _));
    }

    [Fact]
    public void ACostBeyondWhatTheProgramWritesIsRefusedWithoutDeriving()
    {
        byte[] file = Seal();
        using PinnedSecret key = Password("a long passphrase, kept apart");
        var watch = System.Diagnostics.Stopwatch.StartNew();
        foreach (uint memory in new uint[] { 0, 1000, 2 * 1024 * 1024, uint.MaxValue })
        {
            byte[] hostile = (byte[])file.Clone();
            BinaryPrimitives.WriteUInt32LittleEndian(hostile.AsSpan(10, 4), memory);
            Assert.Null(EncryptedSeedBackup.TryOpen(key, hostile, out _));
        }

        foreach ((int index, byte value) in new[] { (14, (byte)0), (14, (byte)200), (15, (byte)0), (15, (byte)200) })
        {
            byte[] hostile = (byte[])file.Clone();
            hostile[index] = value;
            Assert.Null(EncryptedSeedBackup.TryOpen(key, hostile, out _));
        }

        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), "a hostile cost must be refused before any derivation");
    }

    [Fact]
    public void NoWordAddressOrNameIsReadableInTheFile()
    {
        byte[] file = Seal(plain: Encoding.UTF8.GetBytes(
            SeedBackupText.Format(Words, 3_150_000, MoneroNetwork.Mainnet, needsPassphrase: true, DateTime.UtcNow) + "Address: " + Address + "\r\nWallet: Savings\r\n"));
        string latin1 = Encoding.Latin1.GetString(file);
        Assert.DoesNotContain(Words, latin1, StringComparison.Ordinal);
        foreach (string word in Words.Split(' ').Where(w => w.Length >= 6).Distinct())
        {
            Assert.DoesNotContain(word, latin1, StringComparison.OrdinalIgnoreCase);
        }

        foreach (string text in new[] { Address, Address[..20], "Savings", "Wallet", "Mainnet", "Stagenet", "Network", "Restore height", "seed backup", "WARNING" })
        {
            Assert.DoesNotContain(text, latin1, StringComparison.OrdinalIgnoreCase);
        }

        // Only the format and the network are named, as bytes.
        Assert.Equal("XRYPTSB", Encoding.ASCII.GetString(file, 0, 7));
    }

    [Fact]
    public void EveryFileHasItsOwnSaltAndNonce()
    {
        byte[] a = Seal();
        byte[] b = Seal();
        Assert.NotEqual(a.AsSpan(16, 16).ToArray(), b.AsSpan(16, 16).ToArray()); // salt
        Assert.NotEqual(a.AsSpan(32, 12).ToArray(), b.AsSpan(32, 12).ToArray()); // nonce
        Assert.NotEqual(a.AsSpan(60).ToArray(), b.AsSpan(60).ToArray());         // ciphertext
        Assert.Equal(a.Length, b.Length);
    }

    [Fact]
    public void TheLayoutIsTheOneDocumentedAndOpensWithoutTheProgramsHelpers()
    {
        byte[] plain = Plain(needsPassphrase: true);
        byte[] file = Seal(network: MoneroNetwork.Testnet, plain: plain);

        // The documented layout.
        Assert.Equal("XRYPTSB", Encoding.ASCII.GetString(file, 0, 7));
        Assert.Equal(1, file[7]);                                                        // version
        Assert.Equal((byte)MoneroNetwork.Testnet, file[8]);                              // network
        Assert.Equal(1, file[9]);                                                        // Argon2id
        Assert.Equal(19_456u, BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(10, 4))); // memory in KiB
        Assert.Equal(2, file[14]);                                                       // passes
        Assert.Equal(1, file[15]);                                                       // lanes
        Assert.Equal(32 + 12 + 16 + plain.Length, file.Length);                          // header, nonce, tag, ciphertext

        // What PUBLIC-API.md says to do, with the libraries alone: the typed text as UTF-8 (normalization form C), Argon2id
        // (version 1.3, 32 bytes) over it and the salt, AES-256-GCM with the first 32 bytes as associated data.
        byte[] password = Encoding.UTF8.GetBytes("a long passphrase, kept apart".Normalize(NormalizationForm.FormC));
        using var argon2 = new Argon2id(password)
        {
            Salt = file[16..32],
            MemorySize = 19_456,
            Iterations = 2,
            DegreeOfParallelism = 1,
        };
        byte[] key = argon2.GetBytes(32);
        byte[] opened = new byte[plain.Length];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(file.AsSpan(32, 12), file.AsSpan(60), file.AsSpan(44, 16), opened, file.AsSpan(0, 32));
        Assert.Equal(plain, opened);
    }

    [Fact]
    public void ThePassphraseIsComparedInOneNormalizationForm()
    {
        string composed = "caf\u00E9 au lait, pour le coffre";
        string combining = "cafe\u0301 au lait, pour le coffre";
        byte[] file = Seal(composed);
        using PinnedSecret key = Password(combining);
        Assert.NotNull(EncryptedSeedBackup.TryOpen(key, file, out _));
    }

    // ------------------------------------------------------------------ the backup text

    [Fact]
    public void BackupTextParsesWhatItFormats()
    {
        foreach (bool needs in new[] { false, true })
        {
            foreach (MoneroNetwork network in Enum.GetValues<MoneroNetwork>())
            {
                byte[] text = Encoding.UTF8.GetBytes(SeedBackupText.Format(Words, 42, network, needs, DateTime.UtcNow));
                SeedBackupText.Content? c = SeedBackupText.Parse(text);
                Assert.NotNull(c);
                Assert.Equal(Words, c!.Mnemonic);
                Assert.Equal(42UL, c.RestoreHeight);
                Assert.Equal(network, c.Network);
                Assert.Equal(needs, c.NeedsPassphrase);
            }
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("25-word mnemonic:\r\n")]
    [InlineData("25-word mnemonic:\r\none two three\r\n")]
    [InlineData("Xrypt Monero seed backup\r\nRestore height: 5\r\n")]
    [InlineData("25-word mnemonic:\r\nnot 1 valid w0rds here and there more of them yes it is a very long list that is wrong\r\n")]
    public void BackupTextWithoutRealWordsIsRefused(string text)
    {
        Assert.Null(SeedBackupText.Parse(Encoding.UTF8.GetBytes(text)));
    }

    [Fact]
    public void BackupTextWithAnOddHeightOrNetworkStillGivesTheWords()
    {
        string text = "Network: Nowhere\r\nRestore height: lots\r\n\r\n25-word mnemonic:\r\n" + Words + "\r\n";
        SeedBackupText.Content? c = SeedBackupText.Parse(Encoding.UTF8.GetBytes(text));
        Assert.NotNull(c);
        Assert.Equal(0UL, c!.RestoreHeight);
        Assert.Null(c.Network);
    }

    [Fact]
    public void TheEncryptedNameFollowsTheSameNeutralScheme()
    {
        string name = SeedBackupFile.SuggestedEncryptedName(new DateTime(2030, 3, 14, 12, 0, 0, DateTimeKind.Local));
        Assert.Matches(new System.Text.RegularExpressions.Regex("^wallet-backup-20300314-[0-9]{6}\\.enc$"), name);
        Assert.DoesNotContain("encrypted", name, StringComparison.OrdinalIgnoreCase);
    }
}
