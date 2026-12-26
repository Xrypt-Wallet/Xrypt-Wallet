using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks the multi-wallet vault: one profile per password (several wallets, an address book, labels and notes) in
/// 256 KiB slots, edited through an open <see cref="OpenVault"/>, and the file layout itself, pinned to a file built
/// from the documented layout whose bytes match an independent Argon2id and AES-GCM computation.
/// </summary>
public sealed class MultiWalletVaultTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"xrttest_{Guid.NewGuid():N}.dat");
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);

    private const string MainPw = "main-password-123";
    private const string DuressPw = "duress-password-456";

    // The layout: a 20-byte header, then two slots of salt|nonce|tag|256 KiB payload.
    private const int HeaderBytes = 20;
    private const int SlotBytes = VaultCipher.SaltSizeBytes + VaultCipher.NonceSizeBytes + VaultCipher.TagSizeBytes + VaultImage.PaddedPlaintextBytes;

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private static WalletCredentials Wallet(string mnemonic, string name = WalletCredentials.DefaultName) => new()
    {
        Name = name,
        Network = MoneroNetwork.Stagenet,
        Mnemonic = mnemonic,
        RestoreHeight = 1234,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
    };

    /// <summary>The two slots of the file built by <see cref="FileFromLayout"/>: password, salt, nonce and payload.</summary>
    private static readonly (string Password, byte[] Salt, byte[] Nonce, string Payload)[] LayoutSlots =
    [
        (MainPw, Sequence(0x00, 16), Sequence(0xA0, 12),
            """{"v":1,"wipeOther":false,"active":"a","wallets":[{"id":"a","name":"Main","type":0,"network":1,"mnemonic":"real seed words"}],"contacts":[]}"""),
        (DuressPw, Sequence(0x10, 16), Sequence(0xB0, 12),
            """{"v":1,"wipeOther":false,"active":"b","wallets":[{"id":"b","name":"Spending","type":0,"network":1,"mnemonic":"decoy seed words"}],"contacts":[]}"""),
    ];

    private static byte[] Sequence(int start, int count) => Enumerable.Range(start, count).Select(i => (byte)i).ToArray();

    /// <summary>
    /// Builds a vault file from the documented layout alone, without the vault code: the header
    /// 8F A7 5B 63 | 01 | 02 | CRC-16 of the other header bytes | Argon2 memory, passes and lanes, then for each slot
    /// [salt][nonce][tag][AES-GCM([len][payload][zero padding to 256 KiB])] with associated data BD 7B 01 slot.
    /// Fixed salts, nonces and padding make the bytes reproducible.
    /// </summary>
    internal static byte[] FileFromLayout(out string[] slotKeys, bool decoyWipes = false)
    {
        byte[] file = new byte[VaultImage.LegacyFileBytes];
        byte[] header = [0x8F, 0xA7, 0x5B, 0x63, 0x01, 0x02, 0xD1, 0xA0]; // the last two bytes: CRC-16 of the rest, from an independent calculation
        header.CopyTo(file, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(8), (uint)FastArgon.MemoryKib);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(12), (uint)FastArgon.Iterations);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(16), (uint)FastArgon.Parallelism);

        slotKeys = new string[2];
        for (int i = 0; i < 2; i++)
        {
            (string password, byte[] salt, byte[] nonce, string payload) = LayoutSlots[i];
            using PinnedSecret pw = Pw(password);
            using PinnedSecret key = VaultCipher.DeriveKey(pw, salt, FastArgon);
            slotKeys[i] = Convert.ToHexStringLower(key.Span);

            byte[] padded = new byte[VaultImage.PaddedPlaintextBytes];
            byte[] body = Encoding.UTF8.GetBytes(i == 1 && decoyWipes ? payload.Replace("\"wipeOther\":false", "\"wipeOther\":true", StringComparison.Ordinal) : payload);
            BinaryPrimitives.WriteUInt32LittleEndian(padded, (uint)body.Length);
            body.CopyTo(padded, 4);

            Span<byte> slot = file.AsSpan(HeaderBytes + (i * SlotBytes), SlotBytes);
            salt.CopyTo(slot);
            nonce.CopyTo(slot[VaultCipher.SaltSizeBytes..]);
            Span<byte> tag = slot.Slice(VaultCipher.SaltSizeBytes + VaultCipher.NonceSizeBytes, VaultCipher.TagSizeBytes);
            Span<byte> cipher = slot[(VaultCipher.SaltSizeBytes + VaultCipher.NonceSizeBytes + VaultCipher.TagSizeBytes)..];
            using var aes = new AesGcm(key.Span, VaultCipher.TagSizeBytes);
            aes.Encrypt(nonce, padded, cipher, tag, [0xBD, 0x7B, 0x01, (byte)i]);
        }

        return file;
    }

    /// <summary>Returns the decrypted JSON of whichever slot the password opens, which is what an examiner sees.</summary>
    private JsonObject OpenPayload(string password)
    {
        VaultImage file = VaultImage.Deserialize(File.ReadAllBytes(_path));
        using var pw = Pw(password);
        var hit = file.TryUnlock(pw) ?? throw new Xunit.Sdk.XunitException("password opened nothing");
        try
        {
            return JsonNode.Parse(Encoding.UTF8.GetString(hit.plaintext.Span))!.AsObject();
        }
        finally
        {
            hit.plaintext.Dispose();
        }
    }

    private void CreateVault(bool withDecoy, bool decoyWipes = false)
    {
        using var mp = Pw(MainPw);
        if (!withDecoy)
        {
            VaultStore.Create(_path, mp, Wallet("real seed words"), argon: FastArgon);
            return;
        }

        using var dp = Pw(DuressPw);
        WalletCredentials decoy = Wallet("decoy seed words");
        decoy.WipeOtherSlotOnUnlock = decoyWipes;
        VaultStore.Create(_path, mp, Wallet("real seed words"), dp, decoy, FastArgon);
    }

    private OpenVault Open(string password)
    {
        using var pw = Pw(password);
        return VaultStore.Load(_path).OpenSession(pw) ?? throw new Xunit.Sdk.XunitException("password opened nothing");
    }

    // The file format.

    [Fact]
    public void NewVaultHasFixedHeaderAndSize()
    {
        CreateVault(withDecoy: false);
        byte[] single = File.ReadAllBytes(_path);
        File.Delete(_path);
        CreateVault(withDecoy: true);
        byte[] both = File.ReadAllBytes(_path);

        // The last two bytes are the CRC-16 of the other header bytes, from an independent calculation.
        byte[] header = [0x8F, 0xA7, 0x5B, 0x63, 0x02, 0x02, 0x72, 0x2D];
        Assert.Equal(524_412, VaultImage.FileBytes);
        Assert.Equal(VaultImage.FileBytes, single.Length);
        Assert.Equal(VaultImage.FileBytes, both.Length);
        Assert.Equal(header, single[..8]);
        Assert.Equal(header, both[..8]);
        Assert.Equal(2, VaultImage.CurrentFormat);
        Assert.Equal(SHA256.HashData(both[..^16])[..16], both[^16..]);
    }

    [Fact]
    public void FileBuiltFromLayoutMatchesKnownAnswerAndOpens()
    {
        // The expected values come from an independent Argon2id and AES-256-GCM implementation run over the same
        // inputs. A change to the magic, the associated data, the header or the slot layout fails here.
        byte[] file = FileFromLayout(out string[] keys);
        Assert.Equal("ece7995550dd8ac602e34a0894a7828eff8b495f4dc0031c3c26eead138ca028", keys[0]);
        Assert.Equal("0c88a0f8e4393967621ecba9a3068881859350dd8e1fcd3ecaddf1b3dd8a9b0e", keys[1]);
        Assert.Equal("31474179cd4404d56c82048352496781", Convert.ToHexStringLower(file.AsSpan(20 + 16 + 12, 16)));
        Assert.Equal("fcca3ace5e4a77d365367b29a1d14415", Convert.ToHexStringLower(file.AsSpan(20 + SlotBytes + 16 + 12, 16)));
        Assert.Equal("c867179facfa70ce09e3d10e50f5eb1a93958482e037d7f8e273c2347443d499", Convert.ToHexStringLower(SHA256.HashData(file)));

        // The vault code reads the file back byte for byte and opens each slot with its own password only.
        Assert.Equal(file, VaultImage.Deserialize(file).Serialize());
        File.WriteAllBytes(_path, file);
        using (var mp = Pw(MainPw))
        {
            Assert.Equal("real seed words", VaultStore.Load(_path).Unlock(mp)!.Secrets.Mnemonic);
        }

        using (var dp = Pw(DuressPw))
        {
            Assert.Equal("decoy seed words", VaultStore.Load(_path).Unlock(dp)!.Secrets.Mnemonic);
        }

        using var wrong = Pw("not-a-password");
        Assert.Null(VaultStore.Load(_path).Unlock(wrong));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FirstSuccessfulUnlockMigratesEitherSlotWithoutLosingTheOther(bool decoyFirst)
    {
        byte[] original = FileFromLayout(out _);
        File.WriteAllBytes(_path, original);
        using var bad = Pw("not the password");
        Assert.Null(VaultStore.Load(_path).Unlock(bad));
        Assert.Equal(original, File.ReadAllBytes(_path));
        using var first = Pw(decoyFirst ? DuressPw : MainPw);
        using var second = Pw(decoyFirst ? MainPw : DuressPw);
        Assert.NotNull(VaultStore.Load(_path).Unlock(first));
        byte[] upgraded = File.ReadAllBytes(_path);
        Assert.Equal(2, upgraded[4]);
        Assert.Equal(SHA256.HashData(upgraded[..^16])[..16], upgraded[^16..]);
        Assert.NotNull(VaultStore.Load(_path).Unlock(second));
        Assert.NotNull(VaultStore.Load(_path).Unlock(first));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AV1VaultMigratesAndItsDuressPasswordStillWipes(bool mainFirst)
    {
        File.WriteAllBytes(_path, FileFromLayout(out _, decoyWipes: true));
        using var main = Pw(MainPw);
        using var duress = Pw(DuressPw);
        string recovery = VaultStore.RecoveryPath(_path);
        if (mainFirst)
        {
            Assert.NotNull(VaultStore.Load(_path).Unlock(main));
            Assert.Equal(2, File.ReadAllBytes(_path)[4]);
            Assert.Equal(File.ReadAllBytes(_path), File.ReadAllBytes(recovery)); // the migrated file, so its size tells nothing
        }

        Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
        byte[] wiped = File.ReadAllBytes(_path);
        Assert.Equal(2, wiped[4]);
        Assert.Equal(SHA256.HashData(wiped[..^16])[..16], wiped[^16..]);
        Assert.True(File.Exists(recovery)); // as after a normal unlock, without the wiped profile
        Assert.Null(VaultStore.Load(recovery).Unlock(main));
        Assert.Null(VaultStore.Load(_path).Unlock(main));
        Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
        Assert.Null(VaultStore.Load(_path).Unlock(main));
    }

    [Fact]
    public void AV1VaultThatCannotBeWrittenStaysV1AndStillOpens()
    {
        byte[] original = FileFromLayout(out _);
        File.WriteAllBytes(_path, original);
        using var main = Pw(MainPw);
        using var duress = Pw(DuressPw);
        Directory.CreateDirectory(_path + ".tmp"); // every write of the vault fails, as on read-only media
        try
        {
            Assert.NotNull(VaultStore.Load(_path).Unlock(main));
            Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
            Assert.Equal(original, File.ReadAllBytes(_path));
            Assert.Equal(original, File.ReadAllBytes(VaultStore.RecoveryPath(_path))); // as the vault, not as it would have been written
        }
        finally
        {
            Directory.Delete(_path + ".tmp");
        }

        Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
        Assert.Equal(2, File.ReadAllBytes(_path)[4]);
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
    }

    [Fact]
    public void InterruptedWritesNeverLookLikeDamageOrAWrongPassword()
    {
        CreateVault(withDecoy: true);
        using var main = Pw(MainPw);
        using var duress = Pw(DuressPw);

        // A write cut short while the temporary file was written: part of a next version beside the intact vault.
        File.WriteAllBytes(_path + ".tmp", File.ReadAllBytes(_path)[..1000]);
        Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
        Assert.False(File.Exists(_path + ".tmp"));

        // A swap cut short: the live name is gone, the new version waits as .tmp and the old one as .prev.
        byte[] older = File.ReadAllBytes(_path);
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        byte[] newer = File.ReadAllBytes(_path);
        File.Move(_path, _path + ".tmp");
        File.WriteAllBytes(_path + ".prev", older);
        VaultStore.RecoverInterruptedSwap(_path);
        Assert.Equal(newer, File.ReadAllBytes(_path));
        Assert.False(File.Exists(_path + ".prev"));
        Assert.NotNull(VaultStore.Load(_path).Unlock(main));
        Assert.NotNull(VaultStore.Load(_path).Unlock(duress));
    }

    [Fact]
    public void SwappedSlotsOpenWithNeitherPassword()
    {
        // The slot index is part of each slot's associated data, so moving a slot to the other position breaks it.
        byte[] file = FileFromLayout(out _);
        byte[] swapped = (byte[])file.Clone();
        file.AsSpan(HeaderBytes, SlotBytes).CopyTo(swapped.AsSpan(HeaderBytes + SlotBytes));
        file.AsSpan(HeaderBytes + SlotBytes, SlotBytes).CopyTo(swapped.AsSpan(HeaderBytes));
        File.WriteAllBytes(_path, swapped);

        using var mp = Pw(MainPw);
        using var dp = Pw(DuressPw);
        Assert.Null(VaultStore.Load(_path).Unlock(mp));
        Assert.Null(VaultStore.Load(_path).Unlock(dp));
    }

    [Fact]
    public void ProfileSurvivesRoundTripWithWalletsContactsLabelsAndNotes()
    {
        CreateVault(withDecoy: false);
        string secondId;
        using (OpenVault s = Open(MainPw))
        {
            WalletCredentials first = s.Profile.Wallets[0];
            first.Name = "Savings";
            first.SubaddressCounts[0] = 4;
            first.Labels["0/3"] = "Alice";
            first.TxNotes["ab12"] = "rent";

            var view = new WalletCredentials
            {
                Name = "Cold storage",
                Kind = WalletKind.ViewOnly,
                Network = MoneroNetwork.Mainnet,
                Address = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge",
                ViewKey = new string('a', 64),
                RestoreHeight = 3_000_000,
                DaemonAddress = "http://node.example:18089",
            };
            s.Profile.Wallets.Add(view);
            secondId = view.Id;
            s.Profile.ActiveWalletId = view.Id;
            s.Profile.Contacts.Add(new Contact { Name = "Bob", Address = "4Bob…", Note = "landlord" });
            s.Save();
        }

        using OpenVault again = Open(MainPw);
        WalletProfile p = again.Profile;
        Assert.Equal(2, p.Wallets.Count);
        Assert.Equal("Savings", p.Wallets[0].Name);
        Assert.Equal(4u, p.Wallets[0].SubaddressCounts[0]);
        Assert.Equal("Alice", p.Wallets[0].Labels["0/3"]);
        Assert.Equal("rent", p.Wallets[0].TxNotes["ab12"]);
        Assert.Equal("real seed words", p.Wallets[0].Mnemonic);

        WalletCredentials cold = p.ActiveWallet!;
        Assert.Equal(secondId, cold.Id);
        Assert.Equal(WalletKind.ViewOnly, cold.Kind);
        Assert.False(cold.CanSpend);
        Assert.Equal(new string('a', 64), cold.ViewKey);
        Assert.Equal(3_000_000UL, cold.RestoreHeight);
        Assert.Equal("Bob", Assert.Single(p.Contacts).Name);
        Assert.Equal("landlord", p.Contacts[0].Note);
    }

    [Fact]
    public void BothProfilesShareShapeWithoutMarker()
    {
        CreateVault(withDecoy: true);
        JsonObject real = OpenPayload(MainPw);
        JsonObject decoy = OpenPayload(DuressPw);

        static string Shape(JsonObject o) => string.Join(",", o.Select(kv => kv.Key));
        static string WalletShape(JsonObject o) => string.Join(",", o["wallets"]!.AsArray()[0]!.AsObject().Select(kv => kv.Key));
        Assert.Equal(Shape(real), Shape(decoy));
        Assert.Equal(WalletShape(real), WalletShape(decoy));
        Assert.Equal(WalletCredentials.DefaultName, (string?)real["wallets"]![0]!["name"]);
        Assert.Equal(WalletCredentials.DefaultName, (string?)decoy["wallets"]![0]!["name"]);
        foreach (JsonObject o in new[] { real, decoy })
        {
            Assert.Equal(1, (int)o["v"]!);
            Assert.False(o.ContainsKey("kind"));
            Assert.False(o["wallets"]![0]!.AsObject().ContainsKey("kind")); // the restore type is stored as "type"
        }
    }

    [Fact]
    public void SaveTouchesOnlyItsOwnSlot()
    {
        CreateVault(withDecoy: true);
        byte[] before = File.ReadAllBytes(_path);
        int decoySlot;
        using (OpenVault s = Open(DuressPw))
        {
            s.Profile.Contacts.Add(new Contact { Name = "Carol", Address = "4Carol…" });
            s.Save();
        }

        byte[] after = File.ReadAllBytes(_path);
        decoySlot = before.AsSpan(HeaderBytes, SlotBytes).SequenceEqual(after.AsSpan(HeaderBytes, SlotBytes)) ? 1 : 0;
        int realSlot = 1 - decoySlot;

        Assert.Equal(VaultImage.FileBytes, after.Length);
        Assert.True(before.AsSpan(HeaderBytes + (realSlot * SlotBytes), SlotBytes).SequenceEqual(after.AsSpan(HeaderBytes + (realSlot * SlotBytes), SlotBytes)));
        Assert.False(before.AsSpan(HeaderBytes + (decoySlot * SlotBytes), SlotBytes).SequenceEqual(after.AsSpan(HeaderBytes + (decoySlot * SlotBytes), SlotBytes)));
        Assert.Equal("Carol", (string?)OpenPayload(DuressPw)["contacts"]![0]!["name"]);
        Assert.Empty(OpenPayload(MainPw)["contacts"]!.AsArray());
    }

    [Fact]
    public void FullVaultRefusesSaveAndWritesNothing()
    {
        CreateVault(withDecoy: false);
        using OpenVault s = Open(MainPw);
        byte[] before = File.ReadAllBytes(_path); // read after the open, which re-seals the slot; a refused save writes nothing
        for (int i = 0; i < 400; i++)
        {
            s.Profile.Wallets[0].TxNotes[$"tx{i:D4}"] = new string('n', 1000);
        }

        Assert.Throws<VaultFullException>(s.Save);
        Assert.Equal(before, File.ReadAllBytes(_path));
    }

    [Fact]
    public void ProfileWithoutWalletsIsInvalid()
    {
        var file = VaultImage.CreateEmpty(FastArgon);
        using (var pw = Pw(MainPw))
        {
            file.WriteSlot(0, pw, Encoding.UTF8.GetBytes("{\"v\":1,\"wallets\":[],\"contacts\":[]}"));
        }

        File.WriteAllBytes(_path, file.Serialize());
        using var mp = Pw(MainPw);
        Assert.Throws<InvalidDataException>(() => VaultStore.Load(_path).Unlock(mp));
    }

    [Fact]
    public void NewerFileFormatIsRefusedWithPlainMessage()
    {
        CreateVault(withDecoy: false);
        byte[] bytes = File.ReadAllBytes(_path);
        bytes[4] = 3;
        File.WriteAllBytes(_path, bytes);

        var ex = Assert.Throws<InvalidDataException>(() => VaultStore.Load(_path));
        Assert.Contains("newer version", ex.Message);
    }

    [Fact]
    public void UnknownFileFormatOrSizeIsRefused()
    {
        CreateVault(withDecoy: false);
        byte[] bytes = File.ReadAllBytes(_path);
        byte[] zero = (byte[])bytes.Clone();
        zero[4] = 0;
        File.WriteAllBytes(_path, zero);
        Assert.Throws<InvalidDataException>(() => VaultStore.Load(_path));

        File.WriteAllBytes(_path, bytes[..^1]);
        Assert.Throws<InvalidDataException>(() => VaultStore.Load(_path));
    }

    [Fact]
    public void CreateRefusesDecoySharingAWalletWithRealProfile()
    {
        var real = WalletProfile.OfOne(Wallet("real seed words"));
        real.Wallets.Add(Wallet("second real seed"));
        var decoy = WalletProfile.OfOne(Wallet("Second  REAL seed")); // the same seed with other spacing and case

        using var mp = Pw(MainPw);
        using var dp = Pw(DuressPw);
        Assert.Throws<ArgumentException>(() => VaultStore.Create(_path, mp, real, dp, decoy, FastArgon));
        Assert.False(File.Exists(_path));
    }

    // The open session.

    [Fact]
    public void SessionPasswordChangeAffectsOwnSlotOnly()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        using (OpenVault s = Open(MainPw))
        {
            // The other slot's password is refused like a wrong one, and its wipe does not fire.
            using (var dp = Pw(DuressPw))
            using (var np = Pw("coercer-chosen-pw"))
            {
                Assert.False(s.ChangePassword(dp, np));
            }

            using (var cur = Pw(MainPw))
            using (var np = Pw("new-main-password-789"))
            {
                Assert.True(s.ChangePassword(cur, np));
            }

            // The session keeps saving with the new key.
            s.Profile.ActiveWallet!.Name = "Renamed after the change";
            s.Save();
        }

        Assert.True((bool)OpenPayload(DuressPw)["wipeOther"]!); // still pending, since nothing fired
        using (var old = Pw(MainPw))
        {
            Assert.Null(VaultStore.Load(_path).Unlock(old));
        }

        using (var np = Pw("new-main-password-789"))
        {
            Assert.Equal("Renamed after the change", VaultStore.Load(_path).Unlock(np)!.Secrets.Name);
        }
    }

    [Fact]
    public void SessionRefusesNewPasswordOfOtherSlot()
    {
        CreateVault(withDecoy: true);
        using OpenVault s = Open(MainPw);
        using var cur = Pw(MainPw);
        using var dp = Pw(DuressPw);
        Assert.Throws<ArgumentException>(() => s.ChangePassword(cur, dp));
    }

    [Fact]
    public void SessionAcceptsOnlyItsOwnPassword()
    {
        CreateVault(withDecoy: true);
        using OpenVault s = Open(DuressPw);
        using var own = Pw(DuressPw);
        using var other = Pw(MainPw);
        using var wrong = Pw("nope-nope-nope");
        Assert.True(s.CheckPassword(own));
        Assert.False(s.CheckPassword(other));
        Assert.False(s.CheckPassword(wrong));
    }

    [Fact]
    public void ClosedSessionCannotSave()
    {
        CreateVault(withDecoy: false);
        OpenVault s = Open(MainPw);
        s.Dispose();
        Assert.Throws<ObjectDisposedException>(s.Save);
    }

    [Fact]
    public async Task BackgroundSaveWritesProfileAsOfTheCall()
    {
        CreateVault(withDecoy: false);
        using (OpenVault s = Open(MainPw))
        {
            s.Profile.Contacts.Add(new Contact { Name = "Alice", Address = "4alice" });
            Task saving = s.SaveAsync();

            // The UI keeps editing the profile while the write runs, and the write is not affected.
            s.Profile.Contacts.Add(new Contact { Name = "Bob", Address = "4bob" });
            s.Profile.Wallets[0].Name = "Renamed meanwhile";
            await saving;
        }

        using OpenVault reopened = Open(MainPw);
        Assert.Equal(["Alice"], reopened.Profile.Contacts.Select(c => c.Name));
        Assert.Equal(WalletCredentials.DefaultName, reopened.Profile.Wallets[0].Name);
    }

    [Fact]
    public void ClosedSessionCannotSaveInBackground()
    {
        CreateVault(withDecoy: false);
        OpenVault s = Open(MainPw);
        s.Dispose();
        Assert.Throws<ObjectDisposedException>(() => { _ = s.SaveAsync(); }); // thrown at once, not from the task
    }

    [Fact]
    public async Task CloseWaitsForRunningWrite()
    {
        CreateVault(withDecoy: false);
        OpenVault s = Open(MainPw);
        s.Profile.Contacts.Add(new Contact { Name = "Carol", Address = "4carol" });
        Task saving = s.SaveAsync();
        s.Dispose(); // at lock the write either already holds the session and finishes, or never starts
        try
        {
            await saving;
        }
        catch (ObjectDisposedException)
        {
            // The session closed before the write's turn, so nothing was written.
        }

        // Either way the vault opens and is complete.
        using OpenVault reopened = Open(MainPw);
        Assert.Single(reopened.Profile.Wallets);
        Assert.True(reopened.Profile.Contacts.Count is 0 or 1);
    }

    [Fact]
    public void OpeningSessionResealsOnlyOpenedSlot()
    {
        // Opening writes, so that a duress open, which has to write to wipe, does not stand out. Only the opened slot
        // changes, and the other stays byte for byte.
        CreateVault(withDecoy: true);
        byte[] before = File.ReadAllBytes(_path);
        using (Open(MainPw))
        {
        }

        byte[] after = File.ReadAllBytes(_path);
        Assert.Equal(before.Length, after.Length);
        Assert.Equal(before.AsSpan(0, HeaderBytes).ToArray(), after.AsSpan(0, HeaderBytes).ToArray());
        int changed = 0;
        for (int slot = 0; slot < 2; slot++)
        {
            if (!before.AsSpan(HeaderBytes + (slot * SlotBytes), SlotBytes).SequenceEqual(after.AsSpan(HeaderBytes + (slot * SlotBytes), SlotBytes)))
            {
                changed++;
            }
        }

        Assert.Equal(1, changed);
    }

    // Writes that fail or meet another vault.

    [Fact]
    public void UnwrittenDuressWipeIsAppliedByNextWrite()
    {
        CreateVault(withDecoy: true, decoyWipes: true);
        byte[] before = File.ReadAllBytes(_path);

        // The write at the duress unlock fails because something occupies the temporary file name.
        string blocker = _path + ".tmp";
        Directory.CreateDirectory(blocker);
        using (OpenVault s = Open(DuressPw))
        {
            Assert.Equal(before, File.ReadAllBytes(_path)); // nothing has been written yet
            using (var mp = Pw(MainPw))
            {
                Assert.Null(VaultStore.Load(_path).Unlock(mp)); // yet the wipe holds for the rest of the run
            }

            Directory.Delete(blocker);

            // The decoy's next change re-seals its slot from the file on disk and applies the wipe again.
            s.Profile.Contacts.Add(new Contact { Name = "c", Address = "4…" });
            s.Save();
        }

        using (var mp = Pw(MainPw))
        {
            Assert.Null(VaultStore.Load(_path).Unlock(mp));
        }

        Assert.False((bool)OpenPayload(DuressPw)["wipeOther"]!);
    }

    [Fact]
    public void SessionRefusesToWriteIntoReplacedVault()
    {
        CreateVault(withDecoy: false);
        using OpenVault s = Open(MainPw);

        // Another vault arrives under the same name, for example from a sync client or a restored copy.
        string other = _path + ".other";
        using (var pw = Pw(MainPw))
        {
            VaultStore.Create(other, pw, Wallet("other seed words"), argon: FastArgon);
        }

        File.Copy(other, _path, overwrite: true);
        byte[] replaced = File.ReadAllBytes(_path);
        s.Profile.Contacts.Add(new Contact { Name = "c", Address = "4…" });
        Assert.Throws<IOException>(s.Save);
        Assert.Equal(replaced, File.ReadAllBytes(_path));
    }

    [Fact]
    public void NearlyFullVaultReportsTooLittleRoomForBackupNode()
    {
        CreateVault(withDecoy: false);
        using OpenVault s = Open(MainPw);
        WalletCredentials wallet = s.Profile.Wallets[0];

        // The slot is filled until 600 bytes remain, as a vault with many wallets and records may become.
        wallet.Mnemonic += new string('x', s.RoomLeft() - 600);
        Assert.Equal(600, s.RoomLeft());

        // A backup node with a long address leaves less than the room the app reserves for routine changes, so the app
        // refuses it before anything is saved (WalletViewModel.RoomToKeepAfterABackup is 512).
        string node = "http://" + new string('n', 150) + ".example.org:38081";
        wallet.BackupNodes = [node];
        int left = s.RoomLeft();
        Assert.InRange(left, 0, 511);

        // Had it been accepted, the next routine save (an account label here) would have failed instead.
        wallet.AccountLabels[1] = new string('l', left + 1);
        Assert.Throws<VaultFullException>(() => s.Save());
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
