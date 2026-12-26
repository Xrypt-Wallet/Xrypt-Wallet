using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that the sync cache stores each profile's wallet files in its own region of a fixed-size file. As with the
/// vault, the file cannot reveal one profile from two, and each password reads only its own region.
/// </summary>
public class ScanCacheTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-sync-").FullName;
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private const string Main = "main-password-123";
    private const string Duress = "duress-password-456";

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

    private string CachePath => ScanCache.PathFor(VaultPath);

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private static WalletCredentials Wallet(string words, bool wipe = false) => new()
    {
        Network = MoneroNetwork.Stagenet,
        Mnemonic = words,
        RestoreHeight = 1234,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
        WipeOtherSlotOnUnlock = wipe,
    };

    private void CreateVault(bool withDecoy = true)
    {
        using var mp = Pw(Main);
        if (!withDecoy)
        {
            VaultStore.Create(VaultPath, mp, Wallet("real seed words"), argon: FastArgon);
            return;
        }

        using var dp = Pw(Duress);
        VaultStore.Create(VaultPath, mp, Wallet("real seed words"), dp, Wallet("decoy seed words"), FastArgon);
    }

    private OpenVault Open(string password)
    {
        using var pw = Pw(password);
        return VaultStore.Load(VaultPath).OpenSession(pw) ?? throw new Xunit.Sdk.XunitException("password opened nothing");
    }

    private static WalletFiles Files(byte fill, int cacheBytes = 4096, string address = "5address") =>
        new(Enumerable.Repeat((byte)(fill ^ 0x5A), 1600).ToArray(), Enumerable.Repeat(fill, cacheBytes).ToArray(), address);

    private static void StoreAndDispose(OpenVault session, params (WalletCredentials wallet, WalletFiles files)[] taken)
    {
        try
        {
            session.SaveSync(taken.Select(t => (t.wallet, t.files)).ToList());
        }
        finally
        {
            foreach ((_, WalletFiles files) in taken)
            {
                files.Dispose();
            }
        }
    }

    [Theory]
    [InlineData("wallets.dat", "wallets.cache")]
    [InlineData("copy.DAT", "copy.cache")]
    [InlineData("wallets.cache", "wallets.cache.cache")]
    [InlineData("wallets", "wallets.cache")]
    [InlineData("wallets.dat.mine", "wallets.dat.mine.cache")]
    public void CachePathNeverNamesTheVault(string vaultName, string cacheName)
    {
        string vault = Path.Combine(_dir, vaultName);
        string cache = ScanCache.PathFor(vault);
        Assert.Equal(Path.Combine(_dir, cacheName), cache);
        Assert.NotEqual(vault, cache, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void BodyBufferIsPinned()
    {
        // Small enough for the ordinary heap, where a collection could move a plain array and leave the old copy.
        using PinnedSecret body = ScanCache.NewBody(4096);
        Assert.Equal(GC.MaxGeneration, GC.GetGeneration(body.UnsafeArray)); // on the pinned heap, not a new movable array
    }

    [Fact]
    public void StoredFilesReturnForSameWalletAndPassword()
    {
        CreateVault();
        using (OpenVault s = Open(Main))
        {
            StoreAndDispose(s, (s.Profile.ActiveWallet!, Files(7)));
        }

        using OpenVault again = Open(Main);
        using WalletFiles? back = again.ReadSync(again.Profile.ActiveWallet!);
        Assert.NotNull(back);
        Assert.Equal(Files(7).Cache, back!.Cache);
        Assert.Equal(Files(7).Keys, back.Keys);
        Assert.Equal("5address", back.Address);
    }

    [Fact]
    public void FileSizeIsFixedWhateverItHolds()
    {
        CreateVault();
        using OpenVault s = Open(Main);
        StoreAndDispose(s, (s.Profile.ActiveWallet!, Files(1, cacheBytes: 16)));
        Assert.Equal(ScanCache.FileBytes, new FileInfo(CachePath).Length);

        StoreAndDispose(s, (s.Profile.ActiveWallet!, Files(2, cacheBytes: 3_000_000)));
        Assert.Equal(ScanCache.FileBytes, new FileInfo(CachePath).Length);
    }

    [Fact]
    public void FileFollowsDocumentedLayout()
    {
        // Read back with the layout alone: header 6D 3B 97 C6 | 01 | 02 | 00 00 | region size, then in region 1 a
        // length part and a body part, each [nonce | tag | ciphertext] with associated data magic | 01 | region | part.
        byte[] slotKey = Enumerable.Range(0, 32).Select(i => (byte)(0x40 + i)).ToArray();
        using var keys = new ScanCache.RegionKeys(slotKey);
        var wallet = Wallet("layout seed words");
        using (WalletFiles files = Files(3, cacheBytes: 64))
        {
            ScanCache.Merge(CachePath, 1, keys, keys, [wallet], [(wallet, files)], discardOther: false);
        }

        byte[] head = new byte[12];
        byte[] lengthPart = new byte[12 + 16 + 8];
        using (FileStream fs = File.OpenRead(CachePath))
        {
            fs.ReadExactly(head);
            fs.Position = 12 + ScanCache.RegionBytes;
            fs.ReadExactly(lengthPart);
        }

        Assert.Equal(new byte[] { 0x6D, 0x3B, 0x97, 0xC6, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04 }, head);
        byte[] length = new byte[8];
        using var aes = new System.Security.Cryptography.AesGcm(keys.Seal.Span, 16);
        aes.Decrypt(lengthPart.AsSpan(0, 12), lengthPart.AsSpan(28, 8), lengthPart.AsSpan(12, 16), length, [0x6D, 0x3B, 0x97, 0xC6, 0x01, 0x01, 0x00]);
        ulong bodyLength = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(length);

        byte[] bodyPart = new byte[12 + 16 + (int)bodyLength];
        using (FileStream fs = File.OpenRead(CachePath))
        {
            fs.Position = 12 + ScanCache.RegionBytes + lengthPart.Length;
            fs.ReadExactly(bodyPart);
        }

        byte[] body = new byte[(int)bodyLength];
        aes.Decrypt(bodyPart.AsSpan(0, 12), bodyPart.AsSpan(28), bodyPart.AsSpan(12, 16), body, [0x6D, 0x3B, 0x97, 0xC6, 0x01, 0x01, 0x01]);
        Assert.Equal(1, body[0]); // body version
        Assert.Equal(1, System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(body.AsSpan(1))); // one wallet
    }

    [Fact]
    public void EachPasswordReadsOnlyItsRegionAndCopiesTheOther()
    {
        CreateVault();
        using (OpenVault real = Open(Main))
        {
            StoreAndDispose(real, (real.Profile.ActiveWallet!, Files(3)));
        }

        byte[] before = File.ReadAllBytes(CachePath);
        using (OpenVault decoy = Open(Duress))
        {
            Assert.Null(decoy.ReadSync(decoy.Profile.ActiveWallet!));
            StoreAndDispose(decoy, (decoy.Profile.ActiveWallet!, Files(4)));
        }

        byte[] after = File.ReadAllBytes(CachePath);
        Assert.Equal(before.Length, after.Length);
        int changedRegions = 0;
        for (int region = 0; region < 2; region++)
        {
            int offset = 12 + (region * ScanCache.RegionBytes);
            if (!before.AsSpan(offset, ScanCache.RegionBytes).SequenceEqual(after.AsSpan(offset, ScanCache.RegionBytes)))
            {
                changedRegions++;
            }
        }

        Assert.Equal(1, changedRegions);
        using OpenVault realAgain = Open(Main);
        using WalletFiles? back = realAgain.ReadSync(realAgain.Profile.ActiveWallet!);
        Assert.Equal(Files(3).Cache, back!.Cache);
    }

    /// <summary>A scanner or a backup holds the file while the vault locks. Written as if there were none, it would lose what both
    /// passwords kept, and the part of the other one would no longer open with it, as after a write by a third password.</summary>
    [Fact]
    public void AFileHeldByAnotherProgramStaysAsItWas()
    {
        CreateVault();
        using (OpenVault real = Open(Main))
        {
            StoreAndDispose(real, (real.Profile.ActiveWallet!, Files(3)));
        }

        using (OpenVault decoy = Open(Duress))
        {
            StoreAndDispose(decoy, (decoy.Profile.ActiveWallet!, Files(4)));
        }

        byte[] before = File.ReadAllBytes(CachePath);
        using (OpenVault real = Open(Main))
        {
            using (new FileStream(CachePath, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                Exception? refused = Record.Exception(() => StoreAndDispose(real, (real.Profile.ActiveWallet!, Files(5))));
                Assert.True(refused is IOException or UnauthorizedAccessException, refused?.ToString() ?? "the file was replaced");
            }

            Assert.False(File.Exists(CachePath + ".tmp"));
            Assert.True(before.AsSpan().SequenceEqual(File.ReadAllBytes(CachePath)));
            StoreAndDispose(real, (real.Profile.ActiveWallet!, Files(6))); // free again
        }

        using OpenVault after = Open(Duress);
        using WalletFiles? kept = after.ReadSync(after.Profile.ActiveWallet!);
        Assert.Equal(Files(4).Cache, kept!.Cache);
    }

    [Fact]
    public void FilesForOtherSecretsUnderSameIdAreIgnored()
    {
        CreateVault();
        using OpenVault s = Open(Main);
        WalletCredentials wallet = s.Profile.ActiveWallet!;
        StoreAndDispose(s, (wallet, Files(5)));
        wallet.EphemeralWalletPassword = "another-password";
        Assert.Null(s.ReadSync(wallet));
    }

    [Fact]
    public void RemovedWalletIsDroppedAtNextSave()
    {
        CreateVault();
        using OpenVault s = Open(Main);
        WalletCredentials first = s.Profile.ActiveWallet!;
        WalletCredentials second = Wallet("second seed words");
        s.Profile.Wallets.Add(second);
        StoreAndDispose(s, (first, Files(6)), (second, Files(8)));

        StoreAndDispose(s, (first, Files(9))); // the second wallet was not opened this time, so its files remain
        using (WalletFiles? kept = s.ReadSync(second))
        {
            Assert.Equal(Files(8).Cache, kept!.Cache);
        }

        s.Profile.Wallets.Remove(second);
        s.SaveSync([]); // as removing a wallet does, which keeps the files of the others
        Assert.Null(s.ReadSync(second));
        using WalletFiles? still = s.ReadSync(first);
        Assert.Equal(Files(9).Cache, still!.Cache);
    }

    [Fact]
    public void OverflowingWalletsAreLeftOutMostRecentFirst()
    {
        CreateVault(withDecoy: false);
        using OpenVault s = Open(Main);
        WalletCredentials first = s.Profile.ActiveWallet!;
        WalletCredentials second = Wallet("second seed words");
        s.Profile.Wallets.Add(second);
        int big = (ScanCache.RegionBytes / 2) + 1024;
        StoreAndDispose(s, (first, Files(11, big)), (second, Files(12, big)));

        using WalletFiles? kept = s.ReadSync(first);
        Assert.NotNull(kept);
        Assert.Null(s.ReadSync(second));
    }

    [Fact]
    public void SessionPasswordChangeKeepsCache()
    {
        CreateVault();
        using (OpenVault s = Open(Main))
        {
            StoreAndDispose(s, (s.Profile.ActiveWallet!, Files(13)));
            using var current = Pw(Main);
            using var next = Pw("a-new-password-789");
            Assert.True(s.ChangePassword(current, next));
            using WalletFiles? same = s.ReadSync(s.Profile.ActiveWallet!);
            Assert.Equal(Files(13).Cache, same!.Cache);
        }

        using OpenVault reopened = Open("a-new-password-789");
        using WalletFiles? back = reopened.ReadSync(reopened.Profile.ActiveWallet!);
        Assert.Equal(Files(13).Cache, back!.Cache);
    }

    [Fact]
    public void UnlockScreenPasswordChangeKeepsCache()
    {
        CreateVault();
        using (OpenVault s = Open(Main))
        {
            StoreAndDispose(s, (s.Profile.ActiveWallet!, Files(21)));
        }

        using (OpenVault d = Open(Duress))
        {
            StoreAndDispose(d, (d.Profile.ActiveWallet!, Files(22)));
        }

        using (var current = Pw(Main))
        using (var next = Pw("unlock-screen-password-1"))
        {
            Assert.True(VaultStore.Load(VaultPath).ChangePassword(current, next, new AttemptLimiter(VaultPath + ".attempts.json")).IsRight); // with no session open
        }

        using (OpenVault s = Open("unlock-screen-password-1"))
        {
            using WalletFiles? back = s.ReadSync(s.Profile.ActiveWallet!);
            Assert.Equal(Files(21).Cache, back!.Cache);
        }

        // The other profile's region was copied unchanged and still opens with its own password.
        using OpenVault other = Open(Duress);
        using WalletFiles? its = other.ReadSync(other.Profile.ActiveWallet!);
        Assert.Equal(Files(22).Cache, its!.Cache);
    }

    [Fact]
    public void UnlockScreenPasswordChangeCreatesNoCache()
    {
        CreateVault();
        using (var current = Pw(Main))
        using (var next = Pw("unlock-screen-password-2"))
        {
            Assert.True(VaultStore.Load(VaultPath).ChangePassword(current, next, new AttemptLimiter(VaultPath + ".attempts.json")).IsRight);
        }

        Assert.False(File.Exists(CachePath));
        using OpenVault s = Open("unlock-screen-password-2");
        Assert.Null(s.ReadSync(s.Profile.ActiveWallet!));
    }

    [Fact]
    public void UnlockScreenDuressChangeRewritesWipedRegion()
    {
        using (var mp = Pw(Main))
        using (var dp = Pw(Duress))
        {
            VaultStore.Create(VaultPath, mp, Wallet("real seed words"), dp, Wallet("decoy seed words", wipe: true), FastArgon);
        }

        using (OpenVault real = Open(Main))
        {
            StoreAndDispose(real, (real.Profile.ActiveWallet!, Files(23)));
        }

        byte[] before = File.ReadAllBytes(CachePath);
        using (var current = Pw(Duress))
        using (var next = Pw("unlock-screen-password-3"))
        {
            Assert.True(VaultStore.Load(VaultPath).ChangePassword(current, next, new AttemptLimiter(VaultPath + ".attempts.json")).IsRight); // triggers the wipe
        }

        byte[] after = File.ReadAllBytes(CachePath);
        for (int region = 0; region < 2; region++)
        {
            int offset = 12 + (region * ScanCache.RegionBytes);
            Assert.False(before.AsSpan(offset, ScanCache.RegionBytes).SequenceEqual(after.AsSpan(offset, ScanCache.RegionBytes)),
                $"region {region} should have been written again");
        }
    }

    [Fact]
    public void DamagedFileReadsEmptyAndIsRewrittenWhole()
    {
        CreateVault();
        using OpenVault s = Open(Main);
        File.WriteAllBytes(CachePath, new byte[1000]);
        Assert.Null(s.ReadSync(s.Profile.ActiveWallet!));

        StoreAndDispose(s, (s.Profile.ActiveWallet!, Files(14)));
        Assert.Equal(ScanCache.FileBytes, new FileInfo(CachePath).Length);
        using WalletFiles? back = s.ReadSync(s.Profile.ActiveWallet!);
        Assert.Equal(Files(14).Cache, back!.Cache);
    }

    [Fact]
    public void DeleteRemovesTheFile()
    {
        CreateVault();
        using (OpenVault s = Open(Main))
        {
            StoreAndDispose(s, (s.Profile.ActiveWallet!, Files(15)));
        }

        Assert.True(File.Exists(CachePath));
        ScanCache.Delete(VaultPath);
        Assert.False(File.Exists(CachePath));
        Assert.False(File.Exists(CachePath + ".tmp"));
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
        }

        GC.SuppressFinalize(this);
    }
}
