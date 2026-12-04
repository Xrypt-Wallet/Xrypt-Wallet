using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that displaced vault versions are overwritten rather than left in free space, that the next cache write
/// after a wipe drops the destroyed profile's region, that a session never writes back a header changed under it,
/// and that a node address means the same to the app and to monero-wallet-rpc.
/// </summary>
public class VaultWritesAndNodeAddressTests : IDisposable
{
    private const string Main = "main-password-123";
    private const string Duress = "duress-password-456";
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"xrtwrite_{Guid.NewGuid():N}");

    public VaultWritesAndNodeAddressTests()
    {
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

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

    private void CreateVault(bool decoyWipes = false)
    {
        using var mp = Pw(Main);
        using var dp = Pw(Duress);
        VaultStore.Create(VaultPath, mp, Wallet("real seed words"), dp, Wallet("decoy seed words", decoyWipes), FastArgon);
    }

    private OpenVault Open(string password)
    {
        using var pw = Pw(password);
        return VaultStore.Load(VaultPath).OpenSession(pw) ?? throw new Xunit.Sdk.XunitException("password opened nothing");
    }

    // Displaced versions.

    /// <summary>Creates a hard link to the file's blocks before a write, so that reading it afterwards shows what
    /// happened to the blocks of the displaced version. An open handle would not do, because the overwrite needs the
    /// file exclusively.</summary>
    private static string LinkToBlocks(string path)
    {
        string witness = path + ".witness";
        bool linked = OperatingSystem.IsWindows() ? CreateHardLinkW(witness, path, IntPtr.Zero) : link(path, witness) == 0;
        Assert.True(linked, "could not create a hard link to the vault");
        return witness;
    }

    [System.Runtime.InteropServices.DllImport("libc", SetLastError = true)]
    private static extern int link(string existing, string newName);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string newName, string existing, IntPtr securityAttributes);

    /// <summary>The blocks of the displaced vault are overwritten instead of being left in free space. The link is
    /// itself a second name, which would spare the file, so the swap is told there is one name, as for any vault
    /// nobody has hard-linked.</summary>
    [Fact]
    public void SaveOverwritesDisplacedVersion()
    {
        CreateVault();
        using OpenVault session = Open(Main);
        byte[] before = File.ReadAllBytes(VaultPath);
        string witness = LinkToBlocks(VaultPath);
        session.Profile.Wallets[0].Name = "Renamed";
        using (new LinkCountOverride(1))
        {
            session.Save();
        }

        byte[] oldBlocks = File.ReadAllBytes(witness);
        Assert.Equal(before.Length, oldBlocks.Length);
        Assert.NotEqual(before.AsSpan(0, 64).ToArray(), oldBlocks.AsSpan(0, 64).ToArray()); // the header is gone as well
        Assert.Equal(0, CountEqualRuns(before, oldBlocks));
        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath)));
        Assert.False(File.Exists(VaultPath + ".tmp"));

        using OpenVault again = Open(Main);
        Assert.Equal("Renamed", again.Profile.Wallets[0].Name);
    }

    /// <summary>The unlock that triggers a duress wipe overwrites the version that still held the destroyed slot.</summary>
    [Fact]
    public void WipingUnlockOverwritesVersionHoldingOtherSlot()
    {
        CreateVault(decoyWipes: true);
        byte[] before = File.ReadAllBytes(VaultPath);
        string witness = LinkToBlocks(VaultPath);
        using (new LinkCountOverride(1)) // the link is a second name, as explained at SaveOverwritesDisplacedVersion
        using (OpenVault decoy = Open(Duress))
        {
            Assert.Equal("decoy seed words", decoy.Profile.Wallets[0].Mnemonic);
        }

        Assert.Equal(0, CountEqualRuns(before, File.ReadAllBytes(witness)));
        using var pw = Pw(Main);
        Assert.Null(VaultStore.Load(VaultPath).OpenSession(pw));
    }

    /// <summary>
    /// A copy the user made as a hard link shares the vault's blocks under another name. Overwriting the displaced
    /// version through the swap's name would turn that copy into noise, so the copy keeps its content and only the
    /// swap's name is removed.
    /// </summary>
    [Fact]
    public void SaveLeavesHardLinkedCopyIntact()
    {
        CreateVault();
        string copy;
        byte[] before;
        using (OpenVault session = Open(Main))
        {
            before = File.ReadAllBytes(VaultPath);
            copy = LinkToBlocks(VaultPath);
            session.Profile.Wallets[0].Name = "Renamed";
            session.Save();
        }

        Assert.Equal(before, File.ReadAllBytes(copy));
        Assert.NotEqual(before, File.ReadAllBytes(VaultPath));
        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath)));
        Assert.False(File.Exists(VaultPath + ".tmp"));

        using (OpenVault again = Open(Main))
        {
            Assert.Equal("Renamed", again.Profile.Wallets[0].Name);
        }

        // The copy is a complete vault in its own right and opens with its earlier name.
        string restored = Path.Combine(_dir, "restored.dat");
        File.Copy(copy, restored);
        using var pw = Pw(Main);
        using OpenVault? old = VaultStore.Load(restored).OpenSession(pw);
        Assert.NotNull(old);
        Assert.NotEqual("Renamed", old!.Profile.Wallets[0].Name);
    }

    /// <summary>The same holds at a duress unlock. The live vault loses the other slot while a hard-linked copy keeps
    /// its content, since such a copy is beyond the reach of the wipe, like an exported backup.</summary>
    [Fact]
    public void WipingUnlockLeavesHardLinkedCopyIntact()
    {
        CreateVault(decoyWipes: true);
        byte[] before = File.ReadAllBytes(VaultPath);
        string copy = LinkToBlocks(VaultPath);
        using (OpenVault decoy = Open(Duress))
        {
            Assert.Equal("decoy seed words", decoy.Profile.Wallets[0].Mnemonic);
        }

        Assert.Equal(before, File.ReadAllBytes(copy));
        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath)));
        using var pw = Pw(Main);
        Assert.Null(VaultStore.Load(VaultPath).OpenSession(pw)); // the other slot of the live vault is destroyed
    }

    [Fact]
    public void SwapIntoFreeNamePlacesNewVersion()
    {
        string path = Path.Combine(_dir, "file.bin");
        string tmp = path + ".tmp";
        File.WriteAllBytes(tmp, new byte[] { 1, 2, 3 });
        File.WriteAllBytes(AtomicReplace.PreviousPath(path), new byte[] { 9, 9, 9 }); // the state ReplaceFile error 1177 leaves

        AtomicReplace.Replace(tmp, path); // the name is free, so the new version takes it
        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(path));
        Assert.False(File.Exists(tmp));
        Assert.False(File.Exists(AtomicReplace.PreviousPath(path)));
    }

    /// <summary>Counts runs of 16 equal bytes at the same offset, of which random overwriting leaves none.</summary>
    private static int CountEqualRuns(byte[] a, byte[] b)
    {
        int runs = 0;
        for (int i = 0; i + 16 <= Math.Min(a.Length, b.Length); i += 16)
        {
            if (a.AsSpan(i, 16).SequenceEqual(b.AsSpan(i, 16)))
            {
                runs++;
            }
        }

        return runs;
    }

    // The sync cache after a wipe.

    private static WalletFiles Files(byte fill) =>
        new(Enumerable.Repeat((byte)(fill ^ 0x5A), 1600).ToArray(), Enumerable.Repeat(fill, 4096).ToArray(), "5address");

    private static void StoreFiles(OpenVault session, byte fill)
    {
        using WalletFiles files = Files(fill);
        session.SaveSync([(session.Profile.ActiveWallet!, files)]);
    }

    private int ChangedRegions(byte[] before, byte[] after)
    {
        int changed = 0;
        for (int region = 0; region < 2; region++)
        {
            int offset = 12 + (region * ScanCache.RegionBytes);
            if (!before.AsSpan(offset, ScanCache.RegionBytes).SequenceEqual(after.AsSpan(offset, ScanCache.RegionBytes)))
            {
                changed++;
            }
        }

        return changed;
    }

    [Fact]
    public void NextCacheWriteAfterWipeReplacesDestroyedRegion()
    {
        CreateVault(decoyWipes: true);
        string cache = ScanCache.PathFor(VaultPath);
        using (OpenVault real = Open(Main))
        {
            StoreFiles(real, 3);
        }

        byte[] before = File.ReadAllBytes(cache);
        using (OpenVault decoy = Open(Duress)) // triggers the wipe
        {
            StoreFiles(decoy, 4);
        }

        Assert.Equal(2, ChangedRegions(before, File.ReadAllBytes(cache)));

        // Without a wipe the other region is copied byte for byte.
        byte[] steady = File.ReadAllBytes(cache);
        using (OpenVault decoy = Open(Duress))
        {
            StoreFiles(decoy, 5);
        }

        Assert.Equal(1, ChangedRegions(steady, File.ReadAllBytes(cache)));
    }

    // A header changed under an open session.

    [Fact]
    public void HeaderChangedWhileOpenIsNotWrittenBack()
    {
        CreateVault();
        using OpenVault session = Open(Main);
        byte[] original = File.ReadAllBytes(VaultPath);
        byte[] tampered = (byte[])original.Clone();
        tampered[12]++; // Argon2 passes go from 2 to 3, which is still in bounds
        File.WriteAllBytes(VaultPath, tampered); // the header check no longer matches: damaged

        session.Profile.Wallets[0].Name = "Renamed";
        Assert.Throws<IOException>(session.Save);
        Assert.Equal(tampered, File.ReadAllBytes(VaultPath));

        // The same change with the check recomputed parses, and is refused as a changed header all the same.
        byte[] fixedUp = (byte[])tampered.Clone();
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(fixedUp.AsSpan(6), VaultImage.HeaderCheck(fixedUp));
        File.WriteAllBytes(VaultPath, fixedUp);
        Assert.Throws<IOException>(session.Save);
        Assert.Equal(fixedUp, File.ReadAllBytes(VaultPath));

        File.WriteAllBytes(VaultPath, original); // with the original settings restored, both passwords open again
        using (OpenVault main = Open(Main))
        using (OpenVault decoy = Open(Duress))
        {
            Assert.Equal("real seed words", main.Profile.Wallets[0].Mnemonic);
            Assert.Equal("decoy seed words", decoy.Profile.Wallets[0].Mnemonic);
        }
    }

    // Node addresses.

    [Theory]
    [InlineData("http://node.evil.example:18081@127.0.0.1:18081")]
    [InlineData("http://user:pw@node.example:18081")]
    [InlineData("http://127.0.0.1:18081@node.example")]
    [InlineData("http://node.example:18081\\@127.0.0.1")]
    [InlineData("http://node.example:18081?x=1")]
    [InlineData("http://node.example:18081#127.0.0.1")]
    [InlineData("http://node%2Eexample:18081")]
    [InlineData("http://node.exa mple:18081")]
    [InlineData("http://node.example:18081/\u0007")]
    [InlineData("http://n\u00F6de.example:18081")]
    [InlineData("http://2130706433:18081")] // 127.0.0.1 for System.Uri but a host name for wallet-rpc
    public void AmbiguousAddressesAreRefused(string address)
    {
        Assert.False(DaemonAddress.IsValid(address));
        Assert.False(DaemonAddress.IsLoopback(address));
    }

    [Theory]
    [InlineData("http://127.0.0.1:18081", true)]
    [InlineData("http://localhost:38081", true)]
    [InlineData("http://[::1]:18081", true)]
    [InlineData("https://node.example.org:18089/", false)]
    [InlineData("http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.onion:18081", false)]
    [InlineData("HTTP://Node.Example.org:18089", false)]
    [InlineData("https://node.example:443/", false)] // no path, and a port, since S1-01
    public void OrdinaryAddressesParse(string address, bool loopback)
    {
        Assert.True(DaemonAddress.IsValid(address));
        Assert.Equal(loopback, DaemonAddress.IsLoopback(address));
    }

    // Node probes.

    [Fact]
    public void NodeProbeReadsAtMost64KiB()
    {
        using HttpClient client = MoneroDiagnostics.DaemonClient(null);
        Assert.Equal((long)MoneroDiagnostics.MaxProbeResponseBytes, client.MaxResponseContentBufferSize);
        Assert.Equal(64 * 1024, MoneroDiagnostics.MaxProbeResponseBytes);
    }
}
