using System.Runtime.InteropServices;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>OX1-11, OX2-04 and V2-01: a temporary vault or cache file that a write cut short left behind, or that a
/// failed swap gives up on, is overwritten before its name is used again or it is removed, rather than truncated or
/// unlinked with its blocks left in free space. A hard link to the temporary file shows what happened to its
/// blocks.</summary>
public class OX111LeftoverTemporaryTests : IDisposable
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-ox111-").FullName;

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

    [DllImport("libc", SetLastError = true)]
    private static extern int link(string existing, string newName);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateHardLinkW(string newName, string existing, IntPtr securityAttributes);

    private static void HardLink(string existing, string newName) =>
        Assert.True(OperatingSystem.IsWindows() ? CreateHardLinkW(newName, existing, IntPtr.Zero) : link(existing, newName) == 0);

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private static WalletCredentials Wallet(string words, bool wipe = false) => new()
    {
        Network = MoneroNetwork.Stagenet, Mnemonic = words, DaemonAddress = "http://127.0.0.1:38081", EphemeralWalletPassword = "ABCDEF",
        WipeOtherSlotOnUnlock = wipe,
    };

    [Fact]
    public void StaleVaultTemporaryIsOverwrittenBeforeTheDuressWrite()
    {
        using (PinnedSecret mp = Pw("main-password-123"))
        using (PinnedSecret dp = Pw("duress-password-456"))
        {
            VaultStore.Create(VaultPath, mp, Wallet("real seed words"), dp, Wallet("decoy seed words", wipe: true), FastArgon);
        }

        // A save cut short between its flush and its swap leaves a whole vault, the real slot included.
        byte[] stale = File.ReadAllBytes(VaultPath);
        File.WriteAllBytes(VaultPath + ".tmp", stale);
        string witness = Path.Combine(_dir, "witness.bin");
        HardLink(VaultPath + ".tmp", witness);

        using (PinnedSecret dp = Pw("duress-password-456"))
        {
            Assert.NotNull(VaultStore.Load(VaultPath).Unlock(dp));
        }

        byte[] left = File.ReadAllBytes(witness);
        Assert.NotEqual(stale, left);
        Assert.NotEqual(File.ReadAllBytes(VaultPath), left); // a truncate and refill would have made it the live vault
        using PinnedSecret main = Pw("main-password-123");
        Assert.False(OpensLeft(left, main)); // the real slot cannot be read from what is left
    }

    /// <summary>Returns whether the main password opens a slot in what is left of the stale file.</summary>
    private static bool OpensLeft(byte[] left, PinnedSecret main)
    {
        try
        {
            (PinnedSecret plaintext, int _)? opened = VaultImage.Deserialize(left).TryUnlock(main);
            opened?.plaintext.Dispose();
            return opened is not null;
        }
        catch (InvalidDataException)
        {
            return false; // noise, not a vault
        }
    }

    [Fact]
    public void TemporaryOfAFailedSwapIsOverwritten()
    {
        File.WriteAllText(VaultPath, "live vault");
        string written = VaultPath + ".tmp";
        byte[] complete = Enumerable.Repeat((byte)0x5A, 70_000).ToArray();
        File.WriteAllBytes(written, complete);
        string witness = Path.Combine(_dir, "witness.bin");
        HardLink(written, witness);

        AtomicReplace.FaultAfterBackupForTesting.Value = (_, _, _) => throw new IOException("Simulated failure before anything moved");
        try
        {
            if (OperatingSystem.IsWindows())
            {
                AtomicReplace.Replace(written, VaultPath); // Windows swaps again without a backup and succeeds
                return;
            }

            Assert.Throws<IOException>(() => AtomicReplace.Replace(written, VaultPath));
        }
        finally
        {
            AtomicReplace.FaultAfterBackupForTesting.Value = null;
        }

        Assert.False(File.Exists(written));
        Assert.Equal("live vault", File.ReadAllText(VaultPath));
        Assert.NotEqual(complete, File.ReadAllBytes(witness));
    }

    [Fact]
    public void StaleCacheTemporaryIsOverwrittenBeforeTheNextWrite()
    {
        using (PinnedSecret mp = Pw("main-password-123"))
        {
            VaultStore.Create(VaultPath, mp, Wallet("real seed words"), argon: FastArgon);
        }

        string cachePath = ScanCache.PathFor(VaultPath);
        using (PinnedSecret mp = Pw("main-password-123"))
        using (OpenVault session = VaultStore.Load(VaultPath).OpenSession(mp)!)
        using (var files = new WalletFiles(Enumerable.Repeat((byte)0x11, 900).ToArray(), Enumerable.Repeat((byte)0x22, 900).ToArray(), "5address"))
        {
            session.SaveSync([(session.Profile.ActiveWallet!, files)]);
            byte[] stale = File.ReadAllBytes(cachePath);
            File.WriteAllBytes(cachePath + ".tmp", stale);
            string witness = Path.Combine(_dir, "cache-witness.bin");
            HardLink(cachePath + ".tmp", witness);

            session.SaveSync([]);

            byte[] left = File.ReadAllBytes(witness);
            Assert.NotEqual(stale, left);
            Assert.NotEqual(File.ReadAllBytes(cachePath), left);
        }
    }
}
