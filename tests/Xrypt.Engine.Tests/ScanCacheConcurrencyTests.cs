using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that the sync cache stays whole and readable while saves, reads and password changes overlap.</summary>
public class ScanCacheConcurrencyTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-sync-conc-").FullName;
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private static WalletCredentials Wallet(string words) => new()
    {
        Network = MoneroNetwork.Stagenet,
        Mnemonic = words,
        RestoreHeight = 1234,
        DaemonAddress = "http://127.0.0.1:38081",
        EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
    };

    private static WalletFiles TaggedFiles(byte tag, int cacheBytes = 8192) =>
        new(Enumerable.Repeat((byte)(tag ^ 0x5A), 1600).ToArray(),
            Enumerable.Repeat(tag, cacheBytes).ToArray(),
            "5address");

    private OpenVault OpenSession(string password)
    {
        using PinnedSecret pw = Pw(password);
        return VaultStore.Load(VaultPath).OpenSession(pw)
            ?? throw new Xunit.Sdk.XunitException("password opened nothing");
    }

    [Fact]
    public async Task CacheStaysConsistentUnderConcurrentWritesReadsAndPasswordChanges()
    {
        const string pw1 = "initial-password-1";
        const string pw2 = "rotated-password-2";
        const string pw3 = "final-password-3";

        using (var initial = Pw(pw1))
        {
            VaultStore.Create(VaultPath, initial, Wallet("real seed words"), argon: FastArgon);
        }

        using OpenVault session = OpenSession(pw1);
        WalletCredentials wallet = session.Profile.ActiveWallet!;

        using (WalletFiles seedFiles = TaggedFiles(1))
        {
            session.SaveSync([(wallet, seedFiles)]);
        }

        using var firstWriteDone = new ManualResetEventSlim(false);
        using var stop = new CancellationTokenSource();

        Task writer = Task.Run(() =>
        {
            int seq = 2;
            while (!stop.IsCancellationRequested)
            {
                byte tag = (byte)((seq++ % 200) + 1);
                using WalletFiles f = TaggedFiles(tag);
                session.SaveSync([(wallet, f)]);
                firstWriteDone.Set();
            }
        });

        Task reader = Task.Run(() =>
        {
            while (!stop.IsCancellationRequested)
            {
                using WalletFiles? f = session.ReadSync(wallet);
                if (f is not null)
                {
                    Assert.Equal(1600, f.Keys.Length);
                    Assert.Equal(8192, f.Cache.Length);
                    byte tag = f.Cache[0];
                    Assert.True(f.Cache.All(b => b == tag));
                    Assert.True(f.Keys.All(b => b == (byte)(tag ^ 0x5A)));
                }

                // A lock is not fair: a reader that takes the cache lock again the moment it lets go can keep the
                // writer and the password change out of it for seconds on a busy runner. A short pause still reads
                // many times a second across every write and both changes.
                Thread.Sleep(1);
            }
        });

        Task vaultSaver = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                await session.SaveAsync();
                await Task.Delay(5);
            }
        });

        Assert.True(firstWriteDone.Wait(TimeSpan.FromSeconds(30)), "the writer stored the cache at least once");

        using (var cur = Pw(pw1))
        using (var nxt = Pw(pw2))
        {
            Assert.True(await session.ChangePasswordAsync(cur, nxt));
        }

        await Task.Delay(30);

        using (var cur = Pw(pw2))
        using (var nxt = Pw(pw3))
        {
            Assert.True(await session.ChangePasswordAsync(cur, nxt));
        }

        await Task.Delay(30);
        stop.Cancel();
        await Task.WhenAll(writer, reader, vaultSaver);

        using (WalletFiles? keptInSession = session.ReadSync(wallet))
        {
            Assert.NotNull(keptInSession);
            byte tag = keptInSession.Cache[0];
            Assert.True(keptInSession.Keys.All(b => b == (byte)(tag ^ 0x5A)));
        }

        using OpenVault reopened = OpenSession(pw3);
        using WalletFiles? keptOnReopen = reopened.ReadSync(reopened.Profile.ActiveWallet!);
        Assert.NotNull(keptOnReopen);
        byte reopenTag = keptOnReopen.Cache[0];
        Assert.True(keptOnReopen.Cache.All(b => b == reopenTag));
        Assert.True(keptOnReopen.Keys.All(b => b == (byte)(reopenTag ^ 0x5A)));

        string[] strayTemps = Directory.GetFiles(_dir, "*.tmp*", SearchOption.AllDirectories);
        Assert.Empty(strayTemps);
    }

    [Fact]
    public async Task PasswordChangeKeepsCacheReadable()
    {
        const string pw1 = "first-password-111";
        const string pw2 = "second-password-222";

        using (var initial = Pw(pw1))
        {
            VaultStore.Create(VaultPath, initial, Wallet("seed words alpha"), argon: FastArgon);
        }

        using (OpenVault session = OpenSession(pw1))
        {
            WalletCredentials w = session.Profile.ActiveWallet!;
            using (WalletFiles f = TaggedFiles(0x33))
            {
                session.SaveSync([(w, f)]);
            }

            using var cur = Pw(pw1);
            using var nxt = Pw(pw2);
            Assert.True(await session.ChangePasswordAsync(cur, nxt));

            using WalletFiles? readSameSession = session.ReadSync(w);
            Assert.NotNull(readSameSession);
            Assert.All(readSameSession.Cache, b => Assert.Equal((byte)0x33, b));
        }

        using OpenVault reopened = OpenSession(pw2);
        using WalletFiles? readReopened = reopened.ReadSync(reopened.Profile.ActiveWallet!);
        Assert.NotNull(readReopened);
        Assert.All(readReopened.Cache, b => Assert.Equal((byte)0x33, b));
    }

    /// <summary>A lock stores the wallet it took while a password change has committed the new key but not yet sealed the
    /// cache again under it. The store waits for the change, so the progress another wallet kept earlier survives under
    /// the new password instead of being read with the new key, found unreadable and dropped.</summary>
    [Fact]
    public async Task LockDuringPasswordChangeKeepsWhatOtherWalletsKept()
    {
        const string pw1 = "rekey-race-password-1";
        const string pw2 = "rekey-race-password-2";
        using (var initial = Pw(pw1))
        {
            VaultStore.Create(VaultPath, initial, Wallet("first seed words"), argon: FastArgon);
        }

        Task? lockSave = null;
        bool waitedForTheChange = false;
        string otherId;
        using (OpenVault session = OpenSession(pw1))
        {
            WalletCredentials first = session.Profile.ActiveWallet!;
            WalletCredentials other = Wallet("other seed words");
            otherId = other.Id;
            session.Profile.Wallets.Add(other);
            await session.SaveAsync();
            using (WalletFiles firstFiles = TaggedFiles(0x11))
            using (WalletFiles otherFiles = TaggedFiles(0x22))
            {
                session.SaveSync([(first, firstFiles), (other, otherFiles)]);
            }

            session.BeforeRekeyForTest = () =>
            {
                session.BeforeRekeyForTest = null;
                lockSave = Task.Run(() =>
                {
                    using WalletFiles taken = TaggedFiles(0x44);
                    session.SaveSync([(first, taken)]); // the lock stores only the wallet it took this time
                });
                waitedForTheChange = !lockSave.Wait(TimeSpan.FromMilliseconds(300));
            };

            using (var cur = Pw(pw1))
            using (var nxt = Pw(pw2))
            {
                Assert.True(await session.ChangePasswordAsync(cur, nxt));
            }

            Assert.NotNull(lockSave);
            await lockSave!;
        }

        Assert.True(waitedForTheChange);
        using OpenVault reopened = OpenSession(pw2);
        using WalletFiles? kept = reopened.ReadSync(reopened.Profile.Wallets.Single(w => w.Id == otherId));
        Assert.NotNull(kept);
        Assert.All(kept.Cache, b => Assert.Equal((byte)0x22, b));
        using WalletFiles? stored = reopened.ReadSync(reopened.Profile.ActiveWallet!);
        Assert.NotNull(stored);
        Assert.All(stored.Cache, b => Assert.Equal((byte)0x44, b));
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch
        {
            // A temporary folder left behind does no harm.
        }
    }
}
