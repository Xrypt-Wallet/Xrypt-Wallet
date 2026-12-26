using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that every buffer a secret passes through is pinned, so the collector leaves no moved copy, and is zeroed as
/// soon as it was used, not when the runtime gets to it.</summary>
public sealed class SecretLifetimeTests : IDisposable
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "xrypt-lifetime-" + Guid.NewGuid().ToString("N"));
    private readonly string _path;

    public SecretLifetimeTests()
    {
        Directory.CreateDirectory(_dir);
        _path = Path.Combine(_dir, "wallets.dat");
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static PinnedSecret Pw(string text) => PinnedSecret.FromPassword(text.ToCharArray());

    private OpenVault Open(string password = "lifetime-main-1")
    {
        using PinnedSecret pw = Pw(password);
        return VaultStore.Load(_path).OpenSession(pw)!;
    }

    private void Create(string seedOffset = "")
    {
        using PinnedSecret main = Pw("lifetime-main-1"), duress = Pw("lifetime-duress-1");
        VaultStore.Create(_path, main, new WalletCredentials { Mnemonic = "alpha bravo", SeedOffset = seedOffset, EphemeralWalletPassword = "one" },
            duress, new WalletCredentials { Mnemonic = "charlie delta", EphemeralWalletPassword = "two" }, FastArgon);
    }

    /// <summary>A vault that is made, opened with each password and a wrong one, saved, given another password and closed, one
    /// whose password is changed on the lock screen, also when that fails, and the file password of a secure wallet: every key, password and decrypted slot on the way is disposed where it was used, the one
    /// of the slot that did not open included.</summary>
    [Fact]
    public void NoSecretIsLeftToTheCollector()
    {
        int missed = 0;
        PinnedSecret.MissedForTesting.Value = () => Interlocked.Increment(ref missed);
        UseEverySecret();
        Collect();
        Assert.Equal(0, missed);

        LeaveOne();
        Collect();
        Assert.Equal(1, missed); // or the count above would prove nothing
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void UseEverySecret()
    {
        Create();
        using (PinnedSecret wrong = Pw("lifetime-wrong-1"))
        {
            Assert.Null(VaultStore.Load(_path).OpenSession(wrong));
        }

        using (OpenVault decoy = Open("lifetime-duress-1"))
        {
            decoy.Save();
        }

        using (OpenVault session = Open())
        {
            using PinnedSecret current = Pw("lifetime-main-1"), next = Pw("lifetime-main-2");
            Assert.True(session.CheckPassword(current));
            Assert.True(session.ChangePassword(current, next));
            Assert.Equal(FinalSave.Saved, session.SaveThenDispose(TimeSpan.FromSeconds(30)));
        }

        using (PinnedSecret current = Pw("lifetime-main-2"), next = Pw("lifetime-main-3"))
        {
            var limiter = new AttemptLimiter(Path.Combine(_dir, "attempts.json"));
            Directory.CreateDirectory(_path + ".tmp"); // makes every write fail
            Assert.NotNull(Record.Exception(() => VaultStore.Load(_path).ChangePassword(current, next, limiter)));
            Directory.Delete(_path + ".tmp");
            Assert.True(VaultStore.Load(_path).ChangePassword(current, next, limiter).IsRight);
        }

        KeptWalletFiles.KdfForTesting.Value = FastArgon;
        using CharSecret file = KeptWalletFiles.DeriveFilePassword("a passphrase", "alpha bravo", MoneroNetwork.Mainnet);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void LeaveOne() => _ = new PinnedSecret(8);

    private static void Collect()
    {
        GC.Collect();
        GC.WaitForPendingFinalizers();
    }

    [Fact]
    public void HoldersArePinnedAndZeroedOnDisposal()
    {
        var secret = new PinnedSecret([1, 2, 3, 4]);
        byte[] bytes = secret.UnsafeArray;
        secret.Dispose();
        Assert.All(bytes, b => Assert.Equal(0, b));

        // A new array that can move starts in generation 0; the pinned heap counts as the oldest.
        using var writer = new SensitiveWriter(256);
        Assert.Equal(GC.MaxGeneration, GC.GetGeneration(writer.UnsafeArray));
        writer.Write(new byte[1_000]);
        Assert.Equal(GC.MaxGeneration, GC.GetGeneration(writer.UnsafeArray));
        Assert.Equal(GC.MaxGeneration, GC.GetGeneration(SlotContent.Serialize(WalletProfile.OfOne(new WalletCredentials { Mnemonic = "alpha" }))));

        var keys = new EnteredKeys(new CharSecret("typed"), new CharSecret("file"));
        keys.Dispose();
        Assert.True(keys.SeedOffset.IsDisposed && keys.FilePassword.IsDisposed);
    }

    /// <summary>The key of a closed session cannot be rebuilt, because the pool its seal was made from is zero.</summary>
    [Fact]
    public void ClosingTheSessionZeroesThePoolOfItsSeal()
    {
        Create();
        OpenVault session = Open();
        object seal = Field(session, "_seal");
        byte[] pool = (byte[])Field(seal, "_pool");
        Assert.Contains(pool, b => b != 0);
        session.Dispose();
        Assert.DoesNotContain(pool, b => b != 0);
    }

    /// <summary>The seal asks the system to keep its pool out of swap. Other tests lock memory too, so a refusal counts only when
    /// the system would not lock that much for this test either.</summary>
    [Fact]
    public void PoolIsLockedInRamWhereTheSystemAllowsIt()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        for (int attempt = 0; attempt < 50; attempt++)
        {
            using (var seal = new RamSeal())
            {
                if (seal.PagesLocked)
                {
                    return;
                }
            }

            Thread.Sleep(100);
        }

        byte[] own = GC.AllocateArray<byte>(RamSeal.PoolBytes, pinned: true);
        IntPtr at = Marshal.UnsafeAddrOfPinnedArrayElement(own, 0);
        bool allowed = mlock(at, (UIntPtr)own.Length) == 0;
        if (allowed)
        {
            _ = munlock(at, (UIntPtr)own.Length);
        }

        Assert.False(allowed, "the system locks memory for this process, and the seal did not ask for it");
    }

    /// <summary>The hash of the password that a derivation starts from is zeroed once the first blocks are made, and does not wait
    /// for the memory to be cleared at the end.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    public unsafe void FirstHashOfADerivationIsZeroedAtOnce(int lanes)
    {
        const int MemoryKib = 64, Passes = 2, TagBytes = 32;
        byte[] password = RandomNumberGenerator.GetBytes(24), salt = RandomNumberGenerator.GetBytes(VaultCipher.SaltSizeBytes);
        byte[] first = new byte[Blake2b.MaxHashBytes];
        Blake2b.State state;
        Blake2b.Initialize(&state, first.Length);
        foreach (int number in new[] { lanes, TagBytes, MemoryKib, Passes, 0x13, 2, password.Length })
        {
            Blake2b.Update(&state, number);
        }

        Blake2b.Update(&state, password);
        Blake2b.Update(&state, salt.Length);
        Blake2b.Update(&state, salt);
        Blake2b.Update(&state, 0); // no secret and no associated data
        Blake2b.Update(&state, 0);
        Blake2b.Finish(&state, first);

        bool? held = null;
        var hooks = new Argon2Kdf.Hooks { Clearing = (at, bytes) => held = new ReadOnlySpan<byte>((void*)at, bytes).IndexOf(first) >= 0 };
        Argon2Kdf.DeriveKey(password, salt, MemoryKib, Passes, lanes, new byte[TagBytes], default, default, hooks);
        Assert.False(held);
    }

    private static object Field(object owner, string name) =>
        owner.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(owner)!;

    [DllImport("libc")]
    private static extern int mlock(IntPtr address, UIntPtr size);

    [DllImport("libc")]
    private static extern int munlock(IntPtr address, UIntPtr size);
}

/// <summary>Runs alone, because a collection that another test causes can take a buffer that was left uncleared before the memory is
/// read.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class OwnMemoryCollection
{
    public const string Name = "Own memory";
}

/// <summary>Reads the memory of this process for the buffers that a secret passes through on its way into a slot and to
/// wallet-rpc.</summary>
[Collection(OwnMemoryCollection.Name)]
public sealed class SecretBufferMemoryTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrypt-buffers-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    /// <summary>A text that JSON escapes goes to wallet-rpc, comes back from a slot and is sealed in one, and no buffer on the way
    /// keeps its UTF-8. Nothing collects in between, which could take a buffer that was left as it was.</summary>
    [Fact]
    public async Task JsonAndSlotBuffersLeaveNoCopy()
    {
        if (!OperatingSystem.IsLinux())
        {
            return; // reads its own memory through /proc/self/mem
        }

        string text = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        byte[] mask = RandomNumberGenerator.GetBytes(text.Length);
        byte[] masked = [.. text.Select((c, i) => (byte)(c ^ mask[i]))];
        string path = Path.Combine(_dir, "wallets.dat");
        using PinnedSecret password = PinnedSecret.FromPassword("buffers-password-1".ToCharArray());
        VaultStore.Create(path, password, new WalletCredentials { Mnemonic = "alpha bravo", SeedOffset = text + "\"\u00e4" }, argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
        using OpenVault session = VaultStore.Load(path).OpenSession(password)!;
        await Task.Run(() =>
        {
            session.Save();
            Assert.Equal(text + "\"\u00e4", ThroughRpcJson(text + "\"\u00e4"));
        });
        Assert.Empty(KeyDerivationMemoryTests.CopiesInMemory(masked, mask));

        using var copy = new PinnedSecret(text.Length);
        text.Select(c => (byte)c).ToArray().CopyTo(copy.Span);
        Assert.NotEmpty(KeyDerivationMemoryTests.CopiesInMemory(masked, mask)); // or the scan would prove nothing
    }

    private static string? ThroughRpcJson(string text)
    {
        using var buffer = new SensitiveWriter();
        using (var json = new Utf8JsonWriter(buffer))
        {
            SensitiveJson.WriteRpcString(json, text, earlierSurrogateForm: false);
        }

        var reader = new Utf8JsonReader(buffer.WrittenSpan);
        Assert.True(reader.Read() && reader.ValueIsEscaped);
        return SensitiveJson.ReadString(ref reader);
    }
}
