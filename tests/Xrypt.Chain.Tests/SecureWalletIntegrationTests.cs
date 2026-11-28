using System.Reflection;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Exercises the secure wallet against a real monero-wallet-rpc: a passphrase sent from pinned memory derives the same
/// wallet as that offset stored as text, kept files open only with the passphrase they were kept under, and a secure
/// wallet that is not kept leaves nothing on disk after it closes. No chain is required, since restoring and opening a
/// wallet do not query the node.
/// </summary>
public sealed class SecureWalletIntegrationTests : IDisposable
{
    private const string Passphrase = "tangerine meadow 41";
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);

    private readonly ITestOutputHelper _out;
    private readonly string _folder = Directory.CreateTempSubdirectory("xrt-secure-kept-").FullName;

    public SecureWalletIntegrationTests(ITestOutputHelper output) => _out = output;

    public void Dispose()
    {
        try { Directory.Delete(_folder, recursive: true); } catch (IOException) { }
    }

    private bool Skip()
    {
        if (IntegrationEnv.Configured)
        {
            return false;
        }

        _out.WriteLine(IntegrationEnv.SkipReason);
        return true;
    }

    private static async Task<string> NewSeedAsync()
    {
        await using MoneroWalletService gen = IntegrationEnv.NewService();
        return (await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!)).mnemonic;
    }

    /// <summary>Builds the credentials a secure wallet opens with: the words, without a stored offset or file password.</summary>
    private static WalletCredentials Secure(string seed) => new()
    {
        Name = "Savings",
        Network = IntegrationEnv.Network,
        Mnemonic = seed,
        DaemonAddress = IntegrationEnv.Daemon!,
    };

    /// <summary>Builds the keys the program would derive, with cheaper parameters for this flow only; the method is
    /// synchronous so the override stays with the caller.</summary>
    private static EnteredKeys Keys(string passphrase, string seed, bool kept)
    {
        KeptWalletFiles.KdfForTesting.Value = FastArgon;
        return new(new CharSecret(passphrase), kept ? KeptWalletFiles.DeriveFilePassword(passphrase, seed, IntegrationEnv.Network) : CharSecret.RandomHex(24));
    }

    [Fact]
    public async Task TypedPassphraseMatchesStoredOffsetWallet()
    {
        if (Skip()) { return; }

        string seed = await NewSeedAsync();
        await using MoneroWalletService svc = IntegrationEnv.NewService();
        WalletCredentials stored = MoneroIntegrationTests.Secrets(seed, 0);
        stored.SeedOffset = Passphrase;
        string withStoredOffset = await svc.ValidateSeedOpensAsync(stored);
        string wordsAlone = await svc.ValidateSeedOpensAsync(MoneroIntegrationTests.Secrets(seed, 0));

        string typed;
        using (EnteredKeys keys = Keys(Passphrase, seed, kept: false))
        {
            typed = await svc.ValidateSecureWalletAsync(Secure(seed), keys, kept: null);
        }

        string typo;
        using (EnteredKeys keys = Keys(Passphrase + "x", seed, kept: false))
        {
            typo = await svc.ValidateSecureWalletAsync(Secure(seed), keys, kept: null);
        }

        _out.WriteLine($"words alone {wordsAlone[..8]}, passphrase {typed[..8]}, typo {typo[..8]}");
        Assert.Equal(withStoredOffset, typed);
        Assert.NotEqual(wordsAlone, typed);
        Assert.NotEqual(typed, typo);
    }

    [Fact]
    public async Task KeptFilesOpenOnlyWithTheirPassphrase()
    {
        if (Skip()) { return; }

        string seed = await NewSeedAsync();
        string address;
        await using (MoneroWalletService first = IntegrationEnv.NewService())
        {
            using (EnteredKeys keys = Keys(Passphrase, seed, kept: true))
            {
                await first.OpenAsync(Secure(seed), kept: null, keys);
            }

            address = await first.GetPrimaryAddressAsync();
            using WalletFiles files = (await first.TakeFilesAsync())!;
            KeptWalletFiles.Write(_folder, "Savings", files);
        }

        Assert.Equal(new[] { "Savings", "Savings.keys" }, Directory.EnumerateFileSystemEntries(_folder).Select(p => Path.GetFileName(p)!).Order(StringComparer.Ordinal).ToArray());

        await using MoneroWalletService svc = IntegrationEnv.NewService();
        using (WalletFiles kept = KeptWalletFiles.Read(_folder, "Savings")!)
        using (EnteredKeys keys = Keys(Passphrase, seed, kept: true))
        {
            Assert.Equal(address, await svc.ValidateSecureWalletAsync(Secure(seed), keys, kept));
        }

        // A typo in the passphrase gives a different file password, so the files do not open and nothing falls back to a restore.
        using (WalletFiles kept = KeptWalletFiles.Read(_folder, "Savings")!)
        using (EnteredKeys typo = Keys(Passphrase + "x", seed, kept: true))
        {
            await Assert.ThrowsAnyAsync<Exception>(() => svc.ValidateSecureWalletAsync(Secure(seed), typo, kept));
        }

        // The right passphrase with the random password of an unkept secure wallet does not open them either.
        using (WalletFiles kept = KeptWalletFiles.Read(_folder, "Savings")!)
        using (EnteredKeys random = Keys(Passphrase, seed, kept: false))
        {
            await Assert.ThrowsAnyAsync<Exception>(() => svc.ValidateSecureWalletAsync(Secure(seed), random, kept));
        }

        // A real open behaves the same way and is refused instead of restoring over them.
        await using (MoneroWalletService second = IntegrationEnv.NewService())
        using (WalletFiles kept = KeptWalletFiles.Read(_folder, "Savings")!)
        using (EnteredKeys typo = Keys(Passphrase + "x", seed, kept: true))
        {
            await Assert.ThrowsAnyAsync<Exception>(() => second.OpenAsync(Secure(seed), kept, typo));
            Assert.False(second.IsOpen);
        }

        await using (MoneroWalletService third = IntegrationEnv.NewService())
        using (WalletFiles kept = KeptWalletFiles.Read(_folder, "Savings")!)
        using (EnteredKeys keys = Keys(Passphrase, seed, kept: true))
        {
            await third.OpenAsync(Secure(seed), kept, keys);
            Assert.True(third.Resumed);
            Assert.Equal(address, await third.GetPrimaryAddressAsync());
        }
    }

    [Fact]
    public async Task UnkeptSecureWalletLeavesNoFiles()
    {
        if (Skip()) { return; }

        string seed = await NewSeedAsync();
        string session;
        await using (MoneroWalletService svc = IntegrationEnv.NewService())
        {
            using (EnteredKeys keys = Keys(Passphrase, seed, kept: false))
            {
                await svc.OpenAsync(Secure(seed), kept: null, keys);
            }

            session = SessionOf(svc);
            Assert.StartsWith(SessionSweeper.SessionRoot(), session, StringComparison.Ordinal);
            Assert.True(File.Exists(Path.Combine(session, "wallet", "w.keys"))); // the wallet files exist only here
        }

        Assert.False(Directory.Exists(session)); // shredded together with the backend
        Assert.Empty(Directory.EnumerateFileSystemEntries(_folder));
    }

    private static string SessionOf(MoneroWalletService svc)
    {
        var proc = (MoneroProcessManager)typeof(MoneroWalletService).GetField("_proc", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(svc)!;
        return proc.SessionDirectory!;
    }
}
