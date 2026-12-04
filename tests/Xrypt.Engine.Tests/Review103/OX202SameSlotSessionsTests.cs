using System.Diagnostics;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>OX2-02, OH1-03 and S5-08: two sessions on the same slot no longer lose updates silently, and the lock on
/// the data folder keeps a second copy of the program out whatever session it starts in.</summary>
public class OX202SameSlotSessionsTests : IDisposable
{
    private static readonly VaultCipher.Argon2Parameters FastArgon = new(19_456, 2, 1);
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-ox202-").FullName;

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

    private static PinnedSecret Pw(string s) => PinnedSecret.FromPassword(s.ToCharArray());

    private OpenVault Open(string password)
    {
        using PinnedSecret pw = Pw(password);
        return VaultStore.Load(VaultPath).OpenSession(pw)!;
    }

    [Fact]
    public void StaleSessionOnTheSameSlotCannotDropAPaymentRecord()
    {
        using (PinnedSecret mp = Pw("main-password-123"))
        {
            VaultStore.Create(VaultPath, mp, new WalletCredentials
            {
                Network = MoneroNetwork.Stagenet, Mnemonic = "real seed words", DaemonAddress = "http://127.0.0.1:38081", EphemeralWalletPassword = "ABCDEF",
            }, argon: FastArgon);
        }

        using OpenVault earlier = Open("main-password-123");
        using OpenVault later = Open("main-password-123"); // a second copy of the program unlocks the same profile

        string txId = new('a', 64);
        Assert.True(later.Profile.ActiveWallet!.RecordPayment(txId, new SentPayment { TxKey = new string('b', 64) }));
        later.Save();

        // The earlier session's profile has no such record, and saving it would have dropped the record silently.
        earlier.Profile.Contacts.Add(new Contact { Name = "Stale", Address = "5stale" });
        IOException refused = Assert.Throws<IOException>(earlier.Save);
        Assert.Contains("replaced while it was open", refused.Message, StringComparison.Ordinal);

        // The session that wrote last goes on saving normally.
        later.Profile.Contacts.Add(new Contact { Name = "Mine", Address = "5mine" });
        later.Save();

        using OpenVault check = Open("main-password-123");
        Assert.True(check.Profile.ActiveWallet!.Payments.ContainsKey(txId)); // the payment record survived
        Assert.Equal(["Mine"], check.Profile.Contacts.Select(c => c.Name));
    }

    [Fact]
    public void DataFolderLockAdmitsOneHolder()
    {
        Assert.False(InstanceLock.IsHeld(_dir));
        Assert.True(InstanceLock.TryTake(_dir, out FileStream? held));
        Assert.NotNull(held);
        using (held)
        {
            Assert.True(InstanceLock.IsHeld(_dir));
            Assert.False(InstanceLock.TryTake(_dir, out FileStream? second));
            Assert.Null(second);

            // A process in another session (what a second terminal, setsid or another launcher gives) cannot take
            // it either. A Local\ mutex, by contrast, is created anew there.
            if (OperatingSystem.IsLinux() && File.Exists("/usr/bin/setsid") && File.Exists("/usr/bin/flock"))
            {
                Assert.Equal(1, RunOtherSession(Path.Combine(_dir, InstanceLock.FileName)));
            }
        }

        Assert.False(InstanceLock.IsHeld(_dir));
        if (OperatingSystem.IsLinux() && File.Exists("/usr/bin/setsid") && File.Exists("/usr/bin/flock"))
        {
            Assert.Equal(0, RunOtherSession(Path.Combine(_dir, InstanceLock.FileName)));
        }

        Assert.True(InstanceLock.TryTake(_dir, out FileStream? again));
        again!.Dispose();
    }

    /// <summary>Tries to take the lock file exclusively from a new session and returns 0 when that worked, 1 when it
    /// was held.</summary>
    private static int RunOtherSession(string lockPath)
    {
        var start = new ProcessStartInfo("/usr/bin/setsid") { UseShellExecute = false };
        foreach (string arg in new[] { "--wait", "/usr/bin/flock", "--nonblock", "--exclusive", lockPath, "/bin/true" })
        {
            start.ArgumentList.Add(arg);
        }

        using Process process = Process.Start(start)!;
        Assert.True(process.WaitForExit(10_000));
        return process.ExitCode;
    }
}
