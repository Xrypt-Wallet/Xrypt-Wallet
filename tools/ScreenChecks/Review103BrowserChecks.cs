using Xrypt.App;
using Xrypt.App.Browser;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Files;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the Browser link fixes of review 103: a payment request from one profile's session does not reach the
/// next profile (S4-05), and a secure wallet on screen answers a payment request as another screen would (S4-01).</summary>
internal static partial class Program
{
    private static void CheckReview103Browser()
    {
        string vaultPath = AppServices.Instance.VaultPath;
        bool hadVault = File.Exists(vaultPath);
        if (!hadVault)
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            File.WriteAllBytes(vaultPath, [0]); // present for VaultStore.Exists alone
        }

        try
        {
            CheckWaitingRequestGoesWithItsProfile();
            CheckSecureWalletPayAnswerMatchesAnotherScreen();
            CheckQueuedClientSurvivesAFlood();
        }
        finally
        {
            if (!hadVault)
            {
                try { File.Delete(vaultPath); } catch (IOException) { }
            }
        }
    }

    /// <summary>A request that waited while another screen covered the wallet is dropped when that profile locks, so
    /// the next profile (the decoy, for one) never shows it. One that arrived while the program was locked still opens.</summary>
    private static void CheckWaitingRequestGoesWithItsProfile()
    {
        var shell = new MainWindowViewModel(new UnlockViewModel());
        var first = ProfileViewModel.ForPreview(SampleProfile());
        shell.AttachProfile(first);
        shell.Current = new UnlockViewModel(); // stands in for Settings or another screen over the wallet
        PaymentOffer during = shell.OfferPayment(new OutsidePayment(RequestLink('5'), CompanionCaller.Chrome, "https://shop.example"));
        Run(first.LockAsync());
        bool noNoteAtLock = shell.Current is UnlockViewModel unlock && unlock.PendingRequestNote.Length == 0;

        var next = ProfileViewModel.ForPreview(SampleProfile());
        shell.AttachProfile(next);
        WalletViewModel nextWallet = next.Active!;
        bool notInNext = nextWallet.SendAddress.Length == 0 && nextWallet.PaymentRequestNote.Length == 0;
        Run(next.LockAsync());

        // Arrived while locked: it waits for the unlock and lands in the wallet that opens.
        PaymentOffer locked = shell.OfferPayment(new OutsidePayment(RequestLink('5'), CompanionCaller.Chrome, "https://shop.example"));
        var after = ProfileViewModel.ForPreview(SampleProfile());
        shell.AttachProfile(after);
        bool landsAfterUnlock = after.Active!.SendAddress.Length > 0;

        Expect(during == PaymentOffer.Waiting && noNoteAtLock && notInNext && locked == PaymentOffer.AfterUnlock && landsAfterUnlock,
            "Waiting request ok: one from an open profile goes at its lock, one sent while locked opens after the unlock.",
            $"Waiting request: offer={during}, no lock note={noNoteAtLock}, not in next profile={notInNext}, while locked={locked}, lands after unlock={landsAfterUnlock}");
    }

    /// <summary>On Linux and macOS, sixteen silent connections fill the four slots four times over while a real request waits
    /// behind them. When the first four time out together, the listening socket must stay open, so the request is
    /// answered once its turn comes instead of being reset (S4-02).</summary>
    private static void CheckQueuedClientSurvivesAFlood()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string data = Directory.CreateTempSubdirectory("xrt-flood-").FullName;
        var silent = new List<System.IO.Pipes.NamedPipeClientStream>();
        try
        {
            CompanionEndpoint ep = CompanionEndpoint.ForDataDirectory(data);
            var srv = new CompanionServer(ep, req => Task.FromResult(CompanionProtocol.Ok(req.Id)));
            srv.Start();
            try
            {
                byte[] ping = CompanionProtocol.Serialize(new CompanionRequest("01", CompanionRequestType.Show, CompanionCaller.Link, string.Empty));
                byte[]? ready = null;
                for (int attempt = 0; attempt < 40 && ready is null; attempt++)
                {
                    Task<byte[]?> t = CompanionClient.SendAsync(ep, ping, TimeSpan.FromMilliseconds(150), TimeSpan.FromSeconds(5));
                    Run(t);
                    ready = t.Result;
                }

                // All at once, so the first four are served together and time out together, which is when the old
                // loop let the listening socket close.
                for (int i = 0; i < 16; i++)
                {
                    silent.Add(ep.CreateClient());
                }

                Run(Task.WhenAll(silent.Select(c => c.ConnectAsync(2000))));

                byte[]? answer = null;
                string error = string.Empty;
                try
                {
                    Task<byte[]?> queued = CompanionClient.SendAsync(ep, ping, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(20));
                    Run(queued, 40);
                    answer = queued.Result;
                }
                catch (Exception ex)
                {
                    error = ex.GetBaseException().GetType().Name + ": " + ex.GetBaseException().Message;
                }

                Expect(ready is not null && answer is not null,
                    "Browser link flood ok: a request queued behind silent connections is answered, not reset.",
                    $"Browser link flood: ready={ready is not null}, answered={answer is not null} {error}");
            }
            finally
            {
                Run(srv.DisposeAsync().AsTask());
            }
        }
        finally
        {
            foreach (var client in silent)
            {
                client.Dispose();
            }

            try { Directory.Delete(data, recursive: true); } catch (IOException) { }
        }
    }

    /// <summary>The browser hears "waiting" for a payment request while a secure wallet is on screen, as it does while
    /// another screen covers the wallet, which matches the address answer that is already the same for both. The
    /// secure wallet's form stays untouched.</summary>
    private static void CheckSecureWalletPayAnswerMatchesAnotherScreen()
    {
        ProfileViewModel profile = SecureDemoProfile();
        var shell = new MainWindowViewModel(new UnlockViewModel());
        shell.AttachProfile(profile);
        WalletViewModel secure = OpenSecureForPreview(profile);
        PaymentOffer offer = shell.OfferPayment(new OutsidePayment("monero:" + SampleAddress('4', 90) + "?tx_amount=1.5", CompanionCaller.Chrome, "https://shop.example"));
        bool untouched = secure.SendAddress.Length == 0;
        // Notices queue behind the one showing (opening a secure wallet shows its own), so look through them.
        bool told = false;
        for (int i = 0; i < 6 && shell.HasNotice && !told; i++)
        {
            told = shell.Notice.Contains("A secure wallet accepts no payment requests", StringComparison.Ordinal);
            if (!told)
            {
                shell.DismissNoticeCommand.Execute(null);
            }
        }

        var other = new MainWindowViewModel(new UnlockViewModel());
        var plain = ProfileViewModel.ForPreview(SampleProfile());
        other.AttachProfile(plain);
        other.Current = new UnlockViewModel();
        PaymentOffer covered = other.OfferPayment(new OutsidePayment(RequestLink('5'), CompanionCaller.Chrome, "https://shop.example"));

        Expect(offer == covered && offer == PaymentOffer.Waiting && untouched && told,
            "Secure wallet pay answer ok: the browser hears the same as when another screen covers the wallet, and the user is told.",
            $"Secure wallet pay answer: secure={offer}, another screen={covered}, form untouched={untouched}, told={told} ('{shell.Notice}')");
    }
}
