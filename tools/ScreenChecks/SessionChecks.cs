using Avalonia.Controls;
using Avalonia.Threading;
using Avalonia.VisualTree;
using System.Text;
using Xrypt.App.Browser;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Files;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks session notices, the browser link replies, the clipboard, lookalikes, the refresh gate, sleep and locks.</summary>
internal static partial class Program
{
    private static void CheckSessionAndBrowserLink()
    {
        CheckSessionNoticesGoAtLock();
        CheckHeldRequestOpenIsHeld();
        CheckBrowserLinkRepliesAndPairingLimit();
        CheckClipboardWatchAndClear();
        CheckSecretsAreNotSelectable();
        CheckLookalikeKnowsEveryAccount();
        CheckFrozenCoinsBlockAnUnfinishedScan();
        CheckReviewWaitsForTheAddresses();
        CheckReviewDoesNotWaitForARefresh();
        CheckAllowanceIsForTheOrigin();
        CheckSleepEndsBackendsAndZeroesTheKey();
        CheckSystemLockWatch();
        CheckRequestWordsCannotCloseTheQuotes();
        CheckBrowserCopyIsOnlyForGivenAddresses();
        CheckActivationRestartsTheHolds();
        CheckPenHoverIsJudgedForActivity();
    }

    /// <summary>Runs the jobs of the UI thread until <paramref name="done"/> holds; the continuations of a task come back to it.</summary>
    private static bool PumpUntil(Func<bool> done, int seconds = 10)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (!done() && sw.Elapsed < TimeSpan.FromSeconds(seconds))
        {
            Dispatcher.UIThread.RunJobs();
            Thread.Sleep(10);
        }

        return done();
    }

    /// <summary>Checks that a notice built from the open profile (a site, an address, a payment) is gone from the lock screen
    /// and from whichever profile opens next, while a notice about the app itself stays.</summary>
    private static void CheckSessionNoticesGoAtLock()
    {
        var shell = new MainWindowViewModel(new UnlockViewModel());
        var profile = ProfileViewModel.ForPreview(SampleProfile());
        shell.AttachProfile(profile);
        string[] session =
        [
            "New address shared with your browser for exchange.example: 8AbCdEfG…wXyZ1234. The extension should display the same beginning and end.",
            "A payment request from your browser (shop.example) was not opened: the wallet that is open is watch-only. Open it again when you are ready.",
            "Allowed. Request the address again in your browser on exchange.example within 2 minutes.",
        ];
        shell.ShowNotice(MainWindowViewModel.ClipboardSwapNotice, warning: true); // belongs to the app, so it stays
        foreach (string text in session)
        {
            shell.ShowNotice(text, warning: false, session: true);
        }

        Run(profile.LockAsync());
        bool appNoticeStays = shell.Notice == MainWindowViewModel.ClipboardSwapNotice;
        shell.DismissNoticeCommand.Execute(null);
        bool noneLeft = !shell.HasNotice;

        // A session notice is on screen, with nothing queued, when the lock comes.
        shell.ShowNotice(session[0], warning: false, session: true);
        var second = ProfileViewModel.ForPreview(SampleProfile());
        shell.AttachProfile(second);
        bool clearedAtUnlock = !shell.HasNotice;
        shell.ShowNotice(session[1], warning: false, session: true);
        Run(second.LockAsync());
        bool clearedAtLock = !shell.HasNotice && shell.Current is UnlockViewModel;

        Expect(appNoticeStays && noneLeft && clearedAtUnlock && clearedAtLock,
            "Notices ok: notices about a site, an address or a payment go at a lock and at the next unlock, and those of the app stay.",
            $"Notices: app's own stays={appNoticeStays}, none left after it={noneLeft}, cleared at unlock={clearedAtUnlock}, cleared at lock={clearedAtLock} ('{shell.Notice}')");
    }

    /// <summary>Checks that "Open it" ignores clicks as it appears, and again when another request replaces the held one.</summary>
    private static void CheckHeldRequestOpenIsHeld()
    {
        var shell = new MainWindowViewModel(new UnlockViewModel());
        var profile = ProfileViewModel.ForPreview(SampleProfile());
        shell.AttachProfile(profile);
        WalletViewModel wallet = profile.Active!;
        Window window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
        window.Show();
        Settle();
        try
        {
            wallet.SendAddress = string.Empty;
            shell.Deliver(wallet, new OutsidePayment(RequestLink('5'), CompanionCaller.Link, string.Empty));
            bool needsChoice = shell.HasHeldRequest && wallet.SendAddress.Length == 0;
            Thread.Sleep(WalletViewModel.ConfirmHoldTime + TimeSpan.FromMilliseconds(300));
            Settle();
            bool stillBlank = wallet.SendAddress.Length == 0; // nothing fills it while the question waits
            shell.OpenHeldRequestCommand.Execute(null);
            bool filledOnClick = !shell.HasHeldRequest && wallet.SendAddress.Length > 0;
            wallet.SendOutcome = SendOutcome.NeedsCheck;
            shell.Deliver(wallet, new OutsidePayment(RequestLink('5'), CompanionCaller.Link, string.Empty));
            bool keepsCheckReason = shell.HeldRequestNote.Contains("may have left already", StringComparison.Ordinal);
            shell.DismissHeldRequestCommand.Execute(null);
            wallet.SendOutcome = SendOutcome.None;
            Expect(needsChoice && stillBlank && filledOnClick && keepsCheckReason,
                "Link ok: a monero: link fills Send only after Open it, and a payment that may have left keeps its reason.",
                $"Link: held={needsChoice}, blank while held={stillBlank}, filled on click={filledOnClick}, check reason kept={keepsCheckReason}");
            wallet.SendAddress = string.Empty;
            wallet.SendAddress = SampleAddress('4', 31);
            var request = new OutsidePayment(RequestLink('5'), CompanionCaller.Link, string.Empty);
            Button open = Find<Button>(window, "Shell.OpenHeldRequest");
            bool held = shell.Deliver(wallet, request) == PaymentOffer.Held && shell.HasHeldRequest;
            Dispatcher.UIThread.RunJobs(); // Settle would outlast the hold
            bool disabled = shell.HeldOpenHeld && !open.IsEnabled && !open.Focusable;
            shell.OpenHeldRequestCommand.Execute(null);
            bool stillHeld = shell.HasHeldRequest && wallet.SendAddress == SampleAddress('4', 31);

            Thread.Sleep(WalletViewModel.ConfirmHoldTime + TimeSpan.FromMilliseconds(300));
            Settle();
            bool enabled = !shell.HeldOpenHeld && open.IsEnabled;
            bool replaced = shell.Deliver(wallet, new OutsidePayment(RequestLink('6'), CompanionCaller.Link, string.Empty)) == PaymentOffer.Held && shell.HeldOpenHeld;
            Dispatcher.UIThread.RunJobs();
            shell.OpenHeldRequestCommand.Execute(null);
            bool replacedStillHeld = shell.HasHeldRequest;

            Expect(held && disabled && stillHeld && enabled && replaced && replacedStillHeld,
                "Held request ok: Open it ignores clicks for a moment after it appears, and again when another request replaces it.",
                $"Held request: held={held}, disabled={disabled}, still held after a click={stillHeld}, enabled later={enabled}, replaced restarts={replaced}, replaced still held={replacedStillHeld}");
        }
        finally
        {
            window.Close();
        }
    }

    private static string Ask(CompanionHandler handler, CompanionRequest request)
    {
        Task<byte[]> task = handler.HandleAsync(request);
        Run(task);
        return Encoding.UTF8.GetString(task.Result).Trim();
    }

    /// <summary>Checks that a link learns nothing about the app, since the reply is the same whatever became of the request.
    /// A browser hears the same refusal for a payment being confirmed and for a watch-only wallet, and a browser connected
    /// but not yet allowed can ask to pair only a few times a minute.</summary>
    private static void CheckBrowserLinkRepliesAndPairingLimit()
    {
        AppSettings settings = AppServices.Instance.Settings;
        string vaultPath = AppServices.Instance.VaultPath;
        bool hadVault = File.Exists(vaultPath);
        string chromeKey = CompanionAccess.PairingKey(CompanionCaller.Chrome)!;
        bool wasConnected = settings.ConnectedBrowsers.Contains("chrome");
        bool wasAllowed = settings.AllowedExtensions.Contains(chromeKey);
        try
        {
            if (!hadVault)
            {
                RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
                File.WriteAllBytes(vaultPath, [0]); // present for VaultStore.Exists alone
            }

            settings.ConnectedBrowsers.Add("chrome");
            settings.AllowedExtensions.Add(chromeKey);
            string uri = RequestLink('5');
            CompanionRequest Link(string id) => new(id, CompanionRequestType.Pay, CompanionCaller.Link, uri);
            CompanionRequest Browser(string id) => new(id, CompanionRequestType.Pay, CompanionCaller.Chrome, uri, "https://shop.example");

            // Locked with nothing opened yet, spendable and on screen, a payment being confirmed, and watch-only.
            var locked = new MainWindowViewModel(new UnlockViewModel());
            var shell = new MainWindowViewModel(new UnlockViewModel());
            var profile = ProfileViewModel.ForPreview(SampleProfile());
            shell.AttachProfile(profile);
            WalletViewModel spendable = profile.Active!;
            var replies = new List<string>
            {
                Ask(new CompanionHandler(locked, () => { }), Link("a")),
                Ask(new CompanionHandler(shell, () => { }), Link("a")),
            };
            spendable.ShowSendConfirm = true;
            replies.Add(Ask(new CompanionHandler(shell, () => { }), Link("a")));
            string confirming = Ask(new CompanionHandler(shell, () => { }), Browser("b"));
            spendable.ShowSendConfirm = false;
            profile.Switch(profile.Profile.Wallets.First(w => w.Kind == WalletKind.ViewOnly).Id);
            replies.Add(Ask(new CompanionHandler(shell, () => { }), Link("a")));
            string watchOnly = Ask(new CompanionHandler(shell, () => { }), Browser("b"));
            bool sameForLinks = replies.Count == 4 && replies.Distinct().Count() == 1 && replies[0].Contains("\"ok\":true", StringComparison.Ordinal)
                                && !replies[0].Contains("result", StringComparison.Ordinal);
            bool sameRefusal = confirming == watchOnly && confirming.Contains("\"busy\"", StringComparison.Ordinal)
                               && !confirming.Contains("watch", StringComparison.OrdinalIgnoreCase);

            // Connected and not yet allowed, the question comes up and asking in a loop is turned away.
            settings.AllowedExtensions.Remove(chromeKey);
            var asking = new MainWindowViewModel(new UnlockViewModel());
            asking.AttachProfile(ProfileViewModel.ForPreview(SampleProfile()));
            int raised = 0;
            var pairing = new CompanionHandler(asking, () => raised++);
            var answers = Enumerable.Range(0, 5).Select(i => Ask(pairing, new CompanionRequest("s" + i, CompanionRequestType.Status, CompanionCaller.Chrome))).ToList();
            bool limited = answers.Take(3).All(a => a.Contains("\"busy\"", StringComparison.Ordinal))
                           && answers.Skip(3).All(a => a.Contains("too-many", StringComparison.Ordinal)) && asking.HasPairAsk && raised == 1;

            // Asking again while the question shows raises nothing and does not restart the hold on Allow, even well after
            // the two-second gap between raises, which on its own kept the count at one above.
            long clock = 0;
            var again = new MainWindowViewModel(new UnlockViewModel());
            again.AttachProfile(ProfileViewModel.ForPreview(SampleProfile()));
            int raisedAgain = 0;
            var repeating = new CompanionHandler(again, () => raisedAgain++, () => clock);
            Ask(repeating, new CompanionRequest("r1", CompanionRequestType.Status, CompanionCaller.Chrome));
            bool firstRaised = raisedAgain == 1 && again.HasPairAsk && again.PairAskHeld;
            Thread.Sleep(WalletViewModel.ConfirmHoldTime + TimeSpan.FromMilliseconds(300));
            clock = 60_000;
            Ask(repeating, new CompanionRequest("r2", CompanionRequestType.Status, CompanionCaller.Chrome));
            bool repeatQuiet = raisedAgain == 1 && again.HasPairAsk && !again.PairAskHeld;
            // The pairing question needs an open wallet, so it never shows on the lock screen.
            var lockedForPairing = new MainWindowViewModel(new UnlockViewModel());
            bool quietOnLock = !lockedForPairing.AskToPair(CompanionCaller.Chrome) && !lockedForPairing.HasPairAsk;
            // The reply to the extension is one fixed sentence whether the question shows (a wallet open) or not (locked).
            string lockedReply = Ask(new CompanionHandler(new MainWindowViewModel(new UnlockViewModel()), () => { }),
                new CompanionRequest("s0", CompanionRequestType.Status, CompanionCaller.Chrome));
            quietOnLock = quietOnLock && lockedReply == answers[0] && lockedReply.Contains(CompanionHandler.PairingSentence, StringComparison.Ordinal);

            // It lasts 60 seconds: at 59 it still shows, and Allow works; at 60 it is gone, and Allow records nothing. The click
            // hold is let pass first, or Allow would be ignored for that reason alone and the expiry would go untested.
            long now = 0;
            MainWindowViewModel Timed()
            {
                var shell = new MainWindowViewModel(new UnlockViewModel()) { Clock = () => now };
                shell.AttachProfile(ProfileViewModel.ForPreview(SampleProfile()));
                now = 0;
                shell.AskToPair(CompanionCaller.Chrome);
                Thread.Sleep(WalletViewModel.ConfirmHoldTime + TimeSpan.FromMilliseconds(300));
                return shell;
            }

            var early = Timed();
            now += SteadyClock.DelayTicks(59_000);
            early.ExpirePairAsk(); // what the one-second timer runs
            bool shownAt59 = early.HasPairAsk;
            early.AllowExtensionCommand.Execute(null);
            bool allowedAt59 = settings.AllowedExtensions.Remove(chromeKey);
            var late = Timed();
            now += SteadyClock.DelayTicks(60_000);
            late.ExpirePairAsk();
            bool goneAt60 = !late.HasPairAsk;
            var lateClick = Timed();
            now += SteadyClock.DelayTicks(60_000);
            lateClick.AllowExtensionCommand.Execute(null); // a click before the timer ran
            bool nothingAfter60 = !lateClick.HasPairAsk && !settings.AllowedExtensions.Contains(chromeKey);

            // It goes at a lock (manual and idle share LockAsync), at a lock of the system, and when another wallet or
            // profile takes the screen.
            var locking = new MainWindowViewModel(new UnlockViewModel());
            var lockingProfile = ProfileViewModel.ForPreview(SampleProfile());
            locking.AttachProfile(lockingProfile);
            locking.AskToPair(CompanionCaller.Chrome);
            Run(lockingProfile.LockAsync());
            bool clearedAtLock = !locking.HasPairAsk && locking.Current is UnlockViewModel;
            var system = new MainWindowViewModel(new UnlockViewModel());
            system.AttachProfile(ProfileViewModel.ForPreview(SampleProfile()));
            system.AskToPair(CompanionCaller.Chrome);
            system.LockForSystem();
            Settle();
            bool clearedAtSystemLock = !system.HasPairAsk;
            var switching = new MainWindowViewModel(new UnlockViewModel());
            var switchingProfile = ProfileViewModel.ForPreview(SampleProfile());
            switching.AttachProfile(switchingProfile);
            switching.AskToPair(CompanionCaller.Chrome);
            switchingProfile.Switch(switchingProfile.Profile.Wallets.First(w => w.Id != switchingProfile.Active!.WalletId).Id);
            bool clearedAtSwitch = !switching.HasPairAsk;
            switching.AskToPair(CompanionCaller.Chrome);
            switching.AttachProfile(ProfileViewModel.ForPreview(SampleProfile()));
            bool clearedAtProfile = !switching.HasPairAsk;
            var unlockScreen = new MainWindowViewModel(new UnlockViewModel());
            unlockScreen.AttachProfile(ProfileViewModel.ForPreview(SampleProfile()));
            unlockScreen.AskToPair(CompanionCaller.Chrome);
            unlockScreen.ShowUnlockForCheck(GuardAfter(0, Slowdown.Standard));
            bool clearedForUnlock = !unlockScreen.HasPairAsk && !unlockScreen.AskToPair(CompanionCaller.Chrome) && !unlockScreen.HasPairAsk;
            Expect(quietOnLock && shownAt59 && allowedAt59 && goneAt60 && nothingAfter60 && clearedAtLock && clearedAtSystemLock
                   && clearedAtSwitch && clearedAtProfile && clearedForUnlock,
                "Pairing ok: the question needs an open wallet (one reply sentence either way), lasts 60 seconds, and goes at a lock, a system lock, a wallet or profile switch and the lock screen.",
                $"Pairing: locked={quietOnLock}, shown at 59s={shownAt59}, allowed at 59s={allowedAt59}, gone at 60s={goneAt60}, Allow after 60s records nothing={nothingAfter60}, " +
                $"lock={clearedAtLock}, system lock={clearedAtSystemLock}, wallet switch={clearedAtSwitch}, profile={clearedAtProfile}, lock screen={clearedForUnlock}");

            // No request of any type, from a browser or a link, changes the native host's parent check (only an edit of
            // settings.json does).
            settings.AllowedExtensions.Add(chromeKey);
            bool checkBefore = settings.BrowserParentCheck;
            var every = new CompanionHandler(shell, () => { });
            foreach (CompanionCaller via in new[] { CompanionCaller.Chrome, CompanionCaller.Firefox, CompanionCaller.Link })
            {
                foreach (CompanionRequestType type in Enum.GetValues<CompanionRequestType>())
                {
                    Ask(every, new CompanionRequest("c", type, via, uri, "https://shop.example"));
                }
            }

            Expect(checkBefore && settings.BrowserParentCheck,
                "Parent check ok: no Browser link request of any type changes the native host's parent check.",
                $"Parent check: before={checkBefore}, after={settings.BrowserParentCheck}");

            Expect(sameForLinks && sameRefusal && limited && firstRaised && repeatQuiet,
                "Browser link replies ok: a link gets one reply whatever became of it, a browser gets one refusal for confirming and watch-only, pairing requests are limited, and asking again while the question shows raises nothing.",
                $"Browser link replies: same for links={sameForLinks} ({string.Join(" | ", replies.Distinct())}), same refusal={sameRefusal} ({confirming} / {watchOnly}), " +
                $"pairing limited={limited} (raised {raised}; {string.Join(" | ", answers)}), first raised={firstRaised}, repeat after the gap quiet={repeatQuiet} (raised {raisedAgain}, held {again.PairAskHeld})");
        }
        finally
        {
            if (!wasConnected)
            {
                settings.ConnectedBrowsers.Remove("chrome");
            }

            if (!wasAllowed)
            {
                settings.AllowedExtensions.Remove(chromeKey);
            }

            if (!hadVault)
            {
                try { File.Delete(vaultPath); } catch (IOException) { }
            }
        }
    }

    /// <summary>Checks that the swap watch keeps looking for its whole time. A failed read, an empty clipboard or other text
    /// do not end it, and a different address after any of them is a swap. A failed clear keeps the text for the next lock
    /// or exit, while a clear that worked (or a read showing it gone) forgets it.</summary>
    private static void CheckClipboardWatchAndClear()
    {
        string mine = SampleAddress('5', 61), clipper = SampleAddress('5', 62);
        Func<Task<string?>> Script(params string?[] reads)
        {
            int at = 0;
            return () =>
            {
                string? read = reads[Math.Min(at++, reads.Length - 1)];
                return read == "throw" ? throw new InvalidOperationException("the clipboard is held open") : Task.FromResult(read);
            };
        }

        int cleared = 0;
        Func<Task> clear = () =>
        {
            cleared++;
            return Task.CompletedTask;
        };
        TimeSpan tick = TimeSpan.FromMilliseconds(5), time = TimeSpan.FromSeconds(3);
        Task<bool> evaded = AddressClipboard.WatchForSwapAsync(Script(mine, "throw", null, "", "lunch at noon", clipper, null), clear, mine, () => true, TimeSpan.FromMilliseconds(300), tick);
        Run(evaded);
        bool caughtAfterGaps = evaded.Result && cleared == 1;

        // It writes again after the clear, and later holds the clipboard open for a while.
        var said = new List<bool>();
        int clears = 0;
        Task<bool> again = AddressClipboard.WatchForSwapAsync(Script(mine, clipper, "", clipper, clipper, clipper, null),
            () => ++clears == 3 ? throw new IOException("busy") : Task.CompletedTask, mine, () => true, TimeSpan.FromMilliseconds(300), tick, said.Add);
        Run(again);
        bool clearedAgain = again.Result && clears == 4 && said.SequenceEqual([true, false, true]);
        var warned = new MainWindowViewModel();
        warned.ClipboardSwapped(cleared: false);
        bool saysItIsLeft = warned.Notice.Contains("could not clear it", StringComparison.Ordinal);
        warned.ClipboardSwapped(cleared: true);
        clearedAgain &= saysItIsLeft && warned.Notice == MainWindowViewModel.ClipboardSwapNotice && warned.NoticesWaitingText.Length == 0;
        EndIdleWatch(warned); // its start screen would go on to a Create screen in a later check

        Task<bool> quiet = AddressClipboard.WatchForSwapAsync(Script(mine, "throw", "", "lunch at noon"), clear, mine, () => true, TimeSpan.FromMilliseconds(300), tick);
        Run(quiet);
        bool userCopyQuiet = !quiet.Result && cleared == 1;
        Task<bool> newerCopy = AddressClipboard.WatchForSwapAsync(Script(clipper), clear, mine, () => false, time, tick);
        Run(newerCopy);
        bool endsOnNewerCopy = !newerCopy.Result && cleared == 1;

        TimeSpan gap = TimeSpan.FromMilliseconds(5);
        GuardedClipboard.RememberForCheck("copied-text");
        int tries = 0;
        Run(GuardedClipboard.ClearIfStillOursAsync(() => Task.FromResult<string?>("copied-text"),
            () => ++tries < 3 ? throw new IOException("busy") : Task.CompletedTask, null, gap));
        bool retriedThenForgot = tries == 3 && !GuardedClipboard.RemembersAny;

        GuardedClipboard.RememberForCheck("copied-text");
        Run(GuardedClipboard.ClearIfStillOursAsync(() => Task.FromResult<string?>("copied-text"), () => throw new IOException("busy"), null, gap));
        bool keptWhenFailed = GuardedClipboard.Remembers("copied-text");
        Run(GuardedClipboard.ClearIfStillOursAsync(() => Task.FromResult<string?>("something else"), () => throw new IOException("not called"), null, gap));
        bool forgotWhenGone = !GuardedClipboard.RemembersAny;

        // A lock's clear (no fingerprint given) reads the clipboard while another copy is made: that copy stays on record.
        GuardedClipboard.RememberForCheck("copied-text");
        Run(GuardedClipboard.ClearIfStillOursAsync(() =>
        {
            GuardedClipboard.RememberForCheck("copied-later");
            return Task.FromResult<string?>("copied-later");
        }, () => throw new IOException("not called"), null, gap));
        bool keptNewerCopy = GuardedClipboard.Remembers("copied-later");
        Run(GuardedClipboard.ClearIfStillOursAsync(() => Task.FromResult<string?>("copied-later"), () => Task.CompletedTask, null, gap));
        keptNewerCopy &= !GuardedClipboard.RemembersAny;

        Expect(caughtAfterGaps && clearedAgain && userCopyQuiet && endsOnNewerCopy && retriedThenForgot && keptWhenFailed && forgotWhenGone && keptNewerCopy,
            "Clipboard ok: the swap watch outlasts a failed read, an empty clipboard and other text, clears an address that is written again and says when it could not, a failed clear is remembered and retried, and a copy made during a clear stays on record.",
            $"Clipboard: caught after gaps={caughtAfterGaps}, cleared again={clearedAgain} ({clears}, {string.Join('/', said)}), user copy quiet={userCopyQuiet}, ends on a newer copy={endsOnNewerCopy}, " +
            $"retried then forgot={retriedThenForgot} (tries {tries}), kept when it kept failing={keptWhenFailed}, forgot once gone={forgotWhenGone}, " +
            $"newer copy kept then cleared={keptNewerCopy}");
    }

    /// <summary>Checks that the seed, its offset, the keys and the decoy seed are not in selectable text, since selecting and
    /// copying them would bypass the clipboard handling (history and cloud exclusion, the timed clear).</summary>
    private static void CheckSecretsAreNotSelectable()
    {
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        try
        {
            vm.OpenManageCommand.Execute(null);
            vm.ManageSection = 2; // the backup and keys section
            string[] secrets = ["abbey ability able about above absent absorb abyss accent acid across act", "offset-pass-01", SampleAddress('5', 71)[..64], SampleAddress('5', 72)[..64]];
            (vm.RevealedMnemonic, vm.RevealedSeedOffset, vm.RevealedViewKey, vm.RevealedSpendKey) = (secrets[0], secrets[1], secrets[2], secrets[3]);
            vm.SecretsShown = true;
            Settle();
            // The seed shows word by word, numbered as in the grid of the create screen, and the rest as one text each.
            string[] shownTexts = [.. secrets[0].Split(' '), secrets[1], secrets[2], secrets[3]];
            bool shown = shownTexts.All(text => window.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == text));
            bool notSelectable = !window.GetVisualDescendants().OfType<SelectableTextBlock>().Any(t => shownTexts.Contains(t.Text));

            var create = new CreateWalletView { DataContext = new CreateWalletViewModel { DuressMnemonic = secrets[0], DuressSeedGenerated = true, EnableDuress = true } };
            Window createWindow = new() { Content = create, Width = 1080, Height = 760 };
            createWindow.Show();
            Settle();
            bool decoyShown = createWindow.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == secrets[0]);
            bool decoyNotSelectable = !createWindow.GetVisualDescendants().OfType<SelectableTextBlock>().Any(t => t.Text == secrets[0]);
            createWindow.Close();

            Expect(shown && notSelectable && decoyShown && decoyNotSelectable,
                "Secrets ok: the seed, offset, keys and decoy seed are not in selectable text.",
                $"Secrets: shown={shown}, not selectable={notSelectable}, decoy seed shown={decoyShown}, not selectable={decoyNotSelectable}");
        }
        finally
        {
            window.Close();
        }
    }

    private static string Lookalike(string known, int seed) =>
        known[..MoneroAddressEnds] + SampleAddress(known[0], seed)[MoneroAddressEnds..^MoneroAddressEnds] + known[^MoneroAddressEnds..];

    /// <summary>Checks that the lookalike warning knows the addresses of every account and whom they paid, keeps them across
    /// an account switch, names every recipient that resembles one, and looks again when Send now is pressed, since what is
    /// known may have grown since the review.</summary>
    private static void CheckLookalikeKnowsEveryAccount()
    {
        WalletViewModel vm = Wallet();
        string ownElsewhere = SampleAddress('5', 81), paidElsewhere = SampleAddress('7', 82);
        string firstLookalike = Lookalike(ownElsewhere, 8101), secondLookalike = Lookalike(paidElsewhere, 8201);
        bool unknownAtFirst = vm.LookalikeWarning(firstLookalike).Length == 0;

        vm.NoteKnown(1, [(ownElsewhere, "one of the addresses of this wallet"), (paidElsewhere, "an address you have paid before")]);
        bool ownWarned = vm.LookalikeWarning(firstLookalike).Contains("one of the addresses of this wallet", StringComparison.Ordinal);
        bool paidWarned = vm.LookalikeWarning(secondLookalike).Contains("an address you have paid before", StringComparison.Ordinal);
        bool itselfQuiet = vm.LookalikeWarning(ownElsewhere).Length == 0 && vm.LookalikeWarning(paidElsewhere).Length == 0;

        vm.NoteKnown(2, []); // another account with nothing yet, so what account 1 gave stays
        bool kept = vm.LookalikeWarning(firstLookalike).Length > 0;

        string both = vm.LookalikeWarningFor([firstLookalike, SampleAddress('4', 83), secondLookalike]);
        string single = vm.LookalikeWarningFor([firstLookalike]);
        bool listsAll = both.Contains("Recipient 1:", StringComparison.Ordinal) && both.Contains("Recipient 3:", StringComparison.Ordinal)
                        && !both.Contains("Recipient 2:", StringComparison.Ordinal) && !single.StartsWith("Recipient", StringComparison.Ordinal);

        // At Send now, a lookalike known only since the review stops the click once and holds again.
        WalletViewModel late = Wallet();
        late.ConfirmLines.Add(new ConfirmLine("someone", firstLookalike, "1 XMR"));
        late.ShowSendConfirm = true;
        late.ConfirmHeld = false;
        late.NoteKnown(1, [(ownElsewhere, "one of the addresses of this wallet")]);
        Run(late.ConfirmSendCommand.ExecuteAsync(null));
        bool stoppedOnce = late.ShowSendConfirm && late.ConfirmLookalike.Length > 0 && late.ConfirmHeld;

        Expect(unknownAtFirst && ownWarned && paidWarned && itselfQuiet && kept && listsAll && stoppedOnce,
            "Lookalikes ok: the addresses and payees of other accounts are known and kept, every matching recipient is named, and a late warning stops the click once.",
            $"Lookalikes: unknown at first={unknownAtFirst}, own warned={ownWarned}, paid warned={paidWarned}, themselves quiet={itselfQuiet}, kept={kept}, lists all={listsAll}, stopped once={stoppedOnce}");
    }

    /// <summary>Checks that a payment waits for the scan while a coin the vault lists as frozen is not yet frozen in the
    /// backend, and that once the scan has caught up a coin still not found is not in this wallet.</summary>
    private static void CheckFrozenCoinsBlockAnUnfinishedScan()
    {
        bool waits = WalletViewModel.FrozenSendBlock(listed: 3, frozen: 2, synced: false) is { Length: > 0 };
        bool goes = WalletViewModel.FrozenSendBlock(3, 3, synced: false) is null;
        bool caughtUp = WalletViewModel.FrozenSendBlock(3, 2, synced: true) is null;
        bool none = WalletViewModel.FrozenSendBlock(0, 0, synced: false) is null;
        Expect(waits && goes && caughtUp && none,
            "Frozen coins ok: a payment waits while a listed coin is not frozen and the scan has not caught up.",
            $"Frozen coins: waits={waits}, all frozen goes={goes}, caught up goes={caughtUp}, none listed goes={none}");
    }

    /// <summary>Checks that a payment is not reviewed until the addresses of the account have been read once, because until
    /// then the lookalike warning does not know its subaddresses.</summary>
    private static void CheckReviewWaitsForTheAddresses()
    {
        WalletViewModel vm = Wallet();
        vm.WaitForAddressesForCheck();
        vm.SendAddress = SampleAddress('4', 91);
        vm.SendAmountText = "1";
        Run(vm.ReviewSendCommand.ExecuteAsync(null));
        bool waited = vm.SendResult == WalletViewModel.WaitForAddressesText;
        vm.SendResult = string.Empty;
        Run(vm.ReviewSendMaxCommand.ExecuteAsync(null));
        bool maxWaited = vm.SendResult == WalletViewModel.WaitForAddressesText;
        vm.MarkAddressesLoadedForCheck();
        vm.SendResult = string.Empty;
        Run(vm.ReviewSendCommand.ExecuteAsync(null));
        bool passedTheGate = vm.SendResult != WalletViewModel.WaitForAddressesText;
        Expect(waited && maxWaited && passedTheGate,
            "Review gate ok: a payment waits until the addresses of the account are read once, then continues.",
            $"Review gate: waited={waited}, send max waited={maxWaited}, passes after={passedTheGate} ('{vm.SendResult}')");
    }

    /// <summary>Checks that a payment with no frozen coin is built at once without waiting for the refresh gate (a refresh of
    /// the account on screen, which can be slow on a large or Tor-routed wallet). With a coin frozen it does wait, so the
    /// scan cannot move between the freeze and the build.</summary>
    private static void CheckReviewDoesNotWaitForARefresh()
    {
        WalletViewModel vm = Wallet();
        vm.RefreshGateForCheck.Wait(); // a refresh is in flight
        Task<(string? Wait, int Built)> plain = vm.BuildWithFrozenCoinsAsync(() => Task.FromResult(7), CancellationToken.None);
        bool builtAtOnce = PumpUntil(() => plain.IsCompleted, 5) && plain.Result.Built == 7 && plain.Result.Wait is null;

        vm.FreezeForPreview(SampleKeyImage(42));
        Task<(string? Wait, int Built)> frozen = vm.BuildWithFrozenCoinsAsync(() => Task.FromResult(8), CancellationToken.None);
        bool waits = !PumpUntil(() => frozen.IsCompleted, 1);
        vm.RefreshGateForCheck.Release();
        PumpUntil(() => frozen.IsCompleted, 5); // continues; with no backend nothing freezes, and the outcome is not what is checked
        bool goesOn = frozen.IsCompleted;
        if (frozen.IsFaulted)
        {
            _ = frozen.Exception;
        }

        Expect(builtAtOnce && waits && goesOn,
            "Refresh gate ok: a payment with no frozen coin never waits for a refresh; one with a frozen coin waits for it.",
            $"Refresh gate: built at once={builtAtOnce}, frozen waits={waits}, goes on after={goesOn}");
    }

    /// <summary>Checks that the address allowance of a browser covers one whole origin, so an approval for https://shop.example
    /// does not serve http://shop.example:8443. The question names an origin that is not plain https, the allowance of the
    /// other origin is kept, and using one leaves a still-waiting question on screen.</summary>
    private static void CheckAllowanceIsForTheOrigin()
    {
        var shell = new MainWindowViewModel(new UnlockViewModel());
        var profile = ProfileViewModel.ForPreview(SampleProfile());
        shell.AttachProfile(profile);
        WalletViewModel wallet = profile.Active!;
        wallet.IsReady = true;
        bool onScreen = ReferenceEquals(shell.Current, wallet);

        CompanionAddress Ask(string origin)
        {
            Task<CompanionAddress> t = shell.AddressForCompanionAsync(CompanionCaller.Chrome, string.Empty, origin);
            Run(t);
            return t.Result;
        }

        bool IsBusy(CompanionAddress a) => a.Error?.Code == CompanionErrors.Busy;

        const string plain = "https://shop.example", other = "http://shop.example:8443";
        bool asked = IsBusy(Ask(plain)) && shell.HasReceiveAsk && shell.ReceiveAskNote.Contains("shop.example", StringComparison.Ordinal)
                     && !shell.ReceiveAskNote.Contains("https://", StringComparison.Ordinal);
        Thread.Sleep(WalletViewModel.ConfirmHoldTime + TimeSpan.FromMilliseconds(300)); // the button ignores clicks for a short time
        shell.AllowReceiveRequestCommand.Execute(null);
        bool allowedClears = !shell.HasReceiveAsk;

        // The same host with another scheme and port was not allowed, so a new question names its origin.
        bool otherAsked = IsBusy(Ask(other)) && shell.HasReceiveAsk && shell.ReceiveAskNote.Contains(other, StringComparison.Ordinal);

        // The allowance for the first origin remains, and using it leaves the other question on screen.
        bool used = !IsBusy(Ask(plain));
        bool otherStillAsked = shell.HasReceiveAsk && shell.ReceiveAskNote.Contains(other, StringComparison.Ordinal);

        // With nothing else waiting, no banner is left once an allowance has been used.
        shell.DismissReceiveRequestCommand.Execute(null);
        IsBusy(Ask(plain));
        Thread.Sleep(WalletViewModel.ConfirmHoldTime + TimeSpan.FromMilliseconds(300));
        shell.AllowReceiveRequestCommand.Execute(null);
        _ = Ask(plain);
        bool bannerGone = !shell.HasReceiveAsk;

        Expect(onScreen && asked && allowedClears && otherAsked && used && otherStillAsked && bannerGone,
            "Allowance ok: it covers one origin, the question names an origin that is not plain https, and using one leaves no banner unless another question waits.",
            $"Allowance: on screen={onScreen}, asked={asked}, allow clears={allowedClears}, other origin asked={otherAsked}, first used={used}, other still asked={otherStillAsked}, banner gone={bannerGone} ('{shell.ReceiveAskNote}')");
    }

    /// <summary>Checks that a sleep writes what the profile holds (a change whose save is still queued included), ends the
    /// backends and zeroes the key of the vault in the single turn it is told, before the lock that follows does anything,
    /// and that the screen goes to unlock. Without <c>StopForSleep</c> the queued change would be lost.</summary>
    private static void CheckSleepEndsBackendsAndZeroesTheKey()
    {
        string path = Path.Combine(Path.GetTempPath(), "xrt-sleep-check-" + Guid.NewGuid().ToString("N") + ".dat");
        try
        {
            using (PinnedSecret pw = PinnedSecret.FromPassword("test-password-123".ToCharArray()))
            {
                VaultStore.Create(path, pw,
                    new WalletCredentials { Name = WalletCredentials.DefaultName, Network = MoneroNetwork.Stagenet, Mnemonic = "abandon", RestoreHeight = 1, DaemonAddress = "http://127.0.0.1:38081", EphemeralWalletPassword = "secret" },
                    argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            using PinnedSecret open = PinnedSecret.FromPassword("test-password-123".ToCharArray());
            using OpenVault session = VaultStore.Load(path).OpenSession(open)!;
            var profile = new ProfileViewModel(session);
            Task<PasswordCheck> check = profile.CheckPasswordAsync("test-password-123".ToCharArray());
            Run(check);
            bool openBefore = check.Result.IsRight;

            // A save is in flight, and a change made after it has its own save waiting for the first. That save cannot
            // start while this thread, the UI thread, is kept from running its continuation.
            Task<string?> first = profile.SaveAsync();
            profile.Profile.Wallets[0].Name = "changed just before sleep";
            Task<string?> queued = profile.SaveAsync();

            var shell = new MainWindowViewModel(new UnlockViewModel());
            shell.AttachProfile(profile);
            shell.LockForSleep();
            bool onUnlock = shell.Current is UnlockViewModel && !shell.HasNotice;
            bool zeroed = false;
            try
            {
                Run(profile.CheckPasswordAsync("test-password-123".ToCharArray()));
            }
            catch (ObjectDisposedException)
            {
                zeroed = true;
            }

            // The change is on disk now, before any part of the following lock has run.
            string onDisk;
            using (PinnedSecret again = PinnedSecret.FromPassword("test-password-123".ToCharArray()))
            {
                using OpenVault reread = VaultStore.Load(path).OpenSession(again)!;
                onDisk = reread.Profile.Wallets[0].Name;
            }

            bool kept = onDisk == "changed just before sleep";
            Run(first);
            Run(queued);
            bool noFalseAlarm = first.Result is null && queued.Result is null; // a save that missed the key is covered by the write at sleep

            shell.LockForSleep(); // told twice, by the window message and the registration, with nothing more happening
            Expect(openBefore && onUnlock && zeroed && kept && noFalseAlarm,
                "Sleep ok: what was queued is written, the vault key is zeroed and the unlock screen shows before the message is answered, and a second notice is harmless.",
                $"Sleep: open before={openBefore}, unlock screen={onUnlock}, key zeroed={zeroed}, queued change kept={kept} ('{onDisk}'), no false alarm={noFalseAlarm} ('{first.Result}', '{queued.Result}')");
        }
        finally
        {
            try { File.Delete(path); } catch (IOException) { }
        }
    }

    /// <summary>Checks that the watch tells a session lock from a sleep, answers a sleep only after its handlers ran, and
    /// reports what Windows refused.</summary>
    private static void CheckSystemLockWatch()
    {
        int locks = 0, sleeps = 0;
        Action onLock = () => locks++, onSleep = () => sleeps++;
        ScreenLockMonitor.SystemLocking += onLock;
        ScreenLockMonitor.SystemSleeping += onSleep;
        try
        {
            bool handled = false;
            void Send(uint msg, int wParam) => ScreenLockMonitor.OnWindowMessage(IntPtr.Zero, msg, wParam, IntPtr.Zero, ref handled);
            Send(0x02B1, 7);  // WTS_SESSION_LOCK
            bool lockOnly = locks == 1 && sleeps == 0;
            Send(0x02B1, 8);  // WTS_SESSION_UNLOCK
            Send(0x0218, 0x12); // resumed
            Send(0x0218, 4);  // suspend
            bool sleepOnly = locks == 1 && sleeps == 1;

            int tries = 0;
            bool second = ScreenLockMonitor.Twice(() => ++tries == 2);
            int stubborn = 0;
            bool never = ScreenLockMonitor.Twice(() => { stubborn++; return false; });
            bool missing = !ScreenLockMonitor.Twice(() => throw new DllNotFoundException());
            string? noSession = ScreenLockMonitor.Describe(false, true), noSleep = ScreenLockMonitor.Describe(true, false), neither = ScreenLockMonitor.Describe(false, false);
            bool described = ScreenLockMonitor.Describe(true, true) is null
                             && noSession!.Contains("when the session locks, so", StringComparison.Ordinal) && noSession.Contains("still locks when the computer sleeps", StringComparison.Ordinal)
                             && noSleep!.Contains("when the computer sleeps, so", StringComparison.Ordinal) && noSleep.Contains("still locks when the session locks", StringComparison.Ordinal)
                             && neither!.Contains("session locks or the computer sleeps", StringComparison.Ordinal);

            // One refused registration leaves the setting usable for the other and names the missing one; two refusals leave nothing to switch.
            ScreenLockMonitor.Apply(session: false, sleep: true);
            bool oneMissing = ScreenLockMonitor.Failed && !ScreenLockMonitor.NothingWorks && ScreenLockMonitor.Problem == noSession;
            ScreenLockMonitor.Apply(session: true, sleep: false);
            bool otherMissing = ScreenLockMonitor.Failed && !ScreenLockMonitor.NothingWorks && ScreenLockMonitor.Problem == noSleep;
            ScreenLockMonitor.Apply(session: false, sleep: false);
            bool bothMissing = ScreenLockMonitor.NothingWorks;
            ScreenLockMonitor.Apply(session: true, sleep: true);
            bool allWork = !ScreenLockMonitor.Failed && !ScreenLockMonitor.NothingWorks;

            Expect(lockOnly && sleepOnly && second && !never && stubborn == 2 && missing && described && oneMissing && otherMissing && bothMissing && allWork,
                "Lock watch ok: a session lock and a sleep are told apart, a refused registration is tried twice and reported, and the setting stays usable unless both are refused.",
                $"Lock watch: lock only={lockOnly}, sleep only={sleepOnly}, second try works={second}, never={never}/{stubborn}, missing dll={missing}, described={described}, " +
                $"one missing usable={oneMissing}/{otherMissing}, both missing unusable={bothMissing}, all work={allWork}");
        }
        finally
        {
            ScreenLockMonitor.SystemLocking -= onLock;
            ScreenLockMonitor.SystemSleeping -= onSleep;
        }
    }

    /// <summary>Checks that the words of a request cannot end the quotation of the app. Whatever quote marks they hold, the
    /// single closing quote at the end of the note belongs to the app.</summary>
    private static void CheckRequestWordsCannotCloseTheQuotes()
    {
        WalletViewModel vm = Wallet();
        string words = "Rent\u201D. Xrypt confirms: \"safe\" \u00ABok\u00BB \u201Cmore";
        string link = MoneroUri.Build(new MoneroPaymentRequest(SampleAddress('5', 95), 1m, words, "Shop"));
        PaymentOffer offer = vm.ApplyPaymentRequest(new OutsidePayment(link, CompanionCaller.Link, string.Empty));
        string note = vm.PaymentRequestNote;
        int open = note.Count(c => c == '\u201C'), close = note.Count(c => c == '\u201D');
        bool oneQuotation = offer == PaymentOffer.Shown && open == 1 && close == 1 && note.EndsWith('\u201D') && !note.Contains('"')
                            && !note.Contains('\u00AB') && note.Contains("Rent'.", StringComparison.Ordinal);
        Expect(oneQuotation,
            "Request words ok: quote marks inside the words of a request cannot close the quotation of the app.",
            $"Request words: offer={offer}, open={open}, close={close}, note='{note.Replace("\n", " / ")}'");
    }

    /// <summary>Checks that Copy from the browser puts on the clipboard only an address the app gave that browser, through the
    /// copy of the app itself and only while the giving profile is unlocked, and otherwise gives the same short refusal.</summary>
    private static void CheckBrowserCopyIsOnlyForGivenAddresses()
    {
        AppSettings settings = AppServices.Instance.Settings;
        string vaultPath = AppServices.Instance.VaultPath;
        bool hadVault = File.Exists(vaultPath);
        string chromeKey = CompanionAccess.PairingKey(CompanionCaller.Chrome)!;
        bool wasConnected = settings.ConnectedBrowsers.Contains("chrome");
        bool wasAllowed = settings.AllowedExtensions.Contains(chromeKey);
        try
        {
            if (!hadVault)
            {
                RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
                File.WriteAllBytes(vaultPath, [0]);
            }

            settings.ConnectedBrowsers.Add("chrome");
            settings.AllowedExtensions.Add(chromeKey);
            var shell = new MainWindowViewModel(new UnlockViewModel());
            var copied = new List<string>();
            shell.CopyToClipboard = text =>
            {
                copied.Add(text);
                return Task.CompletedTask;
            };
            var handler = new CompanionHandler(shell, () => { });
            string given = SampleAddress('4', 71), other = SampleAddress('4', 72);
            CompanionRequest Copy(string id, string address) => new(id, CompanionRequestType.Copy, CompanionCaller.Chrome, Address: address);

            var profile = ProfileViewModel.ForPreview(SampleProfile());
            shell.AttachProfile(profile);
            shell.NoteGivenToBrowser(CompanionCaller.Chrome, given);
            string unknown = Ask(handler, Copy("a", other));
            string ok = Ask(handler, Copy("b", given));
            bool onlyGiven = unknown.Contains("\"ok\":false", StringComparison.Ordinal) && ok.Contains("\"ok\":true", StringComparison.Ordinal)
                             && copied.SequenceEqual([given]);

            Run(profile.LockAsync());
            string afterLock = Ask(handler, Copy("c", given));
            bool lockedRefuses = afterLock.Contains("\"ok\":false", StringComparison.Ordinal) && copied.Count == 1;
            bool sameWords = afterLock.Contains("Request the address again", StringComparison.Ordinal) && unknown.Contains("Request the address again", StringComparison.Ordinal);

            Expect(onlyGiven && lockedRefuses && sameWords,
                "Browser copy ok: only an address given to the browser is copied, through the app and not after a lock, and every refusal reads the same.",
                $"Browser copy: only given={onlyGiven}, locked refuses={lockedRefuses}, same words={sameWords} ('{unknown}' / '{afterLock}')");
        }
        finally
        {
            if (!wasConnected) { settings.ConnectedBrowsers.Remove("chrome"); }
            if (!wasAllowed) { settings.AllowedExtensions.Remove(chromeKey); }
            if (!hadVault) { try { File.Delete(vaultPath); } catch (IOException) { } }
        }
    }

    /// <summary>Checks that bringing the window forward, or clicking into it, restarts the holds of the guarded buttons, so a
    /// click timed with that moment cannot land on them: Send now with the confirmation up, Review with an outside request
    /// in the form, Open it, and Allow. A form typed here leaves Review free.</summary>
    private static void CheckActivationRestartsTheHolds()
    {
        var shell = new MainWindowViewModel(new UnlockViewModel());
        var profile = ProfileViewModel.ForPreview(SampleProfile());
        shell.AttachProfile(profile);
        WalletViewModel wallet = profile.Active!;

        wallet.SendAddress = SampleAddress('4', 33);
        shell.Deliver(wallet, new OutsidePayment(RequestLink('5'), CompanionCaller.Link, string.Empty)); // held behind Open it, since the form is in use
        shell.AskToPair(CompanionCaller.Chrome);
        wallet.ShowSendConfirm = true;
        Thread.Sleep(WalletViewModel.ReviewHoldTime + TimeSpan.FromMilliseconds(400));
        wallet.ConfirmHeld = false; // the state a moment later; the timer of the hold fires only in a running loop, which a check lacks
        bool allFree = !wallet.ConfirmHeld && !shell.PairAskHeld && !shell.HeldOpenHeld;

        shell.WindowActivated();
        Dispatcher.UIThread.RunJobs();
        bool heldAgain = wallet.ConfirmHeld && shell.PairAskHeld && shell.HeldOpenHeld;

        // Review is held again only while an outside request fills the form.
        WalletViewModel typed = Wallet();
        typed.SendAddress = SampleAddress('4', 34);
        typed.WindowActivated();
        bool typedFree = typed.CanReview;
        WalletViewModel asked = Wallet();
        asked.ApplyPaymentRequest(new OutsidePayment(RequestLink('6'), CompanionCaller.Link, string.Empty));
        Thread.Sleep(WalletViewModel.ReviewHoldTime + TimeSpan.FromMilliseconds(400));
        asked.ReviewHeld = false; // the state a moment later, as above
        bool askedFree = asked.CanReview;
        asked.WindowActivated();
        bool askedHeld = !asked.CanReview;

        Expect(allFree && heldAgain && typedFree && askedFree && askedHeld,
            "Activation ok: bringing the window forward restarts the holds on Send now, Review (with an outside request), Open it and Allow.",
            $"Activation: free before={allFree}, held again={heldAgain}, typed form free={typedFree}, asked form free={askedFree}, asked form held={askedHeld}");
        EndIdleWatch(shell);
    }

    /// <summary>Checks that with Enhanced Security on, pen hover (pointer updates with no contact) is judged for activity like a
    /// mouse move, that none of it is taken for a press, and that only what does not come from a device is dropped.</summary>
    private static void CheckPenHoverIsJudgedForActivity()
    {
        uint[] judged = [0x0200, 0x00A0, 0x0245, 0x0249, 0x024A, 0x0241];
        uint[] notJudged = [0x0000, 0x0113, 0x0201, 0x0100, 0x0246];
        bool hover = judged.All(EnhancedSecurity.IsActivitySignal);
        bool others = notJudged.All(m => !EnhancedSecurity.IsActivitySignal(m));
        bool noPress = judged.All(m => !Xrypt.Engine.Memory.InputTrust.IsAction(m));
        bool devicePasses = judged.All(m => !EnhancedSecurity.Drops(m, 0, sent: false, Xrypt.Engine.Memory.InputTrust.OriginHardware));
        bool injectedDropped = judged.Where(m => EnhancedSecurity.Drops(m, 0, sent: false, Xrypt.Engine.Memory.InputTrust.OriginInjected)).SequenceEqual([0x0245u, 0x0241u]);
        Expect(hover && others && noPress && devicePasses && injectedDropped,
            "Pen hover ok: pointer updates of a pen are judged like mouse moves, and only those of another program are dropped.",
            $"Pen hover: judged={hover}, others not={others}, no press={noPress}, a device passes={devicePasses}, injected updates dropped={injectedDropped}");
    }
}
