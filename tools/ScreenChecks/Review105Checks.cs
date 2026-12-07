using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Files;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks of the fixes from the review after 1.0.4: no coin frozen or unfrozen while a payment is under way, a
/// built payment that spends a frozen coin refused, Save waiting for a task under way, and an unlock that finishes after
/// Settings opened over the lock screen opening nothing.</summary>
internal static partial class Program
{
    private static void CheckReview105()
    {
        CheckNoFreezeWhileAPaymentIsUnderWay();
        CheckBuiltPaymentSpendingAFrozenCoinIsRefused();
        CheckSaveWaitsForTheTaskUnderWay();
        CheckUnlockFinishingBehindSettingsOpensNothing();
    }

    /// <summary>A coin cannot be frozen or unfrozen while a payment is being built or reviewed, since that payment was
    /// built with the coins as they were; the Coins tab says why.</summary>
    private static void CheckNoFreezeWhileAPaymentIsUnderWay()
    {
        var failed = new List<string>();
        WalletViewModel vm = WalletCoins();
        CoinRow? row = vm.Coins.FirstOrDefault(c => c.CanFreeze && !c.IsFrozen);
        if (row is null)
        {
            failed.Add("no coin that can be frozen");
        }
        else
        {
            (string Name, Action On, Action Off)[] states =
            [
                ("being built", () => vm.Sending = true, () => vm.Sending = false),
                ("in review", () => vm.ShowSendConfirm = true, () => vm.ShowSendConfirm = false),
            ];
            foreach ((string name, Action on, Action off) in states)
            {
                vm.CoinsNotice = string.Empty;
                on();
                Run(vm.ToggleFreezeCommand.ExecuteAsync(row));
                off();
                if (row.IsFrozen || !vm.CoinsNotice.StartsWith("Coins cannot be frozen or unfrozen while a payment", StringComparison.Ordinal))
                {
                    failed.Add($"{name}: frozen={row.IsFrozen}, notice='{vm.CoinsNotice}'");
                }
            }
        }

        Expect(failed.Count == 0,
            "Freeze during a payment ok: no coin is frozen or unfrozen while a payment is being built or reviewed, and the Coins tab says why.",
            "Freeze during a payment: " + string.Join("; ", failed));
    }

    /// <summary>A payment whose inputs, as wallet-rpc reports them, include a coin the vault lists as frozen is refused
    /// before the review; key images are compared without regard to case, and a payment whose inputs are not reported
    /// is not refused on this ground.</summary>
    private static void CheckBuiltPaymentSpendingAFrozenCoinIsRefused()
    {
        string frozen = SampleKeyImage(41);
        string other = SampleKeyImage(42);
        bool caught = WalletViewModel.SpendsListedCoin([frozen], [other, frozen.ToUpperInvariant()]);
        bool clean = !WalletViewModel.SpendsListedCoin([frozen], [other]);
        bool unreported = !WalletViewModel.SpendsListedCoin([frozen], []);
        Expect(caught && clean && unreported,
            "Frozen coin in a built payment ok: a payment that spends a coin listed as frozen is refused before the review.",
            $"Frozen coin in a built payment: caught={caught}, other coins pass={clean}, unreported inputs pass={unreported}");
    }

    /// <summary>Save refuses while a password change, a restore or a test is under way (Busy), says so, and leaves Busy to
    /// the task that set it.</summary>
    private static void CheckSaveWaitsForTheTaskUnderWay()
    {
        var vm = new SettingsViewModel();
        vm.Busy = true;
        Run(vm.SaveCommand.ExecuteAsync(null));
        bool refused = vm.SavedMessage == "Wait for the task under way to finish, then save again." && vm.Busy;
        vm.Busy = false;
        Expect(refused,
            "Save while busy ok: Save waits for the task under way and leaves it running.",
            $"Save while busy: message='{vm.SavedMessage}', still busy={refused}");
    }

    /// <summary>The right password is pressed on the lock screen and Settings is opened while it is checked. The Settings
    /// gate stays on screen, no wallet opens behind it, the right password is not counted, and Back returns to a lock
    /// screen with the Settings button. Uses a real vault in the throwaway profile (one already there is set aside and
    /// restored).</summary>
    private static void CheckUnlockFinishingBehindSettingsOpensNothing()
    {
        var failed = new List<string>();
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-late-unlock-check";
        bool hadVault = File.Exists(vaultPath);
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            CreateCheckVault(vaultPath);
            var guard = new AttemptLimiter(Path.Combine(Directory.CreateTempSubdirectory("xrt-late-unlock-").FullName, "attempts.json"));
            guard.ConfigureNowForTesting(Slowdown.Off, 0);
            var shell = new MainWindowViewModel(new UnlockViewModel(guard: guard));
            shell.ShowUnlockForCheck(guard);
            var unlock = (UnlockViewModel)shell.Current;
            unlock.Password.Set("main-password-123");
            Task pressed = unlock.UnlockCommand.ExecuteAsync(null); // the key derivation runs off the UI thread
            shell.OpenSettingsCommand.Execute(null);                 // the Settings button, pressed meanwhile
            var gate = shell.Current as SettingsGateViewModel;
            Run(pressed, 60);
            Settle();

            bool stayed = gate is not null && ReferenceEquals(shell.Current, gate) && shell.SettingsOpen && !shell.ShowsSettingsButton;
            bool uncounted = guard.Failures == 0;
            gate?.BackCommand.Execute(null);
            Settle();
            bool back = shell.Current is UnlockViewModel && !shell.SettingsOpen && shell.ShowsSettingsButton;
            if (!stayed || !uncounted || !back)
            {
                failed.Add($"gate stayed={stayed} (on screen: {shell.Current.GetType().Name}), right password uncounted={uncounted} ({guard.Failures}), back to the lock screen={back}");
            }
        }
        finally
        {
            RestoreCheckVault(vaultPath, aside, hadVault);
        }

        Expect(failed.Count == 0,
            "Unlock behind Settings ok: an unlock that finishes after Settings opened over the lock screen opens nothing, and Back returns to the lock screen with the Settings button.",
            "Unlock behind Settings: " + string.Join("; ", failed));
    }
}
