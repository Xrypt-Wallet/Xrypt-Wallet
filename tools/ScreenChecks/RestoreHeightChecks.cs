using System.Globalization;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;
using Xrypt.App;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks a new restore height set from the wallet info in Manage.</summary>
internal static partial class Program
{
    /// <summary>
    /// Checks a new restore height from the wallet info, behind the password. Lowered, it is sealed in the vault with a
    /// new password for the wallet files, so files kept from the old scan no longer open, and the wallet starts again
    /// from the seed. Raised, it is refused while the tip of the node is unknown or when above the tip (capped by the
    /// clock); the first press explains what it hides and the second raises it. It is refused during a payment, worded
    /// the same for a decoy, and the view keeps fitting the window until Change is pressed. Renders both themes with the
    /// box open.
    /// </summary>
    private static void CheckRestoreHeightChange(string outDir)
    {
        var failed = new List<string>();
        string path = Path.Combine(Path.GetTempPath(), "xrt-height-check-" + Guid.NewGuid().ToString("N") + ".dat");
        const string Main = "height-main-password-1";
        const string Duress = "height-duress-password-2";
        var inv = CultureInfo.InvariantCulture;
        var said = new Dictionary<string, List<string>>();
        try
        {
            WalletCredentials real = InfoWallet("Daily", WalletKind.Keys, 1_580_000);
            WalletCredentials decoy = InfoWallet("Daily", WalletKind.Keys, 1_691_000, decoy: true);
            using (PinnedSecret main = PinnedSecret.FromPassword(Main.ToCharArray()))
            using (PinnedSecret duress = PinnedSecret.FromPassword(Duress.ToCharArray()))
            {
                VaultStore.Create(path, main, WalletProfile.OfOne(real), duress, WalletProfile.OfOne(decoy), new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            foreach ((string password, string who, ulong start) in new[] { (Main, "real", 1_580_000UL), (Duress, "decoy", 1_691_000UL) })
            {
                var lines = new List<string>();
                said[who] = lines;
                using PinnedSecret open = PinnedSecret.FromPassword(password.ToCharArray());
                using OpenVault session = VaultStore.Load(path).OpenSession(open)!;
                var profile = new ProfileViewModel(session);
                (WalletViewModel vm, Window window) = OpenInfoSheet(profile, profile.Profile.Wallets[0]);
                int restarts = 0;
                vm.RestartForCheck = () =>
                {
                    restarts++;
                    return Task.CompletedTask;
                };

                try
                {
                    // Nothing happens until the password opens the info.
                    vm.NewRestoreHeightText = "1000";
                    Run(vm.SetRestoreHeightCommand.ExecuteAsync(null));
                    bool lockedAway = profile.Profile.Wallets[0].RestoreHeight == start && restarts == 0 && !OnScreen(window, "Manage.Info.ChangeRestoreHeight");

                    AskForInfo(vm, password);
                    double sheetHeight = window.GetVisualDescendants().OfType<Xrypt.App.Views.Wallet.ManageSheet>().First().Bounds.Height + 32;
                    bool fits = sheetHeight <= 760 - 46 && OnScreen(window, "Manage.Info.ChangeRestoreHeight") && !OnScreen(window, "Manage.RestoreHeightChange");
                    vm.ToggleRestoreHeightEditCommand.Execute(null);
                    Settle();
                    bool editing = OnScreen(window, "Manage.RestoreHeightChange") && !OnScreen(window, "Manage.Info.ChangeRestoreHeight");

                    // Files kept from the old scan by Keep sync progress open for the wallet as it is now.
                    WalletCredentials wallet = profile.Profile.Wallets[0];
                    using (var files = new WalletFiles([1, 2, 3], [4, 5, 6], wallet.Address))
                    {
                        session.SaveSync([(wallet, files)]);
                    }

                    using (WalletFiles? keptBefore = session.ReadSync(wallet))
                    {
                        if (keptBefore is null)
                        {
                            failed.Add($"{who}: the kept files did not open before the change");
                        }
                    }

                    string Says(string typed)
                    {
                        vm.NewRestoreHeightText = typed;
                        Run(vm.SetRestoreHeightCommand.ExecuteAsync(null));
                        Settle();
                        lines.Add(new string(vm.RestoreHeightNotice.Select(c => char.IsDigit(c) ? '9' : c).ToArray()));
                        return vm.RestoreHeightNotice;
                    }

                    bool typo = Says("3150000.0").StartsWith("Type a block height", StringComparison.Ordinal);
                    bool same = Says(start.ToString(inv)) == "This wallet already has that restore height.";

                    // A raise is refused while the tip is unknown (no probe), then above the tip, then warned about, then applied.
                    vm.DaemonHeight = 0;
                    bool noTip = Says((start + 1_000).ToString(inv)).StartsWith("The height of the node is not known yet", StringComparison.Ordinal);
                    vm.DaemonHeight = start + 5_000;
                    bool aboveTip = Says((start + 6_000).ToString(inv)).StartsWith("That is above the height Xrypt can confirm for the chain", StringComparison.Ordinal);
                    vm.DaemonHeight = 99_999_999; // a node that claims a future height is capped by the estimate from the clock
                    ulong clockCap = RestoreHeights.ApproximateTip(MoneroNetwork.Stagenet, DateTimeOffset.UtcNow);
                    bool lyingNode = Says((clockCap + 1_000).ToString(inv)).StartsWith("That is above the height Xrypt can confirm for the chain", StringComparison.Ordinal);
                    vm.DaemonHeight = start + 5_000;
                    string raiseTo = (start + 2_000).ToString(inv);
                    string warned = Says(raiseTo);
                    bool warnedFirst = warned.Contains("hides each payment this wallet received before that block", StringComparison.Ordinal)
                                       && vm.RestoreHeightNoticeIsWarning && restarts == 0 && wallet.RestoreHeight == start;
                    string passwordBefore = wallet.EphemeralWalletPassword;
                    vm.NowForCheck = () => DateTimeOffset.UtcNow + WalletViewModel.RaiseConfirmDelay; // read the warning first
                    bool raised = Says(raiseTo).StartsWith("The restore height is now", StringComparison.Ordinal) && wallet.RestoreHeight == start + 2_000
                                  && restarts == 1 && wallet.EphemeralWalletPassword != passwordBefore && !vm.EditingRestoreHeight
                                  && InfoText(window, "Manage.Info.RestoreHeight") == (start + 2_000).ToString("N0", inv);

                    // Files kept from the old scan never open for the wallet again.
                    using (WalletFiles? keptAfter = session.ReadSync(wallet))
                    {
                        if (keptAfter is not null)
                        {
                            failed.Add($"{who}: the old scan's kept files still open after the change");
                        }
                    }

                    // A lower height needs no warning, is saved at once and restarts the wallet from the seed.
                    vm.ToggleRestoreHeightEditCommand.Execute(null);
                    string lowered = Says("1,200,000");
                    bool lowerOk = lowered.Contains("scans again from that block", StringComparison.Ordinal) && !vm.RestoreHeightNoticeIsWarning
                                   && wallet.RestoreHeight == 1_200_000 && restarts == 2;

                    // It is refused while a payment is reviewed, built, sent, held or waiting to be checked.
                    vm.ToggleRestoreHeightEditCommand.Execute(null);
                    vm.ShowSendConfirm = true;
                    bool payment = Says("1,100,000").StartsWith("A payment is being confirmed or sent", StringComparison.Ordinal) && wallet.RestoreHeight == 1_200_000;
                    vm.ShowSendConfirm = false;
                    vm.Sending = true;
                    payment &= Says("1,100,000").StartsWith("A payment is being confirmed or sent", StringComparison.Ordinal);
                    vm.Sending = false;
                    vm.RelayingForCheck(true);
                    payment &= Says("1,100,000").StartsWith("A payment is being confirmed or sent", StringComparison.Ordinal);
                    vm.RelayingForCheck(false);
                    vm.ReviewHeld = true;
                    payment &= Says("1,100,000").StartsWith("A payment is being confirmed or sent", StringComparison.Ordinal);
                    vm.ReviewHeld = false;
                    vm.SendOutcome = SendOutcome.NeedsCheck;
                    bool needsCheck = Says("1,100,000").StartsWith("A payment may have left and is not checked yet", StringComparison.Ordinal);
                    vm.SendOutcome = SendOutcome.None;
                    payment &= needsCheck && wallet.RestoreHeight == 1_200_000 && restarts == 2;
                    Settle();

                    // A second Set while the wallet restarts from the first is reported instead of dropped, and the button is off.
                    string during = string.Empty;
                    bool offDuring = false;
                    vm.RestartForCheck = () =>
                    {
                        restarts++;
                        offDuring = !vm.SetRestoreHeightCommand.CanExecute(null);
                        vm.NewRestoreHeightText = "900000";
                        Run(vm.SetRestoreHeightCommand.ExecuteAsync(null));
                        during = vm.RestoreHeightNotice;
                        return Task.CompletedTask;
                    };
                    Says("1,000,000");
                    bool secondSaid = during.StartsWith("The wallet is still restarting", StringComparison.Ordinal) && offDuring
                                      && wallet.RestoreHeight == 1_000_000 && restarts == 3;
                    vm.RestartForCheck = () =>
                    {
                        restarts++;
                        return Task.CompletedTask;
                    };

                    // A lock during the restart, which disposes of the refresh gate, leaves the height saved and adds nothing.
                    vm.ToggleRestoreHeightEditCommand.Execute(null);
                    vm.RestartForCheck = () => throw new ObjectDisposedException("refresh gate");
                    bool lockDuring = Says("950,000").Contains("scans again from that block", StringComparison.Ordinal) && wallet.RestoreHeight == 950_000;
                    vm.RestartForCheck = () =>
                    {
                        restarts++;
                        return Task.CompletedTask;
                    };

                    // Lowered to 0, it covers the whole chain at once.
                    vm.ToggleRestoreHeightEditCommand.Execute(null);
                    bool toZero = Says("0").Contains("scans again from that block", StringComparison.Ordinal) && wallet.RestoreHeight == 0 && restarts == 4;
                    payment &= secondSaid && toZero && lockDuring;
                    if (!secondSaid || !toZero || !lockDuring || !needsCheck)
                    {
                        failed.Add($"{who}: a second Set said ('{during}', off={offDuring})={secondSaid}, lowered to 0={toZero}, lock during the restart={lockDuring}, needs check={needsCheck}");
                    }

                    // It is sealed in the vault, and reads back from the file with the same password.
                    using (PinnedSecret again = PinnedSecret.FromPassword(password.ToCharArray()))
                    using (OpenVault reread = VaultStore.Load(path).OpenSession(again)!)
                    {
                        WalletCredentials stored = reread.Profile.Wallets[0];
                        if (stored.RestoreHeight != 0 || stored.EphemeralWalletPassword != wallet.EphemeralWalletPassword)
                        {
                            failed.Add($"{who}: the vault holds height {stored.RestoreHeight}, files password changed with it={stored.EphemeralWalletPassword == wallet.EphemeralWalletPassword}");
                        }
                    }

                    // Cancel and leaving the view forget what was typed and said.
                    vm.NewRestoreHeightText = "5";
                    vm.HideSecretsCommand.Execute(null);
                    Settle();
                    bool forgotten = !vm.EditingRestoreHeight && vm.NewRestoreHeightText.Length == 0 && vm.RestoreHeightNotice.Length == 0;

                    if (!lockedAway || !fits || !editing || !typo || !same || !noTip || !aboveTip || !lyingNode || !warnedFirst || !raised || !lowerOk || !payment || !forgotten)
                    {
                        failed.Add($"{who}: behind the password={lockedAway}, fits ({sheetHeight:0} px)={fits}, Change opens the box={editing}, typo={typo}, same={same}, no tip={noTip}, " +
                                   $"above the tip={aboveTip}, lying node capped={lyingNode}, warned first={warnedFirst} ('{warned}'), raised={raised}, lowered={lowerOk} ('{lowered}'), " +
                                   $"refused during a payment={payment}, forgotten on leaving={forgotten}");
                    }
                }
                finally
                {
                    window.Close();
                }
            }

            if (!said["real"].SequenceEqual(said["decoy"]))
            {
                failed.Add("the decoy's words differ: " + string.Join(" | ", said["real"].Zip(said["decoy"]).Where(p => p.First != p.Second).Select(p => $"'{p.First}' vs '{p.Second}'")));
            }

            // The box open with the warning for a raise, in both themes, on a wallet with no vault behind it.
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                ProfileViewModel preview = ProfileViewModel.ForPreview(WalletProfile.OfOne(InfoWallet("Daily", WalletKind.Keys, 1_580_000)));
                preview.PasswordCheckForCheck = _ => true;
                (WalletViewModel vm, Window window) = OpenInfoSheet(preview, preview.Profile.Wallets[0]);
                try
                {
                    AskForInfo(vm, "shown-for-the-render");
                    vm.ToggleRestoreHeightEditCommand.Execute(null);
                    vm.DaemonHeight = 1_600_000;
                    vm.NewRestoreHeightText = "1,590,000";
                    Run(vm.SetRestoreHeightCommand.ExecuteAsync(null));
                    Settle();
                    ScrollToEnd(window);
                    Settle();
                    bool shown = OnScreen(window, "Manage.RestoreHeightChange") && OnScreen(window, "Manage.RestoreHeightNotice") && vm.RestoreHeightNoticeIsWarning;
                    SaveShot(window, outDir, "sheets-manage-restore-height-" + (theme == AppTheme.Dark ? "dark" : "light"));
                    if (theme == AppTheme.Dark)
                    {
                        CheckAccessibleNames("sheets-manage-restore-height", window);
                    }

                    if (!shown)
                    {
                        failed.Add($"{theme}: the box and the raise warning on screen={shown} ('{vm.RestoreHeightNotice}')");
                    }
                }
                finally
                {
                    window.Close();
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
            ScanCache.Delete(path);
            try { File.Delete(path); } catch (IOException) { /* a temporary file */ }
        }

        Expect(failed.Count == 0,
            "Restore height ok: it changes from the wallet info alone, lowers at once and raises after a warning, is refused with no tip, above the tip or above the cap of the clock, is sealed in the vault with a new files password so old kept files stay shut, restarts the wallet, is refused during a payment, reads the same for a decoy, and renders in both themes.",
            "Restore height: " + string.Join("; ", failed));
    }
}
