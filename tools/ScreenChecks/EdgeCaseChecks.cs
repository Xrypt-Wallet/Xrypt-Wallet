using Xrypt.App.Browser;
using Xrypt.App.ViewModels;
using Xrypt.App;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks edge cases across screens. A picked node is forgotten once the box holds something else, a node on
/// another computer is not used while Settings wait for a review, a currency the service does not quote cannot stay
/// selected, the browser link pipe answers, secrets are scrubbed on sleep, a vault is created from inputs taken before the
/// first await, and a long payment-request QR code stays readable.</summary>
internal static partial class Program
{
    private static void CheckEdgeCases()
    {
        var failed = new List<string>();

        // A pick is cleared when the box is edited, so the same pick fires again.
        WalletViewModel vm = Wallet();
        RemoteNode pick = RemoteNodes.All.First(n => n.NetworkIndex == 1);
        vm.SelectedNodePreset = pick;
        if (vm.NodeAddress != pick.Url)
        {
            failed.Add($"picking filled '{vm.NodeAddress}'");
        }

        vm.NodeAddress = pick.Url + "x";
        if (vm.SelectedNodePreset is not null)
        {
            failed.Add("the pick stayed after the box was edited");
        }

        vm.SelectedNodePreset = pick;
        if (vm.NodeAddress != pick.Url)
        {
            failed.Add($"picking the same node again filled '{vm.NodeAddress}'");
        }

        // While Settings wait for a review, only a node on this computer is used.
        AppSettings settings = AppServices.Instance.Settings;
        bool wasReview = settings.NeedsReview;
        try
        {
            settings.ConfirmReview();
            if (!WalletViewModel.CanReachNodeNow("http://node.example:18081") || !WalletViewModel.CanReachNodeNow("http://127.0.0.1:18081"))
            {
                failed.Add("with the settings in order a node was held back");
            }

            settings.RequireReview("test");
            if (WalletViewModel.CanReachNodeNow("http://node.example:18081") || !WalletViewModel.CanReachNodeNow("http://127.0.0.1:18081"))
            {
                failed.Add("while the settings wait for a look: a remote node was let through or a local one held back");
            }

            vm.NodeAddress = "http://node.example:18081";
            string before = vm.ManageNotice;
            Run(vm.ApplyNodeCommand.ExecuteAsync(null));
            if (!vm.ManageNoticeIsError || !vm.ManageNotice.Contains("The settings file could not be read", StringComparison.Ordinal))
            {
                failed.Add($"Use this node under unreadable settings said '{vm.ManageNotice}' (was '{before}')");
            }

            var torSetup = new TorSetupViewModel();
            if (!torSetup.RouteNote.Contains("The settings file could not be read", StringComparison.Ordinal))
            {
                failed.Add($"TorSetup.RouteNote under NeedsReview said '{torSetup.RouteNote}'");
            }

            Run(torSetup.InstallCommand.ExecuteAsync(null));
            if (torSetup.Succeeded || !torSetup.ResultText.Contains("The settings file could not be read", StringComparison.Ordinal))
            {
                failed.Add($"TorSetup.InstallCommand under NeedsReview succeeded={torSetup.Succeeded}, msg='{torSetup.ResultText}'");
            }
        }
        finally
        {
            if (!wasReview)
            {
                settings.ConfirmReview();
            }
        }

        // On Settings, the arrow keys onto a currency that Kraken does not quote go back.
        var s = new SettingsViewModel { Section = SettingsSection.Network };
        s.FiatProviderIndex = 0;
        s.SelectedFiatCurrency = s.FiatCurrencyChoices.First(c => c.Code == "EUR");
        s.FiatProviderIndex = 2; // Kraken quotes USD and EUR alone
        Settle();
        s.SelectedFiatCurrency = s.FiatCurrencyChoices.First(c => c.Code == "USD");
        s.SelectedFiatCurrency = s.FiatCurrencyChoices.First(c => c.Code == "GBP");
        Settle();
        if (s.SelectedFiatCurrency?.Code != "USD")
        {
            failed.Add($"Settings kept '{s.SelectedFiatCurrency?.Code}' selected on Kraken");
        }

        if (OperatingSystem.IsWindows())
        {
            string pipeData = Path.Combine(Path.GetTempPath(), "xrt-bridge-srv-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(pipeData);
            try
            {
                CompanionEndpoint ep = CompanionEndpoint.ForDataDirectory(pipeData);
                var srv = new CompanionServer(ep, req => Task.FromResult(CompanionProtocol.Ok(req.Id)));
                srv.Start();
                try
                {
                    byte[] ping = CompanionProtocol.Serialize(
                        new CompanionRequest("01", CompanionRequestType.Show, CompanionCaller.Link, string.Empty));
                    byte[]? firstReply = null;
                    for (int attempt = 0; attempt < 40 && firstReply is null; attempt++)
                    {
                        Task<byte[]?> pingTask = CompanionClient.SendAsync(ep, ping, TimeSpan.FromMilliseconds(150), TimeSpan.FromSeconds(5));
                        Run(pingTask);
                        firstReply = pingTask.Result;
                        if (firstReply is null)
                        {
                            Run(Task.Delay(25));
                        }
                    }

                    if (firstReply is null)
                    {
                        failed.Add("CompanionServer did not answer first request");
                    }
                    else
                    {
                        bool squatterRefused = false;
                        try
                        {
                            ep.CreateServer(maxInstances: 4, first: false).Dispose();
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            squatterRefused = true;
                        }

                        if (!squatterRefused)
                        {
                            failed.Add("CompanionServer left an unoccupied Windows pipe slot");
                        }

                        for (int n = 0; n < 5; n++)
                        {
                            Task<byte[]?> reuseTask = CompanionClient.SendAsync(ep, ping, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5));
                            Run(reuseTask);
                            if (reuseTask.Result is null)
                            {
                                failed.Add($"CompanionServer failed reused request #{n + 2}");
                                break;
                            }
                        }
                    }
                }
                finally
                {
                    Run(srv.DisposeAsync().AsTask());
                }

                ep.CreateServer(maxInstances: 4, first: true).Dispose();
            }
            catch (Exception ex)
            {
                failed.Add("CompanionServer check failed: " + ex.GetType().Name);
            }
            finally
            {
                try { Directory.Delete(pipeData, recursive: true); } catch (IOException) { }
            }
        }

        // Sleep and the system lock scrub the secrets synchronously.
        WalletViewModel sleepVm = Wallet();
        sleepVm.RevealedMnemonic = "words";
        sleepVm.RevealedSpendKey = "spend";
        sleepVm.RevealedViewKey = "view";
        sleepVm.RevealedInfo = new WalletInfo("seed", "Stagenet", SampleAddress('5', 1), "spub", "vpub", "100", "1", string.Empty, true, true);
        sleepVm.SecretsShown = true;
        sleepVm.InfoShown = true;
        sleepVm.RevealPassword.Set("secret-pw");
        sleepVm.RemovePassword.Set("remove-pw");
        sleepVm.KillBackendNow();
        if (sleepVm.RevealedMnemonic.Length > 0
            || sleepVm.RevealedSpendKey.Length > 0
            || sleepVm.RevealedViewKey.Length > 0
            || !ReferenceEquals(sleepVm.RevealedInfo, WalletInfo.Empty)
            || sleepVm.SecretsShown
            || sleepVm.InfoShown
            || sleepVm.RevealPassword.Length > 0
            || sleepVm.RemovePassword.Length > 0)
        {
            failed.Add("KillBackendNow left revealed secrets or passwords uncleared");
        }

        var unlockScreen = new UnlockViewModel();
        unlockScreen.Password.Set("unlock-pw-42");
        new MainWindowViewModel(unlockScreen).LockForSleep();
        if (unlockScreen.Password.Length > 0)
        {
            failed.Add("LockForSleep did not synchronously zero UnlockViewModel.Password");
        }

        var createScreen = new CreateWalletViewModel { RealMnemonic = "word1 word2" };
        createScreen.MainPassword.Set("create-pw-42");
        new MainWindowViewModel(createScreen).LockForSystem();
        if (createScreen.MainPassword.Length > 0 || createScreen.RealMnemonic.Length > 0)
        {
            failed.Add("LockForSystem did not synchronously zero CreateWalletViewModel secrets");
        }

        var settingsScreen = new SettingsViewModel(profile: null, Task.CompletedTask, passwordChecked: true);
        var lockedSettingsShell = new MainWindowViewModel(settingsScreen) { SettingsOpen = true };
        lockedSettingsShell.LockForSleep();
        if (lockedSettingsShell.SettingsOpen || lockedSettingsShell.Current is SettingsViewModel)
        {
            failed.Add("LockForSleep left locked-mode Settings open");
        }

        EndIdleWatch(lockedSettingsShell);

        // CreateWalletViewModel.CreateAsync copies the inputs and passwords before its first await.
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-snapshot-check";
        bool hadVault = File.Exists(vaultPath);
        const string SnapshotWords = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels " +
                                     "nabbing oyster pyramid duke vulture lukewarm tunnel efficient luggage gearbox glass tunnel";
        const string SnapshotPass = "correct horse battery staple 99!";
        CreateWalletViewModel? cw = null;
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            cw = new CreateWalletViewModel
            {
                NetworkIndex = 1,
                DaemonAddress = "http://127.0.0.1:38081",
                CreateNewReal = true,
                RealMnemonic = SnapshotWords,
                GeneratedRealAddress = (SnapshotWords, SampleAddress('5', 11)),
                RealSeedGenerated = true,
                RealBackedUp = true,
                TipProbeForChecks = async _ =>
                {
                    await Task.Yield();
                    cw!.NetworkIndex = 0;
                    cw.DaemonAddress = "http://tampered.invalid:18081";
                    cw.RealPassphrase = "tampered-offset";
                    cw.RealMnemonic = "tampered words";
                    cw.MainPassword.Set("tampered-password-99!");
                    return (1000UL, false);
                },
            };
            cw.MainPassword.Set(SnapshotPass);
            cw.MainPasswordConfirm.Set(SnapshotPass);
            bool sealedVault = false;
            cw.Created += () => sealedVault = true;
            Run(cw.CreateCommand.ExecuteAsync(null), seconds: 90);
            using PinnedSecret checkPw = PinnedSecret.FromPassword(SnapshotPass.ToCharArray());
            using OpenVault? checkSession = sealedVault && File.Exists(vaultPath) ? VaultStore.Load(vaultPath).OpenSession(checkPw) : null;
            WalletCredentials? createdWallet = checkSession?.Profile.Wallets.FirstOrDefault();
            if (!sealedVault
                || createdWallet is null
                || createdWallet.DaemonAddress != "http://127.0.0.1:38081"
                || createdWallet.Network != MoneroNetwork.Stagenet
                || createdWallet.SeedOffset.Length > 0
                || createdWallet.Mnemonic != SnapshotWords)
            {
                failed.Add($"CreateAsync snapshot failed: sealed={sealedVault}, err='{cw.Error}', daemon='{createdWallet?.DaemonAddress}', net='{createdWallet?.Network}', offsetLen={createdWallet?.SeedOffset.Length}");
            }
        }
        finally
        {
            cw?.Leave();
            if (File.Exists(vaultPath))
            {
                try { File.Delete(vaultPath); } catch (IOException) { }
            }

            if (hadVault && File.Exists(aside))
            {
                try { File.Move(aside, vaultPath, overwrite: true); } catch (IOException) { }
            }
        }

        // A long payment-request URI stays readable instead of shrinking to 1 px per module inside 148 px. A module is
        // never narrower than about 1.75 px (a whole 2 px where the grid allows, else a scaled one), and the code keeps a
        // margin of at least 5 px on every side. One payload fits whole 2 px modules; the other is the longest description
        // the box takes, with the punctuation that makes a URI longest once escaped.
        foreach (string description in new[]
                 {
                     "Payment for invoice 1234567890 with shipping details and memo notes",
                     "Inv #1234567890/2026-11 ship to: A. Person, 12 Long Street, Apt 4; memo & notes (rush) [fragile] 100%+",
                 })
        {
            string longQrUri = "monero:" + SampleAddress('4', 9) + "?tx_amount=12.3456&tx_description=" + Uri.EscapeDataString(description);
            int modules = Xrypt.App.Controls.QrCodeView.ModulesForCheck(longQrUri);
            Avalonia.Rect longQrBounds = Xrypt.App.Controls.QrCodeView.BuildGeometryForCheck(longQrUri, 148).Bounds;
            if (modules == 0 || longQrBounds.Width / modules < 1.75 || longQrBounds.Left < 5 || longQrBounds.Right > 143)
            {
                failed.Add($"Long QR geometry collapsed or breached quiet zone ({modules} modules): {longQrBounds}");
            }
        }

        Expect(failed.Count == 0,
            "Edge cases ok: a node pick is forgotten once the box is edited, a remote node waits while Settings wait for a review, a currency the service lacks cannot stay selected, sleep scrubs the secrets, and a long QR code stays readable.",
            "Edge cases: " + string.Join("; ", failed));
    }
}
