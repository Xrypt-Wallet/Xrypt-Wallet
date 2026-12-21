using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using Xrypt.App.Browser;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Logging;

namespace Xrypt.App;

public partial class WalletApp : Application
{
    private IAsyncDisposable? _companion;

    public override void Initialize()
    {
        Motion.RegisterAnimators(); // before any style animation can start
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        Log.Initialize(AppServices.Instance.LogsDirectory);
        Log.Info("Xrypt starting.");
        InstallGlobalExceptionHandlers();

        // The appearance chosen in Settings, applied before the first window exists (App.axaml
        // starts dark).
        AppTheme.Apply(AppServices.Instance.Settings.Theme);

        // A previous session that crashed or was killed may have left a restored wallet in the
        // temporary folder. Sweeping here is safe, because the single-instance guard in
        // Program.Main ensures no other live session owns such a folder. It runs off the UI thread,
        // because shredding a large orphaned wallet cache (random overwrite and a flush per file)
        // must not delay the first paint. A folder being shredded cannot collide with a new wallet
        // folder, since new folders fail the 15-minute quiet period check of the sweep.
        _ = Task.Run(Xrypt.Engine.Rpc.MoneroProcessManager.ShredOrphanedTempDirs);

        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var mainVm = new MainWindowViewModel();
            var window = new MainWindow { DataContext = mainVm };
            window.RestorePlacement(AppServices.Instance.Settings);

            // Built-in Tor starts with the app, so it is usually connected by the time a password
            // has been typed. Its status appears in Settings, and wallets wait for it.
            if (AppServices.Instance.Settings is { UseBuiltInTor: true, StayOffline: false })
            {
                Dispatcher.UIThread.Post(() => _ = StartTorAsync(), DispatcherPriority.Background);
            }

            // The first close is canceled so that the asynchronous cleanup can run (the
            // monero-wallet-rpc child is ended and temporary files are shredded), then the window
            // really closes. Without this the child could be orphaned and secrets left in the
            // temporary folder. A second close during the cleanup waits for it, and nothing can
            // skip it.
            CloseAfterCleanup(window, async () =>
            {
                // Each step runs on its own, so a failing step does not skip the later ones (the
                // last stops the wallet backends and shreds their temporary files).
                await ShutdownStepAsync("saving the window position", () =>
                {
                    window.RememberPlacement(AppServices.Instance.Settings);
                    return Task.CompletedTask;
                });
                if (_companion is not null)
                {
                    await ShutdownStepAsync("closing the browser bridge", () => _companion.DisposeAsync().AsTask());
                }

                await ShutdownStepAsync("clearing the clipboard", () => GuardedClipboard.ClearIfStillOursAsync());
                await ShutdownStepAsync("stopping the wallets", () => mainVm.ShutdownAsync());

                // A duress wipe that could not be written while the app ran (the vault held by antivirus or backup
                // software) is written now, after the sessions closed. It runs at every exit and is silent, like the
                // wipe itself.
                await ShutdownStepAsync("closing the vault", () => Task.Run(Xrypt.Engine.Vault.VaultStore.FinishPendingDuressWork));
            });

            desktop.MainWindow = window;
            ListenForSecondLaunch(window);

            // Enhanced Security (Settings) protects the window from the moment it exists.
            mainVm.ApplyEnhancedSecurity = on =>
            {
                if (on)
                {
                    EnhancedSecurity.Activate(window);
                }
                else
                {
                    EnhancedSecurity.Deactivate();
                }

                mainVm.EnhancedSecurityActive = EnhancedSecurity.IsActive; // the green border
            };
            mainVm.EnhancedSecurityShortfall = EnhancedSecurity.Shortfall;
            mainVm.EnhancedSecurityNeedsRestart = OperatingSystem.IsLinux();
            // A refusal is reported where the user looks, not only in the log, at every start and whenever a
            // backend is refused later, so the green border is not read as protection that is missing.
            Xrypt.Engine.Memory.ProcessHardening.ChildProtectionRefused += () => Dispatcher.UIThread.Post(mainVm.EnhancedSecurityBackendUnprotected);
            if (Program.EnhancedAtStart)
            {
                window.Opened += (_, _) =>
                {
                    mainVm.ApplyEnhancedSecurity?.Invoke(true);
                    mainVm.EnhancedSecurityStarted();
                };
            }
            else if (Program.EnhancedNotConfirmed)
            {
                mainVm.EnhancedSecurityNotConfirmed();
            }

            if (Program.EnhancedOffFromCommandLine)
            {
                mainVm.EnhancedSecurityOffFromCommandLine();
            }

            // The system locking the session or going to sleep also locks the wallet (Settings, on by default). Linux
            // finishes starting after the window opened and reports a problem through ProblemFound.
            ScreenLockMonitor.ProblemFound += problem => mainVm.SystemLockUnavailable(problem);
            window.Opened += (_, _) =>
            {
                if (ScreenLockMonitor.Attach(window) is { } problem)
                {
                    mainVm.SystemLockUnavailable(problem);
                }
            };
            ScreenLockMonitor.SystemLocking += () =>
            {
                if (AppServices.Instance.Settings.LockWhenSystemLocks)
                {
                    mainVm.LockForSystem();
                }
            };
            ScreenLockMonitor.SystemSleeping += () =>
            {
                if (AppServices.Instance.Settings.LockWhenSystemLocks)
                {
                    mainVm.LockForSleep(); // completed before the system is answered, because none of them waits for more
                }
            };

            EnhancedSecurity.InputIgnoredRepeatedly += () => Dispatcher.UIThread.Post(mainVm.EnhancedInputIgnored);
            EnhancedSecurity.InputFromDevice += () => Dispatcher.UIThread.Post(mainVm.EnhancedInputConfirmed);
            EnhancedSecurity.TextIgnored += () => Dispatcher.UIThread.Post(mainVm.EnhancedTextIgnored);
            if (Program.SettingsWereDamaged)
            {
                mainVm.SettingsWereDamaged();
            }

            // The Copy button of the browser places an address it received on the clipboard the same way the app Copy
            // does.
            mainVm.CopyToClipboard = async text =>
            {
                if (window.Clipboard is not { } clipboard)
                {
                    throw new InvalidOperationException("The clipboard is not available.");
                }

                await AddressClipboard.CopyAsync(clipboard, text, mainVm);
            };

            // The Browser link and monero: links (a second launch hands its link over here).
            var handler = new CompanionHandler(mainVm, () => BringToFront(window));
            if (LinuxEnhancedSecurity.Relay is { } relay)
            {
                _companion = relay;
                relay.NameTaken += () => Dispatcher.UIThread.Post(mainVm.CompanionNameTaken);
                relay.Stopped += () => Dispatcher.UIThread.Post(mainVm.CompanionRelayStopped);
                relay.Serve(handler.HandleAsync);
            }
            else if (LinuxEnhancedSecurity.RelayFailed)
            {
                // No caller would send to this process, whose program file it cannot see. The notice at start says so.
            }
            else if (AppServices.Instance.CompanionEndpoint.IsUsable)
            {
                var server = new CompanionServer(AppServices.Instance.CompanionEndpoint, handler.HandleAsync);
                _companion = server;
                server.NameTaken += () => Dispatcher.UIThread.Post(mainVm.CompanionNameTaken);
                server.Start();
            }
            else
            {
                Log.Warn("The Browser link channel cannot be created here: the data folder path is too long for a socket.");
                mainVm.CompanionUnavailable();
            }
            if (Program.LaunchLink is { } link)
            {
                mainVm.OfferLaunchLink(link);
            }

            MainWindowViewModel.FingerprintOwnBinary(); // the integrity check reference: the file of this program as it started
            // The integrity check confirms that the connections this app set up still point to it. It runs
            // at start and again, at most once a minute, whenever the window returns to the front.
            Dispatcher.UIThread.Post(() => _ = CheckRegistrationsAsync(mainVm), DispatcherPriority.Background);
            long lastCheck = Environment.TickCount64;
            window.Activated += (_, _) =>
            {
                mainVm.WindowActivated(); // a click timed with the window coming forward cannot land on a guarded button
                if (Environment.TickCount64 - lastCheck >= 60_000)
                {
                    lastCheck = Environment.TickCount64;
                    Dispatcher.UIThread.Post(() => _ = CheckRegistrationsAsync(mainVm), DispatcherPriority.Background);
                }
            };
        }

        base.OnFrameworkInitializationCompleted();
    }

    /// <summary>Makes the first close of the window run <paramref name="cleanup"/> before it really closes, with input
    /// blocked meanwhile (<see cref="MainWindow.ShowClosing"/>); a second close during the cleanup waits for it. The
    /// window closes once the cleanup has ended in any way.</summary>
    internal static void CloseAfterCleanup(MainWindow window, Func<Task> cleanup)
    {
        bool cleaned = false;
        bool cleaning = false;
        window.Closing += async (_, e) =>
        {
            if (cleaned)
            {
                return;
            }

            e.Cancel = true;
            if (cleaning)
            {
                return;
            }

            cleaning = true;
            window.ShowClosing();
            try
            {
                await cleanup();
            }
            finally
            {
                cleaned = true;
                Log.Info("Xrypt shut down.");
                await Dispatcher.UIThread.InvokeAsync(window.Close);
            }
        };
    }

    private static async Task ShutdownStepAsync(string what, Func<Task> step)
    {
        try
        {
            await step();
        }
        catch (Exception ex)
        {
            Log.Error("Shutdown cleanup failed (" + what + ")", ex);
        }
    }

    private static async Task CheckRegistrationsAsync(MainWindowViewModel shell)
    {
        try
        {
            await shell.CheckRegistrationsAsync();
        }
        catch (Exception ex)
        {
            Log.Error("Checking the browser connections failed", ex);
        }
    }

    private static async Task StartTorAsync()
    {
        try
        {
            await AppServices.Instance.Tor.EnsureStartedAsync();
        }
        catch (TorNotReadyException)
        {
            // Shown in Settings and on any wallet waiting for it; the controller logs it.
        }
    }

    /// <summary>Restores and focuses the window because a payment request from the browser or a
    /// link waits in it.</summary>
    private static void BringToFront(Window window)
    {
        if (window.WindowState == WindowState.Minimized)
        {
            window.WindowState = WindowState.Normal;
        }

        window.Activate();
    }

    /// <summary>Handles the signal of a second launch (see Program.Main): restores and focuses the
    /// existing window, so the user is not left wondering why nothing happened.</summary>
    private static void ListenForSecondLaunch(Window window)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            var signal = new EventWaitHandle(false, EventResetMode.AutoReset, Program.ActivateEventName);
            long lastFront = long.MinValue / 2;
            var thread = new Thread(() =>
            {
                while (signal.WaitOne())
                {
                    // Any program running as the user can set this event, so the window comes forward at
                    // most every couple of seconds, whoever signals.
                    long now = Environment.TickCount64;
                    if (now - lastFront < 2000)
                    {
                        continue;
                    }

                    lastFront = now;
                    Dispatcher.UIThread.Post(() =>
                    {
                        if (window.WindowState == WindowState.Minimized)
                        {
                            window.WindowState = WindowState.Normal;
                        }

                        window.Activate();
                    });
                }
            })
            {
                IsBackground = true,
                Name = "Xrypt.WakeListener",
            };
            thread.Start();
        }
        catch (Exception ex)
        {
            Log.Warn("Second launch listener not available: " + ex.GetType().Name);
        }
    }

    private static void InstallGlobalExceptionHandlers()
    {
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            Log.Error("Unhandled exception", e.ExceptionObject as Exception);
            if (e.IsTerminating)
            {
                // The process ends without a lock, so the backends, which hold the open wallets' seeds, are ended
                // first rather than left running after it.
                try
                {
                    Xrypt.Engine.Rpc.MoneroWalletService.KillAllBackendsNow();
                }
                catch (Exception ex)
                {
                    Log.Error("Ending the backends after an unhandled exception failed", ex);
                }
            }
        };

        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            Log.Error("Unobserved task exception", e.Exception);
            e.SetObserved(); // a background task must not crash the process
        };
    }
}
