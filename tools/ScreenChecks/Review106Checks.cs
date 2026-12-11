using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks of the fixes from the review after 1.0.6: an unlock still being checked when Windows locks or the
/// computer goes to sleep opens nothing, and a lock with Remember sync progress off removes a wallets.cache left beside
/// the vault.</summary>
internal static partial class Program
{
    private static void CheckReview106()
    {
        CheckUnlockUnderWayAtASystemLockOpensNothing();
        CheckLockWithSyncOffRemovesALeftCache();
    }

    /// <summary>The right password is pressed on the lock screen, and Windows locks the session or the computer goes to
    /// sleep while it is checked. No wallet opens: a new lock screen, with no check under way, takes the screen, and the
    /// right password is not counted. Uses a real vault in the throwaway profile (one already there is set aside and
    /// restored).</summary>
    private static void CheckUnlockUnderWayAtASystemLockOpensNothing()
    {
        var failed = new List<string>();
        string vaultPath = AppServices.Instance.VaultPath;
        string aside = vaultPath + ".before-system-lock-check";
        bool hadVault = File.Exists(vaultPath);
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            CreateCheckVault(vaultPath);
            (string Name, Action<MainWindowViewModel> LockNow)[] events =
            [
                ("session lock", shell => shell.LockForSystem()),
                ("sleep", shell => shell.LockForSleep()),
            ];
            foreach ((string name, Action<MainWindowViewModel> lockNow) in events)
            {
                var guard = new AttemptLimiter(Path.Combine(Directory.CreateTempSubdirectory("xrt-system-lock-").FullName, "attempts.json"));
                guard.ConfigureNowForTesting(Slowdown.Off, 0);
                var shell = new MainWindowViewModel(new UnlockViewModel(guard: guard));
                shell.ShowUnlockForCheck(guard);
                var unlock = (UnlockViewModel)shell.Current;
                unlock.Password.Set("main-password-123");
                Task pressed = unlock.UnlockCommand.ExecuteAsync(null); // the key derivation runs off the UI thread
                bool checking = unlock.Busy;
                lockNow(shell);                                         // Windows locks or sleeps meanwhile
                Run(pressed, 60);
                Settle();

                bool nothingOpened = shell.Current is UnlockViewModel fresh && !ReferenceEquals(fresh, unlock) && !fresh.Busy;
                bool uncounted = guard.Failures == 0;
                if (!checking || !nothingOpened || !uncounted)
                {
                    failed.Add($"{name}: checking when it came={checking}, nothing opened={nothingOpened} (on screen: {shell.Current.GetType().Name}), right password uncounted={uncounted} ({guard.Failures})");
                }

                if (shell.Current is not UnlockViewModel)
                {
                    shell.LockForSystem(); // a wallet that opened anyway is locked again before the next check
                    WaitFor(() => shell.Current is UnlockViewModel, 30);
                }
            }
        }
        finally
        {
            RestoreCheckVault(vaultPath, aside, hadVault);
        }

        Expect(failed.Count == 0,
            "Unlock at a system lock ok: a password still being checked when Windows locks or sleeps opens nothing, and a new lock screen asks for it again.",
            "Unlock at a system lock: " + string.Join("; ", failed));
    }

    /// <summary>With Remember sync progress off, a lock removes a wallets.cache that is still beside the vault (earlier
    /// versions wrote one at a password change made with a wallet open), so no file remains whose other part another
    /// password cannot open. Uses a real vault in the throwaway profile (one already there is set aside and
    /// restored).</summary>
    private static void CheckLockWithSyncOffRemovesALeftCache()
    {
        AppSettings settings = AppServices.Instance.Settings;
        bool keptBefore = settings.KeepSyncProgress;
        string vaultPath = AppServices.Instance.VaultPath;
        string syncPath = ScanCache.PathFor(vaultPath);
        string aside = vaultPath + ".before-left-cache-check";
        bool hadVault = File.Exists(vaultPath);
        bool hadCache = File.Exists(syncPath);
        try
        {
            RestrictedFiles.EnsureDirectory(Path.GetDirectoryName(vaultPath)!);
            if (hadVault)
            {
                File.Move(vaultPath, aside, overwrite: true);
            }

            if (hadCache)
            {
                ScanCache.Delete(vaultPath);
            }

            CreateCheckVault(vaultPath);
            void LockOnce(bool keep)
            {
                settings.KeepSyncProgress = keep;
                using PinnedSecret pw = PinnedSecret.FromPassword("main-password-123".ToCharArray());
                var profile = new ProfileViewModel(VaultStore.Load(vaultPath).OpenSession(pw)!); // opens no wallet
                Run(profile.LockAsync(), 60);
            }

            LockOnce(keep: true);
            bool written = File.Exists(syncPath);
            LockOnce(keep: false);
            bool removed = !File.Exists(syncPath) && !File.Exists(syncPath + ".tmp");
            Expect(written && removed,
                "Left sync cache ok: with Remember sync progress off, a lock overwrites and deletes a wallets.cache still beside the vault.",
                $"Left sync cache: written with the setting on={written}, removed by a lock with it off={removed}");
        }
        finally
        {
            settings.KeepSyncProgress = keptBefore;
            try { ScanCache.Delete(vaultPath); } catch (IOException) { }
            RestoreCheckVault(vaultPath, aside, hadVault);
        }
    }
}
