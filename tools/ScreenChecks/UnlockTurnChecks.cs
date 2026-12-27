using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Files;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

internal static partial class Program
{
    /// <summary>Checks that the gear on the lock screen, pressed while a password is being checked, does not let two of them loose
    /// on the vault. The first has read the file and not written it yet. Whether the lock screen comes back or the password for
    /// Settings is typed, the next one waits, so an older file never takes the place of what a duress unlock wrote, or of a
    /// vault that Settings restored.</summary>
    private static void CheckUnlockLeftForSettings() => WithOwnSettings((_, _, root) =>
    {
        var failed = new List<string>();
        foreach (bool goesBack in new[] { true, false })
        {
            string path = AppServices.Instance.VaultPath = Path.Combine(Directory.CreateDirectory(Path.Combine(root, "back-" + goesBack)).FullName, "wallets.dat");
            CreateKeptVault(path, wipes: true);
            using var read = new ManualResetEventSlim();
            using var goOn = new ManualResetEventSlim();
            var left = new UnlockViewModel();
            var shell = new MainWindowViewModel(left);
            RestrictedFiles.BeforeOpenForTesting.Value = file =>
            {
                if (file == path + ".tmp")
                {
                    read.Set();
                    goOn.Wait();
                }
            };
            left.Password.Set(KeptMainPw);
            Task first = left.UnlockCommand.ExecuteAsync(null);
            RestrictedFiles.BeforeOpenForTesting.Value = null;
            bool begun = PumpUntil(() => read.IsSet, 60);
            shell.OpenSettingsCommand.Execute(null);
            var gate = (SettingsGateViewModel)shell.Current;
            Task second;
            if (goesBack)
            {
                gate.BackCommand.Execute(null);
                var next = (UnlockViewModel)shell.Current;
                next.Password.Set(KeptDuressPw);
                second = next.UnlockCommand.ExecuteAsync(null);
            }
            else
            {
                gate.Password.Set(KeptMainPw);
                second = gate.OpenCommand.ExecuteAsync(null);
            }

            bool waited = !Finished(second, 3);
            goOn.Set();
            Run(first, 60);
            Run(second, 60);
            Settle();
            bool arrived = goesBack ? shell.Current is WalletViewModel : shell.Current is SettingsViewModel;
            if (shell.Current is WalletViewModel wallet)
            {
                Run(wallet.LockCommand.ExecuteAsync(null), 60);
            }

            VaultStore.ForgetPendingDuressWorkForTesting(path);
            bool mainOpens = OpensKeptVault(path, KeptMainPw);
            if (!begun || !waited || !arrived || mainOpens == goesBack)
            {
                failed.Add($"{(goesBack ? "back to the lock screen, duress password" : "password for Settings")}: begun={begun}, waited={waited}, " +
                    $"now on {shell.Current.GetType().Name}, the first profile opens afterwards={mainOpens}");
            }

            EndIdleWatch(shell);
        }

        Expect(failed.Count == 0, "Unlock left for Settings ok: the next password waits for it, and what a duress unlock wiped stays wiped.",
            "Unlock left for Settings: " + string.Join("; ", failed));
    });
}
