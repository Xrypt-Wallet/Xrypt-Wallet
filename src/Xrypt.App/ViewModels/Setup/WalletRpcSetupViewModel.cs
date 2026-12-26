using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Provisioning;

namespace Xrypt.App.ViewModels;

/// <summary>The "Download &amp; install" step for monero-wallet-rpc, shared by the startup screen
/// and Settings. Wraps <see cref="WalletRpcInstaller"/> with progress, cancel and a plain result.
/// After a successful install the installed path becomes the configured one, so the app runs
/// exactly what was just verified.</summary>
public sealed partial class WalletRpcSetupViewModel : ViewModelBase
{
    private CancellationTokenSource? _cts;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanInstall))]
    private bool _installing;

    /// <summary>Gets the progress from 0 to 100 while the size is known (see <see
    /// cref="ProgressKnown"/>).</summary>
    [ObservableProperty] private double _progress;
    [ObservableProperty] private bool _progressKnown;
    [ObservableProperty] private string _stageText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasResult))]
    private string _resultText = string.Empty;

    [ObservableProperty] private bool _succeeded;

    public bool HasResult => ResultText.Length > 0;

    public bool CanInstall => !Installing;

    /// <summary>Occurs on the UI thread once an install has been verified.</summary>
    public event Action<InstalledWalletRpc>? Installed;

    /// <summary>Gets the route of the download, which is the route of the wallet traffic.</summary>
    public string RouteNote
    {
        get
        {
            if (AppServices.Instance.Settings.StayOffline)
            {
                return "No connection is selected, so nothing is downloaded. Copy monero-wallet-rpc to this computer and choose it in Settings, Backend.";
            }

            if (AppServices.Instance.Settings.UseBuiltInTor)
            {
                return "Download via built-in Tor.";
            }

            string proxy = AppServices.Instance.Settings.ProxyAddress.Trim();
            return proxy.Length > 0
                ? $"Download via proxy ({proxy})."
                : "This download contacts getmonero.org directly. To use a proxy, open Network & privacy first.";
        }
    }

    /// <summary>Updates the route note after the route changes (the first-run choice next to this
    /// card, or a save of Settings).</summary>
    internal void RouteChanged() => OnPropertyChanged(nameof(RouteNote));

    [RelayCommand(CanExecute = nameof(CanInstall))]
    private async Task InstallAsync()
    {
        Installing = true;
        Succeeded = false;
        ResultText = string.Empty;
        Progress = 0;
        ProgressKnown = false;
        _cts = CancellationTokenSource.CreateLinkedTokenSource(AppServices.Instance.WhileOnline);
        try
        {
            StageText = AppServices.Instance.Settings.UseBuiltInTor ? "Connecting to Tor\u2026" : string.Empty;
            string? proxy = await AppServices.Instance.GetNetworkProxyAsync(null, _cts.Token);
            var installer = new WalletRpcInstaller(AppServices.Instance.WalletRpcInstallRoot, proxy);
            var progress = new Progress<InstallProgress>(Report); // created on the UI thread, so progress reports arrive there
            InstalledWalletRpc installed = await installer.InstallAsync(progress, _cts.Token);
            Use(installed);
        }
        catch (OperationCanceledException)
        {
            ResultText = "Canceled. Nothing was installed.";
        }
        catch (TorNotReadyException ex)
        {
            ResultText = "Nothing was downloaded: " + ex.Message;
        }
        catch (WalletRpcInstallException ex)
        {
            ResultText = ex.Message;
            Log.Warn("monero-wallet-rpc install failed: " + ex.GetType().Name);
        }
        catch (Exception ex)
        {
            ResultText = "Installing failed: " + ex.Message;
            Log.Error("monero-wallet-rpc install failed", ex);
        }
        finally
        {
            StageText = string.Empty;
            Installing = false;
            _cts.Dispose();
            _cts = null;
        }
    }

    /// <summary>Configures the program that was just installed and verified.</summary>
    internal void Use(InstalledWalletRpc installed)
    {
        AppServices.Instance.Settings.WalletRpcBinaryPath = installed.Path;
        string unsaved = SaveUse();
        IsSaved = unsaved.Length == 0;
        Succeeded = true;
        ResultText = $"monero-wallet-rpc {installed.Version} is installed. The binaryFate signature and the checksum of the download " +
                     "were verified, and it started on this computer." + (IsSaved ? string.Empty : " " + unsaved);
        Log.Info("Installed monero-wallet-rpc " + installed.Version + " (signature and checksum verified).");
        Installed?.Invoke(installed);
    }

    /// <summary>Gets whether the last install was also saved as the program to use.</summary>
    internal bool IsSaved { get; private set; }

    /// <summary>Saves the program just taken into use. Returns what to say when the settings could not be written, which is
    /// no failure of the program and leaves it in use, or an empty string.</summary>
    internal static string SaveUse()
    {
        try
        {
            AppServices.Instance.SaveSettings();
            return string.Empty;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warn("Saving settings failed: " + ex.GetType().Name);
            return "It is in use now, but the choice could not be saved for the next start: " + ex.Message;
        }
    }

    [RelayCommand]
    private void Cancel() => _cts?.Cancel();

    private void Report(InstallProgress p)
    {
        ProgressKnown = p.Stage == InstallStage.Downloading && p.BytesTotal > 0;
        if (ProgressKnown)
        {
            Progress = 100.0 * p.BytesDone / p.BytesTotal;
        }

        StageText = p.Stage switch
        {
            InstallStage.FetchingList => "Fetching the signed Monero release list from getmonero.org…",
            InstallStage.CheckingSignature => "Verifying the binaryFate signature on it…",
            InstallStage.Downloading => p.BytesTotal > 0
                ? $"Fetching the official Monero CLI… {Mb(p.BytesDone)} of {Mb(p.BytesTotal)} MB"
                : $"Fetching the official Monero CLI… {Mb(p.BytesDone)} MB",
            InstallStage.CheckingChecksum => "Comparing the download with the signed checksum…",
            InstallStage.Extracting => "Extracting monero-wallet-rpc…",
            InstallStage.Testing => "Starting it once to confirm it runs here…",
            _ => StageText,
        };
    }

    private static string Mb(long bytes) => (bytes / 1048576.0).ToString("0.0", CultureInfo.InvariantCulture);
}
