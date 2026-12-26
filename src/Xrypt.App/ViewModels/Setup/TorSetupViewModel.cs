using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Provisioning;

namespace Xrypt.App.ViewModels;

/// <summary>The "Download &amp; install Tor" step in Settings. Wraps <see cref="TorInstaller"/> with
/// progress, cancel and a plain result. The installed tor becomes the one the built-in Tor runs unless
/// Settings name another, and a running Tor is restarted on it.</summary>
public sealed partial class TorSetupViewModel : ViewModelBase
{
    private CancellationTokenSource? _cts;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanInstall))]
    private bool _installing;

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
    public event Action<InstalledTor>? Installed;

    /// <summary>Gets the route the download takes; Tor cannot download itself.</summary>
    public string RouteNote
    {
        get
        {
            AppSettings s = AppServices.Instance.Settings;
            if (s.StayOffline)
            {
                return AppServices.StaysOfflineText;
            }

            if (s.NeedsReview)
            {
                return "The settings file could not be read. Review and save Settings to resume downloads.";
            }

            string proxy = s.ProxyAddress.Trim();
            return !s.UseBuiltInTor && proxy.Length > 0
                ? $"The download uses your proxy ({proxy})."
                : "The download connects directly to torproject.org.";
        }
    }

    /// <summary>Updates the route note after the route changes.</summary>
    internal void RouteChanged() => OnPropertyChanged(nameof(RouteNote));

    [RelayCommand(CanExecute = nameof(CanInstall))]
    private async Task InstallAsync()
    {
        Installing = true;
        Succeeded = false;
        ResultText = string.Empty;
        Progress = 0;
        ProgressKnown = false;
        _cts = CancellationTokenSource.CreateLinkedTokenSource(AppServices.Instance.WhileTorDownload);
        try
        {
            AppSettings s = AppServices.Instance.Settings;
            if (s.StayOffline)
            {
                ResultText = AppServices.StaysOfflineText;
                return;
            }

            if (s.NeedsReview)
            {
                ResultText = "The settings file could not be read, so Xrypt cannot tell whether a proxy is wanted. Review and save Settings before Tor is downloaded.";
                return;
            }

            string? proxy = !s.UseBuiltInTor && s.ProxyAddress.Trim().Length > 0 ? s.ProxyAddress.Trim() : null;
            var installer = new TorInstaller(AppServices.Instance.TorInstallRoot, proxy);
            var progress = new Progress<InstallProgress>(Report); // created on the UI thread, so progress reports arrive there
            InstalledTor installed = await installer.InstallAsync(progress, _cts.Token);

            Succeeded = true;
            ResultText = $"Tor from Tor Browser {installed.Version} is installed ({installed.VersionLine.TrimEnd('.')}). " +
                         "The Tor Project signature and the checksum of the download were verified, and it started on this computer.";
            Log.Info("Installed Tor " + installed.Version + " (signature and checksum verified).");
            Installed?.Invoke(installed);
        }
        catch (OperationCanceledException)
        {
            ResultText = "Canceled. Nothing was installed.";
        }
        catch (TorInstallException ex)
        {
            ResultText = ex.Message;
            Log.Warn("Tor install failed: " + ex.GetType().Name);
        }
        catch (Exception ex)
        {
            ResultText = "Installing failed: " + ex.Message;
            Log.Error("Tor install failed", ex);
        }
        finally
        {
            StageText = string.Empty;
            Installing = false;
            _cts.Dispose();
            _cts = null;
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
            InstallStage.FetchingList => "Requesting the current release and its signed checksums from torproject.org…",
            InstallStage.CheckingSignature => "Verifying the Tor Browser Developers signature on them…",
            InstallStage.Downloading => p.BytesTotal > 0
                ? $"Fetching the Tor Expert Bundle… {Mb(p.BytesDone)} of {Mb(p.BytesTotal)} MB"
                : $"Fetching the Tor Expert Bundle… {Mb(p.BytesDone)} MB",
            InstallStage.CheckingChecksum => "Comparing the download with the signed checksum…",
            InstallStage.Extracting => "Extracting tor…",
            InstallStage.Testing => "Starting it once to confirm it runs here…",
            _ => StageText,
        };
    }

    private static string Mb(long bytes) => (bytes / 1048576.0).ToString("0.0", CultureInfo.InvariantCulture);
}
