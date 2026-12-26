using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Xrypt.App.Controls;

namespace Xrypt.App.Views;

public partial class MainWindow : Window
{
    static MainWindow()
    {
        // Any pointer, wheel or key input resets the idle lock timer, in this window and in the windows it owns: the file
        // window that Xrypt draws itself (Enhanced Security on Linux) is one. The handlers tunnel, so they run whatever
        // handles the event later. Input in a file window of the system never arrives here.
        PointerMovedEvent.AddClassHandler<Window>(OnUserActivity, RoutingStrategies.Tunnel);
        PointerPressedEvent.AddClassHandler<Window>(OnUserActivity, RoutingStrategies.Tunnel);
        PointerWheelChangedEvent.AddClassHandler<Window>(OnUserActivity, RoutingStrategies.Tunnel);
        KeyDownEvent.AddClassHandler<Window>(OnUserActivity, RoutingStrategies.Tunnel);
        KeyDownEvent.AddClassHandler<Window>(OnLockKey, RoutingStrategies.Tunnel);
    }

    public MainWindow()
    {
        InitializeComponent();

        // Style animations (entrances, pulses, spinners) apply only under Window.motion.
        if (!Motion.Reduced)
        {
            Classes.Add("motion");
        }

        FitBorderToCorners();

        if (Motion.Reduced)
        {
            ThemePreview.Transitions = null; // it appears and disappears at once
        }

        AppTheme.Switched += ShowThemePreview;
        Closed += (_, _) => AppTheme.Switched -= ShowThemePreview;
    }

    private const int PreviewFadeMilliseconds = 220;
    private const int PreviewHoldMilliseconds = 2000;
    private int _previewRun;

    /// <summary>Shows the theme that was just chosen on its own: the logo on the pixel backdrop in the new colors, the
    /// look of the lock screen, fading in, held for a couple of seconds and fading out. A second change while it shows
    /// starts it again.</summary>
    private void ShowThemePreview() => _ = RunThemePreviewAsync(++_previewRun);

    private async Task RunThemePreviewAsync(int run)
    {
        // Built for each run, so it is drawn in the theme that is current and nothing animates while it is hidden.
        ThemePreview.Child = new Grid
        {
            Children =
            {
                new HudBackdrop { Calm = true },
                new BrandMark { Width = 96, Height = 96, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center },
            },
        };
        ThemePreview.IsVisible = true;
        ThemePreview.Opacity = 1;

        await Task.Delay(PreviewFadeMilliseconds + PreviewHoldMilliseconds);
        if (run != _previewRun)
        {
            return;
        }

        ThemePreview.Opacity = 0;
        await Task.Delay(PreviewFadeMilliseconds + 40);
        if (run == _previewRun)
        {
            ThemePreview.IsVisible = false;
            ThemePreview.Child = null;
        }
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == WindowStateProperty)
        {
            FitBorderToCorners();
        }
    }

    /// <summary>Keeps the Enhanced Security border on the window edge, which Windows 11 rounds by 8
    /// px unless the window fills the screen.</summary>
    private void FitBorderToCorners()
    {
        if (EnhancedBorder is not null) // the state can change before the XAML has loaded
        {
            EnhancedBorder.CornerRadius = OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000) && WindowState == WindowState.Normal
                ? new CornerRadius(8)
                : default;
        }
    }

    /// <summary>Blocks input while the app shuts down (wallets stopping and files being shredded takes seconds), so
    /// nothing can be started, typed or sent that the shutdown would interrupt.</summary>
    internal void ShowClosing()
    {
        IsEnabled = false;
        Cursor = new Cursor(StandardCursorType.Wait);
    }

    private ViewModels.MainWindowViewModel? _shell;

    /// <summary>Dims the backdrop dots on the startup and unlock screens. The startup screen has its
    /// own dot cloud, and unlocking is the only task on the other.</summary>
    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_shell is not null)
        {
            _shell.PropertyChanged -= OnShellChanged;
        }

        _shell = DataContext as ViewModels.MainWindowViewModel;
        if (_shell is not null)
        {
            _shell.PropertyChanged += OnShellChanged;
        }

        UpdateBackdrop();
    }

    private void OnShellChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ViewModels.MainWindowViewModel.Current))
        {
            UpdateBackdrop();
        }
    }

    private void UpdateBackdrop() =>
        Backdrop.Calm = _shell?.Current is ViewModels.UnlockViewModel or ViewModels.StartupViewModel;

    private static void OnUserActivity(Window window, RoutedEventArgs e)
    {
        if (EnhancedSecurity.IgnoresActivity)
        {
            return; // while it is on, only device input keeps the wallet unlocked
        }

        ShellOf(window)?.NotifyActivity();
    }

    /// <summary>Ctrl+L (Cmd+L on macOS) locks from every screen, wherever the focus is, for as long as a vault is
    /// open.</summary>
    private static void OnLockKey(Window window, KeyEventArgs e)
    {
        KeyModifiers command = OperatingSystem.IsMacOS() ? KeyModifiers.Meta : KeyModifiers.Control;
        if (e.Key == Key.L && e.KeyModifiers == command && ShellOf(window) is { } shell)
        {
            e.Handled = shell.LockNow();
        }
    }

    /// <summary>Returns the shell of the program that <paramref name="window"/> belongs to: its own, or that of the window
    /// that owns it.</summary>
    private static ViewModels.MainWindowViewModel? ShellOf(Window window)
    {
        for (WindowBase? at = window; at is not null; at = at.Owner)
        {
            if (at is MainWindow { DataContext: ViewModels.MainWindowViewModel shell })
            {
                return shell;
            }
        }

        return null;
    }

    private bool _maximizeOnOpen;

    protected override void OnOpened(EventArgs e)
    {
        base.OnOpened(e);
        FitToScreen();
        if (_maximizeOnOpen)
        {
            WindowState = WindowState.Maximized;
        }
    }

    /// <summary>Restores the window size from the last close, still fitted to the screen.</summary>
    public void RestorePlacement(AppSettings settings)
    {
        if (settings.WindowWidth >= MinWidth && settings.WindowHeight >= MinHeight)
        {
            Width = settings.WindowWidth;
            Height = settings.WindowHeight;
        }

        _maximizeOnOpen = settings.WindowMaximized;
    }

    /// <summary>Records the window size for the next start, saved with the other settings when
    /// possible.</summary>
    public void RememberPlacement(AppSettings settings)
    {
        try
        {
            settings.WindowMaximized = WindowState == WindowState.Maximized;
            if (WindowState == WindowState.Normal)
            {
                settings.WindowWidth = Math.Round(ClientSize.Width);
                settings.WindowHeight = Math.Round(ClientSize.Height);
            }

            AppServices.Instance.SaveSettings();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Losing the window size is better than failing the shutdown.
        }
    }

    /// <summary>Fits the window to the working area when the default size is too large (a 1366x768
    /// laptop at 125 % scaling offers about 1090x570), never below the minimum, and centers it so
    /// the title bar and the bottom of every screen stay reachable.</summary>
    private void FitToScreen()
    {
        if (Screens.ScreenFromWindow(this) is not { } screen)
        {
            return;
        }

        PixelRect work = screen.WorkingArea;
        double scale = screen.Scaling;
        double maxWidth = (work.Width / scale) - 24;
        double maxHeight = (work.Height / scale) - 24;
        if (Width <= maxWidth && Height <= maxHeight)
        {
            return;
        }

        Width = Math.Max(MinWidth, Math.Min(Width, maxWidth));
        Height = Math.Max(MinHeight, Math.Min(Height, maxHeight));
        Position = new PixelPoint(
            work.X + Math.Max(0, (int)((work.Width - (Width * scale)) / 2)),
            work.Y + Math.Max(0, (int)((work.Height - (Height * scale)) / 2)));
    }

    private void Minimize_Click(object? sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void MaxRestore_Click(object? sender, RoutedEventArgs e) => ToggleMaximize();

    private void Close_Click(object? sender, RoutedEventArgs e) => Close();

    private void ToggleMaximize() =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
}
