using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;

namespace Xrypt.App.Views;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();

        // Style animations (entrances, pulses, spinners) apply only under Window.motion.
        if (!Motion.Reduced)
        {
            Classes.Add("motion");
        }

        // Any pointer or key input resets the idle lock timer. The handlers tunnel, so they run
        // whatever handles the event later.
        AddHandler(PointerMovedEvent, OnUserActivity, RoutingStrategies.Tunnel);
        AddHandler(PointerPressedEvent, OnUserActivity, RoutingStrategies.Tunnel);
        AddHandler(KeyDownEvent, OnUserActivity, RoutingStrategies.Tunnel);
        FitBorderToCorners();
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

    private void OnUserActivity(object? sender, RoutedEventArgs e)
    {
        if (!EnhancedSecurity.IgnoresActivity) // while it is on, only device input keeps the wallet unlocked
        {
            (DataContext as ViewModels.MainWindowViewModel)?.NotifyActivity();
        }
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
