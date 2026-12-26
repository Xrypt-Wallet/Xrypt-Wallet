using System;
using System.ComponentModel;
using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views;

public partial class SettingsView : UserControl
{
    private SettingsViewModel? _vm;

    /// <summary>Whether the password panel is visible, so its entrance plays once when it appears rather than on every
    /// change.</summary>
    private bool _asking;

    public SettingsView()
    {
        InitializeComponent();

        // Esc closes Settings like the sheets close on Esc. Close keeps its two-step guard for unsaved changes, and the
        // destroy question over this screen answers Esc itself first.
        AddHandler(KeyDownEvent, OnSettingsKeyDown, RoutingStrategies.Bubble);
        SheetFocus.FollowScreen(this, () => Rail.SelectedItem as Control); // so Esc and Tab work from the start
    }

    private void OnSettingsKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Handled || e.Key != Key.Escape || e.KeyModifiers != KeyModifiers.None
            || _vm is not { } vm || vm.DestroyConfirm.IsOpen || !vm.CloseCommand.CanExecute(null))
        {
            return;
        }

        vm.CloseCommand.Execute(null);
        e.Handled = true;
    }

    protected override void OnDataContextChanged(System.EventArgs e)
    {
        base.OnDataContextChanged(e);
        Unwatch();
        if (DataContext is SettingsViewModel vm)
        {
            vm.BrowseHandler = BrowseForBinaryAsync;
            vm.BrowseTorHandler = BrowseForTorAsync;
            vm.ExportPickHandler = PickBackupDestinationAsync;
            vm.RestorePickHandler = PickBackupSourceAsync;
            Watch(vm);
        }
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        if (_vm is null && DataContext is SettingsViewModel vm)
        {
            Watch(vm); // visible again after being removed from the screen
        }
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        Unwatch();
    }

    private void Watch(SettingsViewModel vm)
    {
        _vm = vm;
        _asking = vm.SaveNeedsPassword;
        vm.PropertyChanged += OnViewModelChanged;
        vm.ConfirmRefused += OnConfirmRefused;
        vm.WatchRates();
        vm.WatchSystemLock();
    }

    private void Unwatch()
    {
        if (_vm is not null)
        {
            _vm.PropertyChanged -= OnViewModelChanged;
            _vm.ConfirmRefused -= OnConfirmRefused;
            _vm.UnwatchRates();
            _vm.UnwatchSystemLock();
            _vm = null;
        }
    }

    /// <summary>Gets the visible section by its position in the rail.</summary>
    private Control? PaneAt(int section) => section switch
    {
        SettingsSection.Backend => PaneBackend,
        SettingsSection.Network => PaneNetwork,
        SettingsSection.Security => PaneSecurity,
        SettingsSection.Companion => PaneCompanion,
        SettingsSection.Vault => PaneVault,
        SettingsSection.Appearance => PaneAppearance,
        _ => null,
    };

    /// <summary>Returns the section that contains <paramref name="control"/>, as a <see
    /// cref="SettingsSection"/> number, or -1 for the header.</summary>
    public int SectionOf(Control control)
    {
        for (int section = 0; section < SettingsSection.Count; section++)
        {
            if (PaneAt(section) is { } pane && (ReferenceEquals(pane, control) || pane.IsVisualAncestorOf(control)))
            {
                return section;
            }
        }

        return -1;
    }

    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_vm is null)
        {
            return;
        }

        if (e.PropertyName == nameof(SettingsViewModel.Section))
        {
            // A section opens at its top and plays the same entrance as other screen parts.
            PaneScroll.Offset = default;
            if (PaneAt(_vm.Section) is { } pane)
            {
                _ = Motion.RiseInAsync(pane, distance: 8, milliseconds: 240);
            }
        }
        else if (e.PropertyName == nameof(SettingsViewModel.SaveNeedsPassword))
        {
            bool asking = _vm.SaveNeedsPassword;
            if (asking && !_asking)
            {
                _ = Motion.RiseInAsync(ConfirmPanel, distance: 8, milliseconds: 220);
            }

            _asking = asking;
        }
    }

    /// <summary>Shakes the panel that held a wrong or missing password at Save, matching the unlock screen.</summary>
    private void OnConfirmRefused() => _ = Motion.ShakeAsync(ConfirmPanel);

    private async Task<string?> PickBackupDestinationAsync(string suggestedName)
    {
        TopLevel? top = TopLevel.GetTopLevel(this);
        if (top is null)
        {
            return null;
        }

        IStorageFile? file = await top.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Export an encrypted vault backup",
            SuggestedFileName = suggestedName,
            DefaultExtension = "dat",
            FileTypeChoices = new[] { new FilePickerFileType("Xrypt vault") { Patterns = new[] { "*.dat" } } },
        });

        return file?.TryGetLocalPath(); // null for a place not on this computer
    }

    private async Task<string?> PickBackupSourceAsync()
    {
        TopLevel? top = TopLevel.GetTopLevel(this);
        if (top is null)
        {
            return null;
        }

        IReadOnlyList<IStorageFile> files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Restore the vault from a backup",
            AllowMultiple = false,
            FileTypeFilter = new[]
            {
                new FilePickerFileType("Xrypt vault") { Patterns = new[] { "*.dat" } },
                FilePickerFileTypes.All,
            },
        });

        return files.Count > 0 ? files[0].TryGetLocalPath() : null;
    }

    private async Task<string?> BrowseForTorAsync()
    {
        TopLevel? top = TopLevel.GetTopLevel(this);
        if (top is null)
        {
            return null;
        }

        IReadOnlyList<IStorageFile> files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Pick tor",
            AllowMultiple = false,
        });

        return files.Count > 0 ? files[0].TryGetLocalPath() : null;
    }

    private async Task<string?> BrowseForBinaryAsync()
    {
        TopLevel? top = TopLevel.GetTopLevel(this);
        if (top is null)
        {
            return null;
        }

        IReadOnlyList<IStorageFile> files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Pick monero-wallet-rpc",
            AllowMultiple = false,
        });

        return files.Count > 0 ? files[0].TryGetLocalPath() : null;
    }
}
