using Avalonia;
using Avalonia.Controls;

namespace Xrypt.App.Views;

public partial class WalletRpcSetupPanel : UserControl
{
    /// <summary>Gets or sets whether Download &amp; install is the primary button of the screen (the startup screen)
    /// or a glass button next to another primary (Settings, where Save changes is the one).</summary>
    public static readonly StyledProperty<bool> InstallIsPrimaryProperty =
        AvaloniaProperty.Register<WalletRpcSetupPanel, bool>(nameof(InstallIsPrimary), defaultValue: true);

    public WalletRpcSetupPanel() => InitializeComponent();

    public bool InstallIsPrimary
    {
        get => GetValue(InstallIsPrimaryProperty);
        set => SetValue(InstallIsPrimaryProperty, value);
    }
}
