using Avalonia;
using Avalonia.Controls;

namespace Xrypt.App.Views;

public partial class TorSetupPanel : UserControl
{
    /// <summary>Gets or sets whether the captions about how the download is verified and which route it takes are
    /// hidden; the first run, where the built-in Tor is chosen, states both in a separate note.</summary>
    public static readonly StyledProperty<bool> BriefProperty = AvaloniaProperty.Register<TorSetupPanel, bool>(nameof(Brief));

    static TorSetupPanel()
    {
        BriefProperty.Changed.AddClassHandler<TorSetupPanel>((panel, e) =>
        {
            bool full = !e.GetNewValue<bool>();
            panel.Details.IsVisible = full;
            panel.Route.IsVisible = full;
        });
    }

    public TorSetupPanel() => InitializeComponent();

    public bool Brief
    {
        get => GetValue(BriefProperty);
        set => SetValue(BriefProperty, value);
    }
}
