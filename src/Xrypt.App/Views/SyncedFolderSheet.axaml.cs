using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Xrypt.App.ViewModels;

namespace Xrypt.App.Views;

/// <summary>The question about a folder that a cloud service syncs (see <see cref="SyncPrompt"/>). It plays the entrance of
/// the other sheets, takes the keyboard focus onto <em>Choose another folder</em> (the answer that writes nothing), gives it
/// back where it was, and answers that same choice to Esc.</summary>
public partial class SyncedFolderSheet : UserControl
{
    private SyncPrompt? _prompt;
    private readonly SheetFocus _focus = new();
    private bool _open;

    public SyncedFolderSheet()
    {
        InitializeComponent();
        AddHandler(KeyDownEvent, OnKeyDown, RoutingStrategies.Tunnel);
    }

    protected override void OnDataContextChanged(System.EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_prompt is not null)
        {
            _prompt.PropertyChanged -= OnPromptChanged;
        }

        _prompt = DataContext as SyncPrompt;
        if (_prompt is not null)
        {
            _prompt.PropertyChanged += OnPromptChanged;
        }

        Follow();
    }

    protected override void OnDetachedFromVisualTree(Avalonia.VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        if (_prompt is not null)
        {
            _prompt.PropertyChanged -= OnPromptChanged;
        }
    }

    protected override void OnAttachedToVisualTree(Avalonia.VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        if (_prompt is not null)
        {
            _prompt.PropertyChanged -= OnPromptChanged;
            _prompt.PropertyChanged += OnPromptChanged;
        }
    }

    private void OnPromptChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(SyncPrompt.Question))
        {
            Follow();
        }
    }

    private void Follow()
    {
        bool shown = _prompt?.Question is not null;
        if (shown == _open)
        {
            return;
        }

        _open = shown;
        if (shown)
        {
            _ = Motion.FadeInAsync(Scrim, 180);
            _ = Motion.RiseInAsync(Sheet, distance: 16, milliseconds: 300);
            _focus.Opening(Scrim);
            Dispatcher.UIThread.Post(() => ChooseButton.Focus(NavigationMethod.Unspecified), DispatcherPriority.Loaded);
        }
        else
        {
            _focus.Closed(Scrim);
        }
    }

    private void OnKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && e.KeyModifiers == KeyModifiers.None && _prompt?.Question is { } question)
        {
            question.ChooseAnotherCommand.Execute(null);
            e.Handled = true;
        }
    }
}
