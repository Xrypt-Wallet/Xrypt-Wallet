using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Xrypt.App.ViewModels;

namespace Xrypt.App;

/// <summary>Resolves the view for a view model by naming convention (…ViewModel to …View).</summary>
public sealed class ViewLocator : IDataTemplate
{
    public Control Build(object? data)
    {
        if (data is null)
        {
            return new TextBlock { Text = "null" };
        }

        string name = data.GetType().FullName!.Replace("ViewModel", "View", StringComparison.Ordinal);
        Type? type = Type.GetType(name);

        return type is not null
            ? (Control)Activator.CreateInstance(type)!
            : new TextBlock { Text = "No view for: " + name };
    }

    public bool Match(object? data) => data is ViewModelBase;
}
