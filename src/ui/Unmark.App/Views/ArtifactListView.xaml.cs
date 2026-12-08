using Microsoft.UI.Xaml.Controls;
using Unmark.App.ViewModels;

namespace Unmark.App.Views;

public sealed partial class ArtifactListView : UserControl
{
    private ArtifactTab? _tab;

    public ArtifactListView() => InitializeComponent();

    /// <summary>The tab model to show; assigning it refreshes all bindings.</summary>
    public ArtifactTab? Tab
    {
        get => _tab;
        set { _tab = value; Bindings.Update(); }
    }
}
