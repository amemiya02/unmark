using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Navigation;
using Unmark.App.ViewModels;

namespace Unmark.App.Views;

public sealed partial class UninstallPage : Page
{
    public UninstallViewModel ViewModel { get; } = new();
    private readonly CollectionViewSource _plan = new() { IsSourceGrouped = true };

    public UninstallPage()
    {
        InitializeComponent();
        // Grouped by stage; the ListView virtualizes, so very large plans stay responsive.
        _plan.Source = ViewModel.Groups;
        ReviewList.ItemsSource = _plan.View;
        NavigationCacheMode = NavigationCacheMode.Required; // a running uninstall must survive navigating away
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e) =>
        await ViewModel.EnterAsync(e.Parameter as long?);
}
