using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Unmark.App.Services;
using Unmark.App.ViewModels;

namespace Unmark.App.Views;

public sealed partial class InstallsPage : Page
{
    public InstallsViewModel ViewModel { get; } = new();

    public InstallsPage()
    {
        InitializeComponent();
        NavigationCacheMode = NavigationCacheMode.Required;
        KeyboardAccelerators.Add(DashboardPage.RefreshAccelerator(() => ViewModel.ReloadCommand.Execute(null)));
    }

    protected override void OnNavigatedTo(NavigationEventArgs e) => ViewModel.ReloadCommand.Execute(null);

    private void Search_QuerySubmitted(AutoSuggestBox sender, AutoSuggestBoxQuerySubmittedEventArgs args)
    {
        ViewModel.Search = args.QueryText;
        ViewModel.ReloadCommand.Execute(null);
    }

    private void List_ItemClick(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is SessionRow row) AppServices.Navigate(typeof(SessionDetailsPage), row.SessionId);
    }

    private void Track_Click(object sender, RoutedEventArgs e) => AppServices.Navigate(typeof(TrackInstallPage));
}
