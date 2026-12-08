using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Unmark.App.ViewModels;

namespace Unmark.App.Views;

public sealed partial class ActivityPage : Page
{
    public ActivityViewModel ViewModel { get; } = new();

    public ActivityPage()
    {
        InitializeComponent();
        KeyboardAccelerators.Add(DashboardPage.RefreshAccelerator(() => ViewModel.ReloadCommand.Execute(null)));
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        if (e.Parameter is long sessionId) ViewModel.ApplySession(sessionId);
        _ = ViewModel.LoadInitialAsync();
    }
}
