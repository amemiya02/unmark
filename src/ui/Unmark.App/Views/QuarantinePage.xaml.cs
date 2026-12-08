using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Unmark.App.ViewModels;

namespace Unmark.App.Views;

public sealed partial class QuarantinePage : Page
{
    public QuarantineViewModel ViewModel { get; } = new();

    public QuarantinePage()
    {
        InitializeComponent();
        KeyboardAccelerators.Add(DashboardPage.RefreshAccelerator(() => ViewModel.ReloadCommand.Execute(null)));
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        if (e.Parameter is QuarantineNav nav)
        {
            ViewModel.StateIndex = 0;
            if (nav.SessionId is { } s) ViewModel.SessionFilter = s;
            if (nav.RunId is { } r) ViewModel.ApplyRunFilter(r);
        }
        _ = ViewModel.LoadInitialAsync();
    }
}
