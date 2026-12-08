using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Unmark.App.Services;
using Unmark.App.ViewModels;

namespace Unmark.App.Views;

public sealed partial class SessionDetailsPage : Page
{
    public SessionDetailsViewModel ViewModel { get; } = new();

    public SessionDetailsPage()
    {
        InitializeComponent();
        FilesView.Tab = ViewModel.Files;
        RegistryView.Tab = ViewModel.Registry;
        SystemView.Tab = ViewModel.System;
        ProcessView.Tab = ViewModel.Processes;
        KeyboardAccelerators.Add(DashboardPage.RefreshAccelerator(() => ViewModel.LoadCommand.Execute(null)));
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        if (e.Parameter is long id) _ = ViewModel.OpenAsync(id);
    }

    private void Uninstall_Click(object sender, RoutedEventArgs e) => AppServices.Navigate(typeof(UninstallPage), ViewModel.SessionId);
    private void Activity_Click(object sender, RoutedEventArgs e) => AppServices.Navigate(typeof(ActivityPage), ViewModel.SessionId);
    private void Quarantine_Click(object sender, RoutedEventArgs e) => AppServices.Navigate(typeof(QuarantinePage), new QuarantineNav(SessionId: ViewModel.SessionId));
}

/// <summary>Navigation parameter for the quarantine page.</summary>
public sealed record QuarantineNav(long? SessionId = null, long? RunId = null);
