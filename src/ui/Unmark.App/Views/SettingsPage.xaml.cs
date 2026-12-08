using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Unmark.App.Services;
using Unmark.App.ViewModels;

namespace Unmark.App.Views;

public sealed partial class SettingsPage : Page
{
    public SettingsViewModel ViewModel { get; } = new();

    public SettingsPage() => InitializeComponent();

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        ViewModel.Update();
        AppServices.Connection.ConnectionChanged += OnChanged;
        _ = AppServices.Connection.TryConnectAsync().ContinueWith(_ => DispatcherQueue.TryEnqueue(ViewModel.Update));
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e) => AppServices.Connection.ConnectionChanged -= OnChanged;

    private void OnChanged(object? sender, Unmark.Client.ConnectionState s) => ViewModel.Update();
}
