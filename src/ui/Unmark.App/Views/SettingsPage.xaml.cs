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
        AppServices.Connection.PropertyChanged += OnPropertyChanged;
        _ = AppServices.Connection.TryConnectAsync().ContinueWith(_ => DispatcherQueue.TryEnqueue(ViewModel.Update));
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        AppServices.Connection.ConnectionChanged -= OnChanged;
        AppServices.Connection.PropertyChanged -= OnPropertyChanged;
    }

    private void OnChanged(object? sender, Unmark.Client.ConnectionState s) => ViewModel.Update();

    private void OnPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ServiceConnection.LastConnectError)) ViewModel.Update();
    }
}
