using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using Unmark.App.Services;
using Unmark.App.ViewModels;

namespace Unmark.App.Views;

public sealed partial class DashboardPage : Page
{
    public DashboardViewModel ViewModel { get; } = new();
    private DispatcherTimerHolder? _timer;

    public DashboardPage()
    {
        InitializeComponent();
        NavigationCacheMode = NavigationCacheMode.Disabled;
        KeyboardAccelerators.Add(RefreshAccelerator(() => ViewModel.RefreshCommand.Execute(null)));
    }

    internal static KeyboardAccelerator RefreshAccelerator(Action refresh)
    {
        var a = new KeyboardAccelerator { Key = Windows.System.VirtualKey.F5 };
        a.Invoked += (_, e) => { refresh(); e.Handled = true; };
        return a;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        ViewModel.RefreshCommand.Execute(null);
        AppServices.Connection.ConnectionChanged += OnConnectionChanged;
        AppServices.Connection.PropertyChanged += OnConnectionPropertyChanged;
        _timer = new DispatcherTimerHolder(DispatcherQueue, TimeSpan.FromSeconds(15), () => ViewModel.RefreshCommand.Execute(null));
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        AppServices.Connection.ConnectionChanged -= OnConnectionChanged;
        AppServices.Connection.PropertyChanged -= OnConnectionPropertyChanged;
        _timer?.Dispose();
        _timer = null;
    }

    // Only the transition to Connected triggers a refresh; reacting to every state change would feed back into reconnects.
    private void OnConnectionChanged(object? sender, Unmark.Client.ConnectionState s)
    {
        if (s == Unmark.Client.ConnectionState.Connected) ViewModel.RefreshCommand.Execute(null);
    }

    private void OnConnectionPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ServiceConnection.LastConnectError) && !AppServices.Connection.IsConnected)
        {
            ViewModel.RefreshCommand.Execute(null);
        }
    }

    private void TrackNew_Click(object sender, RoutedEventArgs e) => AppServices.Navigate(typeof(TrackInstallPage));
    private void Installs_Click(object sender, RoutedEventArgs e) => AppServices.Navigate(typeof(InstallsPage));
    private void Uninstall_Click(object sender, RoutedEventArgs e) => AppServices.Navigate(typeof(UninstallPage));
    private void Quarantine_Click(object sender, RoutedEventArgs e) => AppServices.Navigate(typeof(QuarantinePage));
    private void Activity_Click(object sender, RoutedEventArgs e) => AppServices.Navigate(typeof(ActivityPage));
}

/// <summary>Repeating UI-thread timer that stops when disposed.</summary>
internal sealed class DispatcherTimerHolder : IDisposable
{
    private readonly Microsoft.UI.Dispatching.DispatcherQueueTimer _timer;

    public DispatcherTimerHolder(Microsoft.UI.Dispatching.DispatcherQueue queue, TimeSpan interval, Action tick)
    {
        _timer = queue.CreateTimer();
        _timer.Interval = interval;
        _timer.Tick += (_, _) => tick();
        _timer.Start();
    }

    public void Dispose() => _timer.Stop();
}
