using Microsoft.UI.Xaml;
using Unmark.App.Services;

namespace Unmark.App;

public partial class App : Application
{
    private MainWindow? _window;

    public App()
    {
        // The UI language must be chosen before the first resource is loaded (App.xaml, x:Uid, ResourceLoader).
        UserSettings.ApplyLanguageAtStartup();
        InitializeComponent();
        UnhandledException += (_, e) =>
        {
            // Never crash on a stray async fault (the UI shows errors through InfoBars), but never lose it either.
            AppLog.Error("Unhandled exception: " + e.Message, e.Exception);
            e.Handled = true;
        };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        _window = new MainWindow();
        AppServices.MainWindow = _window;
        _window.Activate();
        AppServices.Connection.Start(_window.DispatcherQueue);
        _ = AppServices.Updates.AutoCheckAsync();
    }
}
