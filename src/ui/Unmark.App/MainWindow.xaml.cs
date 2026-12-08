using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using Unmark.App.Services;
using Unmark.App.Views;

namespace Unmark.App;

public sealed partial class MainWindow : Window
{
    public ServiceConnection Connection => AppServices.Connection;
    public UpdateService Updates => AppServices.Updates;

    public MainWindow()
    {
        InitializeComponent();
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1280, 800));
        // Taskbar / Alt+Tab icon (the exe's embedded icon covers Explorer and shortcuts).
        var icon = Path.Combine(AppContext.BaseDirectory, "Assets", "Unmark.ico");
        if (File.Exists(icon)) AppWindow.SetIcon(icon);
        AppServices.ContentFrame = ContentFrame;
        ContentFrame.Navigated += OnNavigated;
        Root.Loaded += (_, _) =>
        {
            AppServices.Dialogs.XamlRoot = Root.XamlRoot;
            Nav.SelectedItem = Nav.MenuItems[0];
        };
        // Alt+Left = back (standard navigation shortcut)
        var back = new KeyboardAccelerator { Key = Windows.System.VirtualKey.Left, Modifiers = Windows.System.VirtualKeyModifiers.Menu };
        back.Invoked += (_, e) => { GoBack(); e.Handled = true; };
        Root.KeyboardAccelerators.Add(back);
    }

    private static Type PageFor(string? tag) => tag switch
    {
        "installs" => typeof(InstallsPage),
        "track" => typeof(TrackInstallPage),
        "uninstall" => typeof(UninstallPage),
        "quarantine" => typeof(QuarantinePage),
        "activity" => typeof(ActivityPage),
        _ => typeof(DashboardPage),
    };

    private bool _syncingSelection;

    private void Nav_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (_syncingSelection) return;
        var target = args.IsSettingsSelected ? typeof(SettingsPage) : PageFor((args.SelectedItemContainer as NavigationViewItem)?.Tag as string);
        if (ContentFrame.CurrentSourcePageType != target) ContentFrame.Navigate(target);
    }

    private void Nav_BackRequested(NavigationView sender, NavigationViewBackRequestedEventArgs args) => GoBack();

    private void GoBack()
    {
        if (ContentFrame.CanGoBack) ContentFrame.GoBack();
    }

    private void OnNavigated(object sender, NavigationEventArgs e)
    {
        var page = e.SourcePageType;
        string? tag = page == typeof(InstallsPage) || page == typeof(SessionDetailsPage) ? "installs"
            : page == typeof(TrackInstallPage) ? "track"
            : page == typeof(UninstallPage) ? "uninstall"
            : page == typeof(QuarantinePage) ? "quarantine"
            : page == typeof(ActivityPage) ? "activity"
            : page == typeof(DashboardPage) ? "dashboard" : null;
        _syncingSelection = true;
        try { SyncSelection(page, tag); }
        finally { _syncingSelection = false; }
    }

    private void SyncSelection(Type page, string? tag)
    {
        if (page == typeof(SettingsPage)) { Nav.SelectedItem = Nav.SettingsItem; return; }
        var item = Nav.MenuItems.OfType<NavigationViewItem>().FirstOrDefault(i => (string?)i.Tag == tag);
        if (item is not null && !ReferenceEquals(Nav.SelectedItem, item))
        {
            Nav.SelectedItem = item;
        }
    }
}
