using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Unmark.App.Services;

/// <summary>Minimal service locator (the app has a handful of singletons; no DI container needed).</summary>
public static class AppServices
{
    public static ServiceConnection Connection { get; } = new();
    public static DialogService Dialogs { get; } = new();
    public static UpdateService Updates { get; } = new();
    public static Window? MainWindow { get; set; }
    public static Frame? ContentFrame { get; set; }

    public static void Navigate(Type page, object? parameter = null) => ContentFrame?.Navigate(page, parameter);
}
