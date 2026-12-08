using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Unmark.App.Services;
using Unmark.App.ViewModels;
using Windows.Storage.Pickers;

namespace Unmark.App.Views;

public sealed partial class TrackInstallPage : Page
{
    public TrackInstallViewModel ViewModel { get; } = new();

    public TrackInstallPage()
    {
        InitializeComponent();
        NavigationCacheMode = NavigationCacheMode.Required; // keep an in-flight tracking session when navigating away
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e) => await ViewModel.AdoptActiveAsync();

    private async void Browse_Click(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker { SuggestedStartLocation = PickerLocationId.Downloads };
        picker.FileTypeFilter.Add(".exe");
        picker.FileTypeFilter.Add(".msi");
        // Unpackaged apps must associate the picker with a window handle.
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(AppServices.MainWindow));
        var file = await picker.PickSingleFileAsync();
        if (file is not null) ViewModel.SetInstaller(file.Path);
    }
}
