using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml.Controls;
using Unmark.App.Services;

namespace Unmark.App.ViewModels;

/// <summary>Shared busy/error state for page view models.</summary>
public abstract partial class PageViewModel : ObservableObject
{
    protected static ServiceConnection Service => AppServices.Connection;
    public ServiceConnection Connection => AppServices.Connection;

    [ObservableProperty] public partial bool IsBusy { get; set; }
    [ObservableProperty] public partial bool HasError { get; set; }
    [ObservableProperty] public partial string ErrorTitle { get; set; } = "";
    [ObservableProperty] public partial string ErrorMessage { get; set; } = "";
    [ObservableProperty] public partial InfoBarSeverity ErrorSeverity { get; set; } = InfoBarSeverity.Error;

    public void ReportError(Exception ex)
    {
        if (UserError.From(ex) is not { } e) return;
        ErrorTitle = e.Title;
        ErrorMessage = e.Message;
        ErrorSeverity = e.Severity;
        HasError = true;
    }

    public void ReportError(string title, string message, InfoBarSeverity severity = InfoBarSeverity.Error)
    {
        ErrorTitle = title;
        ErrorMessage = message;
        ErrorSeverity = severity;
        HasError = true;
    }

    public void ClearError() => HasError = false;

    /// <summary>Runs <paramref name="work"/> with busy tracking; failures become an InfoBar instead of a crash.</summary>
    protected async Task GuardAsync(Func<Task> work, bool clearError = true)
    {
        if (clearError) ClearError();
        IsBusy = true;
        try { await work(); }
        catch (Exception ex) { ReportError(ex); }
        finally { IsBusy = false; }
    }
}
