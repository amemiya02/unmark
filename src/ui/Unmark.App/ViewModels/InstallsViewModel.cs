using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Unmark.App.Helpers;
using Unmark.Client;

namespace Unmark.App.ViewModels;

public sealed class SessionRow(SessionSummary s)
{
    public SessionSummary Summary => s;
    public long SessionId => s.SessionId;
    public string Title => string.IsNullOrWhiteSpace(s.DisplayName) ? Loc.Format("Installs_SessionFallback", s.SessionId) : s.DisplayName;
    public string Subtitle => string.Join("  |  ", new[] { s.Publisher, s.ProductVersion, s.InstallLocation }
        .Where(x => !string.IsNullOrWhiteSpace(x)));
    public string StateText => Format.Enum("State", s.State);
    public string Started => Format.Time(s.StartedAt);
    public string CountsText => s.Counts is { } c
        ? Loc.Format("Installs_Counts", c.Files, c.Directories, c.RegistryKeys + c.RegistryValues, c.System) : "";
    public string Automation => Loc.Format("Installs_RowAutomation", Title, StateText, Started);
    /// <summary>The list item's UI Automation name (a ListView item without one is announced by its ToString()).</summary>
    public override string ToString() => Automation;
}

public sealed partial class InstallsViewModel : PageViewModel
{
    public const int PageSize = 50;
    public static string[] StateFilters { get; } =
        new[] { Loc.Get("Installs_AllStates") }.Concat(SessionStates.All.Select(s => Format.Enum("State", s))).ToArray();

    public ObservableCollection<SessionRow> Items { get; } = [];

    [ObservableProperty] public partial string Search { get; set; } = "";
    [ObservableProperty] public partial int StateIndex { get; set; }
    [ObservableProperty] public partial long Total { get; set; }
    [ObservableProperty] public partial int Offset { get; set; }
    [ObservableProperty] public partial string PageText { get; set; } = "";
    [ObservableProperty] public partial bool CanPrev { get; set; }
    [ObservableProperty] public partial bool CanNext { get; set; }
    [ObservableProperty] public partial bool IsEmpty { get; set; }

    partial void OnStateIndexChanged(int value) => _ = ReloadAsync();

    [RelayCommand]
    private Task ReloadAsync() { Offset = 0; return LoadAsync(); }

    [RelayCommand]
    private Task NextAsync() { Offset += PageSize; return LoadAsync(); }

    [RelayCommand]
    private Task PrevAsync() { Offset = Math.Max(0, Offset - PageSize); return LoadAsync(); }

    [RelayCommand]
    public Task LoadAsync() => GuardAsync(async () =>
    {
        var state = StateIndex > 0 ? SessionStates.All[StateIndex - 1] : null;
        var page = await Service.CallAsync<PagedResult<SessionSummary>>("sessions.list",
            new SessionsListParams(state, string.IsNullOrWhiteSpace(Search) ? null : Search.Trim(), Offset, PageSize));
        Items.Clear();
        foreach (var s in page.Items ?? []) Items.Add(new SessionRow(s));
        Total = page.Total;
        IsEmpty = Items.Count == 0;
        CanPrev = Offset > 0;
        CanNext = Offset + Items.Count < Total;
        PageText = Total == 0 ? Loc.Get("Installs_None") : Loc.Format("Common_PageRange", Offset + 1, Offset + Items.Count, Total);
    });
}
