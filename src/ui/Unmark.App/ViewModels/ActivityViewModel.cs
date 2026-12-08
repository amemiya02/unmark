using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Unmark.App.Helpers;
using Unmark.App.Services;
using Unmark.Client;

namespace Unmark.App.ViewModels;

public sealed class AuditRow(AuditEntry e)
{
    public string When => Format.Time(e.Ts);
    public string Action => e.Action;
    public string Target => Format.RegistryPath(e.Target);
    public string Outcome => e.Outcome;
    public string OutcomeText => Format.Enum("Outcome", e.Outcome);
    public string Scope => string.Join(Loc.Get("Common_ListSeparator"), new[]
    {
        e.SessionId is { } s ? Loc.Format("Scope_Install", s) : "",
        e.RunId is { } r ? Loc.Format("Scope_Run", r) : "",
        e.Stage is { } st ? Loc.Format("Scope_Stage", st) : "",
    }.Where(x => x.Length > 0));
    public string Detail => Format.Compact(e.Detail, 300);
    public string Hash => e.RowHash;
    public string Automation => Loc.Format("Activity_RowAutomation", When, Action, Target, OutcomeText);
    /// <summary>The list item's UI Automation name (a ListView item without one is announced by its ToString()).</summary>
    public override string ToString() => Automation;
}

public sealed partial class ActivityViewModel : PageViewModel
{
    public const int PageSize = 100;
    public ObservableCollection<AuditRow> Items { get; } = [];

    [ObservableProperty] public partial double SessionFilter { get; set; } = double.NaN;
    [ObservableProperty] public partial double RunFilter { get; set; } = double.NaN;
    [ObservableProperty] public partial bool VerifyChain { get; set; }
    [ObservableProperty] public partial string ChainText { get; set; } = "";
    [ObservableProperty] public partial bool ChainKnown { get; set; }
    [ObservableProperty] public partial bool ChainValid { get; set; }
    [ObservableProperty] public partial long Total { get; set; }
    [ObservableProperty] public partial int Offset { get; set; }
    [ObservableProperty] public partial string PageText { get; set; } = "";
    [ObservableProperty] public partial bool CanPrev { get; set; }
    [ObservableProperty] public partial bool CanNext { get; set; }
    [ObservableProperty] public partial bool IsEmpty { get; set; }

    public void ApplySession(long sessionId) => SessionFilter = sessionId;

    private static long? Id(double d) => double.IsNaN(d) || d < 1 ? null : (long)d;

    [RelayCommand] private Task ReloadAsync() { Offset = 0; return LoadAsync(); }
    [RelayCommand] private Task NextAsync() { Offset += PageSize; return LoadAsync(); }
    [RelayCommand] private Task PrevAsync() { Offset = Math.Max(0, Offset - PageSize); return LoadAsync(); }

    /// <summary>Called when the page opens: non-administrators must pick an install first (the server refuses an unfiltered query).</summary>
    public Task LoadInitialAsync()
    {
        if (AppServices.Connection.IsAdmin == false && Id(SessionFilter) is null)
        {
            Items.Clear();
            Total = 0; Offset = 0; CanPrev = CanNext = false; IsEmpty = true;
            PageText = Loc.Get("Activity_EnterInstall");
            ReportError(Loc.Get("Common_ChooseInstallFirst"), Loc.Get("Activity_AdminOnly"),
                Microsoft.UI.Xaml.Controls.InfoBarSeverity.Informational);
            return Task.CompletedTask;
        }
        return LoadAsync();
    }

    [RelayCommand]
    public Task LoadAsync() => GuardAsync(async () =>
    {
        var res = await Service.CallAsync<AuditQueryResult>("audit.query",
            new AuditQueryParams(Id(SessionFilter), Id(RunFilter), VerifyChain ? true : null, Offset, PageSize),
            timeout: TimeSpan.FromMinutes(2));
        Items.Clear();
        foreach (var e in res.Items ?? []) Items.Add(new AuditRow(e));
        Total = res.Total;
        CanPrev = Offset > 0;
        CanNext = Offset + Items.Count < Total;
        IsEmpty = Items.Count == 0;
        PageText = Total == 0 ? Loc.Get("Activity_None") : Loc.Format("Common_PageRange", Offset + 1, Offset + Items.Count, Total);
        ChainKnown = VerifyChain && res.ChainValid is not null;
        ChainValid = res.ChainValid == true;
        ChainText = !VerifyChain ? "" : res.ChainValid switch
        {
            true => Loc.Get("Activity_ChainValid"),
            false => Loc.Sentences(Loc.Get("Activity_ChainBroken"),
                string.IsNullOrEmpty(res.ChainError) ? null : Loc.Format("Activity_ChainReason", Format.ServerText(res.ChainError))),
            _ => Loc.Get("Activity_ChainUnknown"),
        };
    });
}
