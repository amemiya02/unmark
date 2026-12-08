using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Unmark.App.Helpers;
using Unmark.App.Services;
using Unmark.Client;

namespace Unmark.App.ViewModels;

public sealed partial class QuarantineRow(QuarantineEntry e) : ObservableObject
{
    public QuarantineEntry Entry { get; } = e;
    [ObservableProperty] public partial bool IsSelected { get; set; }
    public long EntryId => Entry.EntryId;
    public string Identifier => Format.RegistryPath(Entry.OriginalIdentifier);
    public string KindText => Format.Enum("QKind", Entry.Kind);
    public string StateText => Format.Enum("QState", Entry.State);
    public string SizeText => Format.Bytes(Entry.SizeBytes);
    public string Created => Format.Time(Entry.CreatedAt);
    public string Expires => Format.Time(Entry.ExpiresAt);
    public bool IsExpired => Entry.State == "stored" && Entry.ExpiresAt != default && Entry.ExpiresAt < DateTimeOffset.UtcNow;
    public string Origin => string.Join(Loc.Get("Common_ListSeparator"), new[]
    {
        Entry.SessionId is { } s ? Loc.Format("Scope_Install", s) : "",
        Entry.RunId is { } r ? Loc.Format("Scope_Run", r) : "",
    }.Where(x => x.Length > 0));
    public string Automation => Loc.Format("Quarantine_RowAutomation", Identifier, KindText, StateText, SizeText, Expires);
    /// <summary>The list item's UI Automation name (a ListView item without one is announced by its ToString()).</summary>
    public override string ToString() => Automation;
}

public sealed partial class QuarantineViewModel : PageViewModel
{
    public const int PageSize = 100;
    private static readonly string?[] StateValues = [null, "stored", "restored", "purged", "corrupt"];
    public static string[] StateFilters { get; } = StateValues.Select(v => v is null ? Loc.Get("Quarantine_AnyState") : Format.Enum("QState", v)).ToArray();

    public ObservableCollection<QuarantineRow> Items { get; } = [];

    [ObservableProperty] public partial int StateIndex { get; set; } = 1;
    [ObservableProperty] public partial double SessionFilter { get; set; } = double.NaN;
    [ObservableProperty] public partial double RunFilter { get; set; } = double.NaN;
    [ObservableProperty] public partial bool OverwriteExisting { get; set; }
    [ObservableProperty] public partial long Total { get; set; }
    [ObservableProperty] public partial string TotalBytesText { get; set; } = "";
    [ObservableProperty] public partial int Offset { get; set; }
    [ObservableProperty] public partial string PageText { get; set; } = "";
    [ObservableProperty] public partial bool CanPrev { get; set; }
    [ObservableProperty] public partial bool CanNext { get; set; }
    [ObservableProperty] public partial bool IsEmpty { get; set; }
    [ObservableProperty] public partial string ResultText { get; set; } = "";
    [ObservableProperty] public partial bool HasResult { get; set; }
    [ObservableProperty] public partial int SelectedCount { get; set; }

    public void ApplyRunFilter(long runId)
    {
        RunFilter = runId;
        StateIndex = 0;
    }

    private static long? Id(double d) => double.IsNaN(d) || d < 1 ? null : (long)d;

    [RelayCommand]
    private Task ReloadAsync() { Offset = 0; return LoadAsync(); }
    [RelayCommand]
    private Task NextAsync() { Offset += PageSize; return LoadAsync(); }
    [RelayCommand]
    private Task PrevAsync() { Offset = Math.Max(0, Offset - PageSize); return LoadAsync(); }

    /// <summary>Called when the page opens: non-administrators must pick an install first (the server refuses an unfiltered listing).</summary>
    public Task LoadInitialAsync()
    {
        if (AppServices.Connection.IsAdmin == false && Id(SessionFilter) is null)
        {
            Items.Clear();
            Total = 0; Offset = 0; SelectedCount = 0; CanPrev = CanNext = false; IsEmpty = true;
            PageText = Loc.Get("Quarantine_EnterInstall");
            ReportError(Loc.Get("Common_ChooseInstallFirst"), Loc.Get("Quarantine_AdminOnly"),
                Microsoft.UI.Xaml.Controls.InfoBarSeverity.Informational);
            return Task.CompletedTask;
        }
        return LoadAsync();
    }

    [RelayCommand]
    public Task LoadAsync() => GuardAsync(async () =>
    {
        var list = await Service.CallAsync<QuarantineList>("quarantine.list",
            new QuarantineListParams(Id(SessionFilter), Id(RunFilter), StateValues[Math.Clamp(StateIndex, 0, 4)], Offset, PageSize));
        Items.Clear();
        foreach (var e in list.Items ?? [])
        {
            var row = new QuarantineRow(e);
            row.PropertyChanged += (_, _) => SelectedCount = Items.Count(i => i.IsSelected);
            Items.Add(row);
        }
        SelectedCount = 0;
        Total = list.Total;
        TotalBytesText = Loc.Format("Quarantine_TotalBytes", Format.Bytes(list.TotalBytes));
        CanPrev = Offset > 0;
        CanNext = Offset + Items.Count < Total;
        IsEmpty = Items.Count == 0;
        PageText = Total == 0 ? Loc.Get("Quarantine_Empty") : Loc.Format("Common_PageRange", Offset + 1, Offset + Items.Count, Total);
    });

    [RelayCommand]
    private async Task RestoreSelectedAsync()
    {
        var ids = Items.Where(i => i.IsSelected).Select(i => i.EntryId).ToList();
        if (ids.Count == 0) return;
        var msg = Loc.Sentences(Loc.Plural("Quarantine_RestoreConfirm", ids.Count),
            Loc.Get(OverwriteExisting ? "Quarantine_RestoreOverwrite" : "Quarantine_RestoreSkipOccupied"));
        if (!await AppServices.Dialogs.ConfirmAsync(Loc.Get("Quarantine_RestoreTitle"), msg, Loc.Get("Quarantine_RestorePrimary"), OverwriteExisting)) return;
        await RestoreAsync(new QuarantineRestoreParams(EntryIds: ids, OverwriteExisting: OverwriteExisting));
    }

    [RelayCommand]
    private async Task RestoreRunAsync()
    {
        var run = Id(RunFilter);
        if (run is null)
        {
            ReportError(Loc.Get("Quarantine_ChooseRun"), Loc.Get("Quarantine_ChooseRunMessage"),
                Microsoft.UI.Xaml.Controls.InfoBarSeverity.Informational);
            return;
        }
        if (!await AppServices.Dialogs.ConfirmAsync(Loc.Get("Quarantine_RestoreRunTitle"),
                Loc.Format("Quarantine_RestoreRunMessage", run), Loc.Get("Quarantine_RestoreRunPrimary"), true)) return;
        await RestoreAsync(new QuarantineRestoreParams(RunId: run, OverwriteExisting: OverwriteExisting));
    }

    private Task RestoreAsync(QuarantineRestoreParams p) => GuardAsync(async () =>
    {
        var res = await Service.CallAsync<RestoreResult>("quarantine.restore", p, timeout: TimeSpan.FromMinutes(10));
        var r = res.Results ?? [];
        var failed = r.Where(x => x.Outcome == "failure").ToList();
        ResultText = Loc.Format("Quarantine_RestoreResult", r.Count(x => x.Outcome == "success"), failed.Count, r.Count(x => x.Outcome == "skipped"))
            + string.Concat(failed.Take(5).Select(f => "\n" + Loc.Format("Quarantine_RestoreFailedEntry", f.EntryId, Format.ServerText(f.Message))));
        HasResult = true;
        await LoadAsync();
    }, clearError: true);

    [RelayCommand]
    private async Task PurgeExpiredAsync()
    {
        if (!await AppServices.Dialogs.ConfirmAsync(Loc.Get("Quarantine_PurgeTitle"),
                Loc.Get("Quarantine_PurgeMessage"), Loc.Get("Quarantine_PurgePrimary"), true)) return;
        await GuardAsync(async () =>
        {
            var res = await Service.CallAsync<PurgeResult>("quarantine.purge", new QuarantinePurgeParams(ExpiredOnly: true));
            ResultText = Loc.Plural("Quarantine_PurgeResult", res.Purged, Format.Bytes(res.BytesFreed));
            HasResult = true;
            await LoadAsync();
        });
    }
}
