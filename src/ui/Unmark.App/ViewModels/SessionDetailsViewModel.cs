using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Unmark.App.Helpers;
using Unmark.Client;

namespace Unmark.App.ViewModels;

/// <summary>One display row for any artifact kind (file, registry, system, process).</summary>
public sealed class ArtifactRow
{
    public string Op { get; init; } = "";
    public string Primary { get; init; } = "";
    public string Secondary { get; init; } = "";
    public string Attribution { get; init; } = "";
    public string Confidence { get; init; } = "";
    public string Flags { get; init; } = "";
    public string ExcludedReason { get; init; } = "";
    public bool IsExcluded { get; init; }
    public bool IsLowConfidence => Confidence == "low";
    /// <summary>Excluded and low-confidence rows are dimmed.</summary>
    public double RowOpacity => IsExcluded ? 0.55 : IsLowConfidence ? 0.8 : 1.0;
    public string OpText => Format.Enum("Op", Op);
    public string ConfidenceText => Format.Enum("Confidence", Confidence);
    public string Automation =>
        $"{OpText} {Primary}. {Attribution}. "
        + (string.IsNullOrEmpty(Confidence) ? "" : Loc.Format("Artifact_ConfidenceAutomation", ConfidenceText) + " ")
        + (IsExcluded ? Loc.Format("Artifact_ExcludedAutomation", ExcludedReason) : "");
    /// <summary>The list item's UI Automation name (a ListView item without one is announced by its ToString()).</summary>
    public override string ToString() => Automation;

    private static string Flag(Provenance? p, params string?[] extra)
    {
        var parts = extra.Where(x => !string.IsNullOrEmpty(x)).ToList();
        if (p?.Pid is { } pid) parts.Add(Loc.Format("Artifact_Pid", pid));
        return string.Join(Loc.Get("Common_ListSeparator"), parts);
    }

    public static ArtifactRow From(FileArtifact f)
    {
        var secondary = new List<string>();
        if (f.IsDirectory) secondary.Add(Loc.Get("Artifact_Directory"));
        if (f.Size is { } sz && !f.IsDirectory) secondary.Add(Format.Bytes(sz));
        if (!string.IsNullOrEmpty(f.Sha256)) secondary.Add("sha256 " + f.Sha256[..12] + "...");
        if (f.ReparseTarget is not null) secondary.Add("-> " + f.ReparseTarget);
        if (f.RenamedFrom is not null) secondary.Add(Loc.Format("Artifact_RenamedFrom", f.RenamedFrom));
        return new ArtifactRow
        {
            Op = f.Op,
            Primary = f.Stream is null ? f.Path : $"{f.Path}:{f.Stream}",
            Secondary = string.Join("  |  ", secondary),
            Attribution = Format.Enum("Attribution", f.Provenance?.Attribution),
            Confidence = f.Provenance?.Confidence ?? "",
            IsExcluded = f.Provenance?.Excluded ?? false,
            ExcludedReason = Format.ServerText(f.Provenance?.ExclusionReason),
            Flags = Flag(f.Provenance,
                f.IsReparsePoint ? Loc.Get("Artifact_ReparsePoint") : null,
                f.Quarantined ? Loc.Get("Artifact_Quarantined") : null,
                f.RenamedOriginModified ? Loc.Get("Artifact_OriginModified") : null),
        };
    }

    public static ArtifactRow From(RegistryArtifact r)
    {
        var secondary = new List<string>();
        if (r.Before is not null) secondary.Add(Loc.Format("Artifact_RegBefore", r.Before.Type, Trunc(r.Before.Display)));
        if (r.After is not null) secondary.Add(Loc.Format("Artifact_RegAfter", r.After.Type, Trunc(r.After.Display)));
        secondary.Add(Loc.Format("Artifact_RegView", r.View));
        return new ArtifactRow
        {
            Op = r.Op,
            Primary = r.Kind == "value" && r.ValueName is not null
                ? $"{Format.RegistryPath(r.Path)}  [{(r.ValueName.Length == 0 ? Loc.Get("Artifact_RegDefaultValue") : r.ValueName)}]"
                : Format.RegistryPath(r.Path),
            Secondary = string.Join("  |  ", secondary),
            Attribution = Format.Enum("Attribution", r.Provenance?.Attribution),
            Confidence = r.Provenance?.Confidence ?? "",
            IsExcluded = r.Provenance?.Excluded ?? false,
            ExcludedReason = Format.ServerText(r.Provenance?.ExclusionReason),
            Flags = Flag(r.Provenance, Format.Enum("RegKind", r.Kind)),
        };
    }

    public static ArtifactRow From(SystemArtifact s) => new()
    {
        Op = s.Op,
        Primary = $"{Format.Enum("SystemType", s.Type)}: {s.Identifier}",
        Secondary = Format.Compact(s.After ?? s.Before, 200),
        Attribution = Format.Enum("Attribution", s.Provenance?.Attribution),
        Confidence = s.Provenance?.Confidence ?? "",
        IsExcluded = s.Provenance?.Excluded ?? false,
        ExcludedReason = Format.ServerText(s.Provenance?.ExclusionReason),
        Flags = Flag(s.Provenance),
    };

    public static ArtifactRow From(ProcessInfo p) => new()
    {
        Op = p.IsRoot ? "root" : "process",
        Primary = p.ParentPid is { } pp ? Loc.Format("Artifact_ProcessWithParent", p.ImagePath, p.Pid, pp) : Loc.Format("Artifact_Process", p.ImagePath, p.Pid),
        Secondary = string.Join("  |  ", new[]
        {
            p.CommandLine, Loc.Format("Artifact_ProcessStarted", Format.Time(p.StartedAt)),
            p.EndedAt is null ? "" : Loc.Format("Artifact_ProcessEnded", Format.Time(p.EndedAt)),
            p.ExitCode is { } c ? Loc.Format("Artifact_ProcessExitCode", c) : "",
        }.Where(x => !string.IsNullOrEmpty(x))),
        Flags = string.Join(Loc.Get("Common_ListSeparator"),
            new[] { p.IsRoot ? Format.Enum("Op", "root") : null, p.IsBroker ? Format.Enum("Op", "broker") : null }.Where(x => x is not null)),
    };

    private static string Trunc(string s) => s.Length <= 80 ? s : s[..80] + "...";
}

/// <summary>One artifact tab (Files / Registry / System / Processes) with its own paging.</summary>
public sealed partial class ArtifactTab(string category, string header, Func<ArtifactTab, int, Task> loader) : ObservableObject
{
    public const int PageSize = 100;
    public string Category { get; } = category;
    public string Header { get; } = header;
    public ObservableCollection<ArtifactRow> Rows { get; } = [];
    public bool Loaded { get; set; }

    [ObservableProperty] public partial long Total { get; set; }
    [ObservableProperty] public partial int Offset { get; set; }
    [ObservableProperty] public partial string PageText { get; set; } = "";
    [ObservableProperty] public partial bool CanPrev { get; set; }
    [ObservableProperty] public partial bool CanNext { get; set; }
    [ObservableProperty] public partial bool IsEmpty { get; set; }

    public void Apply(int offset, long total)
    {
        Offset = offset;
        Total = total;
        CanPrev = offset > 0;
        CanNext = offset + Rows.Count < total;
        IsEmpty = Rows.Count == 0;
        PageText = total == 0 ? Loc.Get("Artifact_NothingRecorded") : Loc.Format("Common_PageRange", offset + 1, offset + Rows.Count, total);
        Loaded = true;
    }

    [RelayCommand] private Task NextAsync() => loader(this, Offset + PageSize);
    [RelayCommand] private Task PrevAsync() => loader(this, Math.Max(0, Offset - PageSize));
    public Task ReloadAsync() => loader(this, 0);
}

public sealed partial class SessionDetailsViewModel : PageViewModel
{
    public long SessionId { get; private set; }
    public ArtifactTab Files { get; }
    public ArtifactTab Registry { get; }
    public ArtifactTab System { get; }
    public ArtifactTab Processes { get; }

    public SessionDetailsViewModel()
    {
        Files = new(ArtifactCategories.File, Loc.Get("Details_TabFiles"), LoadTabAsync);
        Registry = new(ArtifactCategories.Registry, Loc.Get("Details_TabRegistry"), LoadTabAsync);
        System = new(ArtifactCategories.System, Loc.Get("Details_TabSystem"), LoadTabAsync);
        Processes = new(ArtifactCategories.Process, Loc.Get("Details_TabProcesses"), LoadTabAsync);
    }

    [ObservableProperty] public partial string Title { get; set; } = Loc.Get("Details_DefaultTitle");
    [ObservableProperty] public partial string Publisher { get; set; } = "";
    [ObservableProperty] public partial string Version { get; set; } = "";
    [ObservableProperty] public partial string InstallLocation { get; set; } = "";
    public string StateLabel { get; } = Loc.Get("Details_StateLabel");
    [ObservableProperty] public partial string StateText { get; set; } = "";
    [ObservableProperty] public partial string TimesText { get; set; } = "";
    [ObservableProperty] public partial string StatsText { get; set; } = "";
    [ObservableProperty] public partial string InstallerText { get; set; } = "";
    [ObservableProperty] public partial string WarningText { get; set; } = "";
    [ObservableProperty] public partial bool IncludeExcluded { get; set; }
    [ObservableProperty] public partial bool CanUninstall { get; set; }
    [ObservableProperty] public partial int SelectedTab { get; set; }

    partial void OnIncludeExcludedChanged(bool value)
    {
        foreach (var t in new[] { Files, Registry, System }) t.Loaded = false;
        _ = EnsureTabAsync();
    }

    partial void OnSelectedTabChanged(int value) => _ = EnsureTabAsync();

    private ArtifactTab CurrentTab => SelectedTab switch { 1 => Registry, 2 => System, 3 => Processes, _ => Files };

    public Task EnsureTabAsync() => SessionId == 0 || CurrentTab.Loaded ? Task.CompletedTask : CurrentTab.ReloadAsync();

    public Task OpenAsync(long sessionId)
    {
        SessionId = sessionId;
        foreach (var t in new[] { Files, Registry, System, Processes }) { t.Rows.Clear(); t.Loaded = false; t.Apply(0, 0); t.Loaded = false; }
        return LoadAsync();
    }

    [RelayCommand]
    public Task LoadAsync() => GuardAsync(async () =>
    {
        var d = await Service.CallAsync<SessionDetail>("sessions.get", new SessionIdParams(SessionId));
        Title = string.IsNullOrWhiteSpace(d.DisplayName) ? Loc.Format("Installs_SessionFallback", d.SessionId) : d.DisplayName;
        Publisher = d.Publisher ?? "";
        Version = d.ProductVersion ?? "";
        InstallLocation = d.InstallLocation ?? "";
        StateText = Format.Enum("State", d.State);
        TimesText = d.EndedAt is null ? Loc.Format("Details_Started", Format.Time(d.StartedAt))
            : Loc.Format("Details_StartedFinished", Format.Time(d.StartedAt), Format.Time(d.EndedAt));
        var c = d.Counts;
        StatsText = c is null ? "" :
            Loc.Format("Details_Stats", c.Files, c.Directories, c.RegistryKeys, c.RegistryValues, c.System, c.Processes, c.Excluded);
        InstallerText = string.Join("  |  ", new[] { d.InstallerPath, d.MsiProductCode, d.UninstallString }.Where(x => !string.IsNullOrEmpty(x)));
        WarningText = string.Join(" ", new[]
        {
            d.EtwEventsLost > 0 || d.EtwBuffersLost > 0
                ? Loc.Format("Details_EtwLost", d.EtwEventsLost, d.EtwBuffersLost) : "",
            Format.ServerText(d.ErrorMessage),
        }.Where(x => x.Length > 0));
        CanUninstall = d.State is SessionStates.Completed or SessionStates.PartiallyUninstalled;
        Processes.Rows.Clear();
        foreach (var p in d.Processes ?? []) Processes.Rows.Add(ArtifactRow.From(p));
        Processes.Apply(0, Processes.Rows.Count);
        await EnsureTabAsync();
    });

    private async Task LoadTabAsync(ArtifactTab tab, int offset)
    {
        if (tab == Processes) return; // delivered with the session detail
        await GuardAsync(async () =>
        {
            var p = new SessionsArtifactsParams(SessionId, tab.Category, IncludeExcluded, offset, ArtifactTab.PageSize);
            tab.Rows.Clear();
            long total;
            switch (tab.Category)
            {
                case ArtifactCategories.File:
                    var f = await Service.CallAsync<PagedResult<FileArtifact>>("sessions.artifacts", p);
                    foreach (var x in f.Items ?? []) tab.Rows.Add(ArtifactRow.From(x));
                    total = f.Total; break;
                case ArtifactCategories.Registry:
                    var r = await Service.CallAsync<PagedResult<RegistryArtifact>>("sessions.artifacts", p);
                    foreach (var x in r.Items ?? []) tab.Rows.Add(ArtifactRow.From(x));
                    total = r.Total; break;
                default:
                    var s = await Service.CallAsync<PagedResult<SystemArtifact>>("sessions.artifacts", p);
                    foreach (var x in s.Items ?? []) tab.Rows.Add(ArtifactRow.From(x));
                    total = s.Total; break;
            }
            tab.Apply(offset, total);
        });
    }
}
