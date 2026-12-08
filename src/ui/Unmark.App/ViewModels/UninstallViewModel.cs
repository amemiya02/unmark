using System.Collections.ObjectModel;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml.Controls;
using Unmark.App.Helpers;
using Unmark.App.Services;
using Unmark.Client;

namespace Unmark.App.ViewModels;

public enum WizardStep { Pick, Review, Running, Summary, Leftovers, Done }

public sealed partial class PlanItemVm : ObservableObject
{
    public PlanItem Item { get; }
    public PlanItemVm(PlanItem item)
    {
        Item = item;
        IsSelected = PlanSelection.InitiallySelected(item); // confirmation items and "skip" items start unchecked
    }

    [ObservableProperty] public partial bool IsSelected { get; set; }

    public long ItemId => Item.ItemId;
    public bool RequiresConfirmation => Item.RequiresConfirmation;
    public string ActionText => Format.Enum("Action", Item.Action);
    public string Target => Format.RegistryPath(Item.Target);
    public string Reason => Format.ServerText(Item.Reason);
    public string FlagsText => Item.Flags is { Count: > 0 } f ? string.Join(Loc.Get("Common_ListSeparator"), f.Select(x => Format.Enum("Flag", x))) : "";
    public string ConfidenceText => Format.Enum("Confidence", Item.Confidence);
    public string Confidence => Item.Confidence ?? "";
    public string QuarantineText => Item.Quarantine ? Loc.Get("Plan_Restorable") : "";
    public string ConfirmText => Item.RequiresConfirmation ? Loc.Get("Plan_NeedsConfirmation") : "";
    /// <summary>"skip" items are informational: the server never acts on them, so they cannot be ticked.</summary>
    public bool IsReadOnly => PlanSelection.IsSkip(Item);
    public bool CanToggle => !IsReadOnly;
    public string SkipText => IsReadOnly ? Loc.Get("Plan_Informational") : "";
    public string Automation =>
        $"{ActionText} {Target}. "
        + (IsReadOnly ? Loc.Get("Plan_InformationalAutomation") + " " : "")
        + (Item.RequiresConfirmation ? Loc.Get("Plan_NeedsConfirmationAutomation") + " " : "")
        + FlagsText;
    /// <summary>The list item's UI Automation name (a ListView item without one is announced by its ToString()).</summary>
    public override string ToString() => Automation;
}

/// <summary>An install in the uninstall picker.</summary>
public sealed class CandidateRow(SessionSummary s)
{
    public SessionSummary Summary => s;
    public long SessionId => s.SessionId;
    public string DisplayName => string.IsNullOrWhiteSpace(s.DisplayName) ? Loc.Format("Uninstall_InstallFallback", s.SessionId) : s.DisplayName;
    public string Publisher => s.Publisher ?? "";
    public string Automation => string.IsNullOrWhiteSpace(s.Publisher) ? DisplayName : Loc.Format("Uninstall_CandidateAutomation", DisplayName, s.Publisher);
    /// <summary>The list item's UI Automation name (a ListView item without one is announced by its ToString()).</summary>
    public override string ToString() => Automation;
}

public sealed class PlanStageGroup(int stage, IEnumerable<PlanItemVm> items) : ObservableCollection<PlanItemVm>(items)
{
    public int Stage { get; } = stage;
    public string Title => Stage is >= 1 and <= 5 ? Loc.Get($"Plan_Stage{Stage}") : Loc.Format("Plan_StageN", Stage);
    public string CountText => Loc.Plural("Plan_ItemCount", Count);
}

public sealed partial class ResultRow(ItemResult r, string target) : ObservableObject
{
    public string Outcome => r.Outcome;
    public string OutcomeText => Format.Enum("Outcome", r.Outcome);
    public string Target => target;
    public string Message => Format.ServerText(r.Message);
    public string Automation => $"{OutcomeText}: {Target}.{(Message.Length == 0 ? "" : " " + Message)}";
    public override string ToString() => Automation;
}

public sealed partial class LeftoverVm(LeftoverFinding f) : ObservableObject
{
    public LeftoverFinding Finding { get; } = f;
    [ObservableProperty] public partial bool IsSelected { get; set; } // never selected by default
    public long FindingId => Finding.FindingId;
    public string Path => Format.RegistryPath(Finding.Path);
    public string Confidence => Finding.Confidence;
    public string ConfidenceText => Loc.Format("Leftover_Confidence", Format.Enum("Confidence", Finding.Confidence), Finding.Score);
    public string Kind => Format.Enum("LeftoverKind", Finding.Kind);
    public string Signals => Finding.Signals is { Count: > 0 } s ? string.Join(Loc.Get("Common_ListSeparator"), s.Select(SignalText)) : "";
    public string Detail => string.Join("  |  ", new[] { Kind, Format.Bytes(Finding.SizeBytes), Finding.LastWrite is null ? "" : Loc.Format("Leftover_LastWritten", Format.Time(Finding.LastWrite)) }
        .Where(x => x.Length > 0));
    public string Automation => Loc.Format("Leftover_Automation", Path, ConfidenceText);
    public override string ToString() => Automation;

    /// <summary>The leftover scanner's signals are fixed English phrases; known ones are shown translated.</summary>
    private static readonly Dictionary<string, string> KnownSignals = new(StringComparer.OrdinalIgnoreCase)
    {
        ["contains the product code or a registered CLSID"] = "Signal_ProductCode",
        ["name matches the product"] = "Signal_NameMatchesProduct",
        ["name contains a product word"] = "Signal_NameContainsProductWord",
        ["name matches the publisher"] = "Signal_NameMatchesPublisher",
        ["inside the publisher's folder"] = "Signal_InsidePublisherFolder",
        ["modified after the install"] = "Signal_ModifiedAfterInstall",
        ["last modified before the install"] = "Signal_ModifiedBeforeInstall",
    };

    private static string SignalText(string signal) =>
        KnownSignals.TryGetValue(signal, out var key) ? Loc.Get(key) : Format.Title(signal);
}

public sealed partial class UninstallViewModel : PageViewModel
{
    private readonly DispatcherQueue _dispatcher = DispatcherQueue.GetForCurrentThread();
    private DispatcherQueueTimer? _poll;
    private UninstallPlan? _plan;
    private readonly HashSet<long> _handledPrompts = [];
    private bool _finalizing;
    private long _plannedRunId; // a planned (not yet executed) run that must be cancelled if the user abandons it
    private string _leftoversError = "";
    private CancellationTokenSource? _promptCts;
    private long _openPromptId;
    private long _promptShownAt;

    public ObservableCollection<CandidateRow> Candidates { get; } = [];
    public ObservableCollection<PlanStageGroup> Groups { get; } = [];
    public ObservableCollection<ResultRow> Results { get; } = [];
    public ObservableCollection<LeftoverVm> Leftovers { get; } = [];
    public ObservableCollection<ResultRow> LeftoverResults { get; } = [];

    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsPick), nameof(IsReview), nameof(IsRunning), nameof(IsSummary), nameof(IsLeftovers), nameof(IsDone), nameof(StepIndex))]
    public partial WizardStep Step { get; set; }

    [ObservableProperty] public partial CandidateRow? SelectedSession { get; set; }
    [ObservableProperty] public partial long SessionId { get; set; }
    [ObservableProperty] public partial string SessionTitle { get; set; } = "";
    [ObservableProperty] public partial bool RunOfficialUninstaller { get; set; } = true;
    [ObservableProperty] public partial bool PreferQuiet { get; set; } = true;
    [ObservableProperty] public partial bool IncludeLeftoverScan { get; set; } = true;
    [ObservableProperty] public partial string ReviewSummary { get; set; } = "";
    [ObservableProperty] public partial long RunId { get; set; }
    [ObservableProperty] public partial string RunState { get; set; } = "";
    [ObservableProperty] public partial string ProgressText { get; set; } = "";
    [ObservableProperty] public partial double ProgressValue { get; set; }
    [ObservableProperty] public partial double ProgressMax { get; set; } = 1;
    [ObservableProperty] public partial bool ProgressIndeterminate { get; set; } = true;
    [ObservableProperty] public partial bool RebootRequired { get; set; }
    [ObservableProperty] public partial string SummaryText { get; set; } = "";
    [ObservableProperty] public partial string LeftoverNote { get; set; } = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(LeftoverSelectedText))] public partial int LeftoverSelectedCount { get; set; }
    [ObservableProperty] public partial string RunErrorText { get; set; } = "";
    [ObservableProperty] public partial bool HasRunError { get; set; }
    [ObservableProperty] public partial string DoneText { get; set; } = "";

    public string LeftoverSelectedText => Loc.Format("Leftover_SelectedCount", LeftoverSelectedCount);

    public bool IsPick => Step == WizardStep.Pick;
    public bool IsReview => Step == WizardStep.Review;
    public bool IsRunning => Step == WizardStep.Running;
    public bool IsSummary => Step == WizardStep.Summary;
    public bool IsLeftovers => Step == WizardStep.Leftovers;
    public bool IsDone => Step == WizardStep.Done;
    public int StepIndex => (int)Step;
    public bool CanLeaveSafely => Step != WizardStep.Running;

    public UninstallViewModel()
    {
        Service.ServerEventReceived += OnServerEvent;
    }

    public bool IsActiveRun => Step == WizardStep.Running;

    /// <summary>Called on navigation. Keeps an in-flight run; otherwise restarts for the requested session.</summary>
    public async Task EnterAsync(long? sessionId)
    {
        if (IsActiveRun) return;
        if (sessionId is { } id && id != 0)
        {
            if (Step == WizardStep.Pick || SessionId != id)
            {
                Restart();
                SessionId = id;
                if (await TryAdoptActiveRunAsync(id)) return; // an uninstall of this install is already running
                await PlanAsync();
            }
            return;
        }
        if (Step == WizardStep.Pick)
        {
            if (await TryAdoptActiveRunAsync(null)) return; // e.g. the app was restarted mid-run
            await LoadCandidatesAsync();
        }
    }

    /// <summary>If the service is already running an uninstall (for <paramref name="sessionId"/>, or any), show its progress and prompt.</summary>
    private async Task<bool> TryAdoptActiveRunAsync(long? sessionId)
    {
        try
        {
            var status = await Service.CallAsync<SystemStatus>("system.status", new EmptyParams());
            foreach (var runId in status.ActiveRuns ?? [])
            {
                RunStatus rs;
                try { rs = await Service.CallAsync<RunStatus>("uninstall.status", new RunIdParams(runId)); }
                catch (RpcException) { continue; } // not ours to look at
                if (Client.RunStates.IsTerminal(rs.State) || rs.State == Client.RunStates.Planned) continue;
                if (sessionId is { } sid && rs.SessionId != sid) continue;

                RunId = runId;
                SessionId = rs.SessionId;
                SessionTitle = await SessionTitleAsync(rs.SessionId, status.ActiveSessions?.FirstOrDefault(c => c.SessionId == rs.SessionId)?.DisplayName);
                _plan = null; _plannedRunId = 0; _finalizing = false; _handledPrompts.Clear();
                RunState = Format.Enum("RunState", rs.State);
                ProgressText = Loc.Get("Uninstall_Resuming");
                ProgressIndeterminate = true;
                Step = WizardStep.Running;
                StartPolling();
                await RefreshStatusAsync(); // progress and any pending prompt
                return true;
            }
        }
        catch (Exception) { /* service offline: the normal flow still works once it is back */ }
        return false;
    }

    private async Task CancelPlannedAsync(long runId)
    {
        try { await Service.CallAsync<EmptyResult>("uninstall.cancel", new RunIdParams(runId)); }
        catch (Exception ex) { AppLog.Error($"Could not cancel abandoned planned run {runId}", ex); }
    }

    [RelayCommand]
    public void Restart()
    {
        _poll?.Stop();
        Step = WizardStep.Pick;
        Groups.Clear(); Results.Clear(); Leftovers.Clear(); LeftoverResults.Clear();
        if (_plannedRunId != 0)
        {
            var abandoned = _plannedRunId; // leaving the review of a planned run: do not leave it dangling in the service
            _plannedRunId = 0;
            _ = CancelPlannedAsync(abandoned);
        }
        _plan = null; RunId = 0; SessionId = 0; SelectedSession = null; _handledPrompts.Clear();
        SummaryText = LeftoverNote = DoneText = ProgressText = RunErrorText = _leftoversError = ""; RebootRequired = false; _finalizing = false;
        HasRunError = false;
        ClearError();
    }

    [RelayCommand]
    public Task LoadCandidatesAsync() => GuardAsync(async () =>
    {
        Candidates.Clear();
        foreach (var state in new[] { SessionStates.Completed, SessionStates.PartiallyUninstalled })
        {
            var page = await Service.CallAsync<PagedResult<SessionSummary>>("sessions.list", new SessionsListParams(state, Limit: 200));
            foreach (var s in page.Items ?? []) Candidates.Add(new CandidateRow(s));
        }
    });

    [RelayCommand]
    private async Task PlanSelectedAsync()
    {
        if (SelectedSession is null) return;
        SessionId = SelectedSession.SessionId;
        if (await TryAdoptActiveRunAsync(SessionId)) return;
        await PlanAsync();
    }

    [RelayCommand]
    public Task PlanAsync() => GuardAsync(async () =>
    {
        var plan = await Service.CallAsync<UninstallPlan>("uninstall.plan", new UninstallPlanParams(SessionId,
            new PlanOptions(RunOfficialUninstaller, PreferQuiet, IncludeLeftoverScan: IncludeLeftoverScan)),
            timeout: TimeSpan.FromMinutes(5));
        if (_plannedRunId != 0 && _plannedRunId != plan.RunId) _ = CancelPlannedAsync(_plannedRunId); // re-planned: drop the old plan
        _plan = plan;
        RunId = plan.RunId;
        _plannedRunId = plan.RunId;
        SessionTitle = await SessionTitleAsync(SessionId);
        Groups.Clear();
        foreach (var g in (plan.Items ?? []).GroupBy(i => i.Stage).OrderBy(g => g.Key))
        {
            var group = new PlanStageGroup(g.Key, g.Select(i => new PlanItemVm(i)));
            foreach (var vm in group) vm.PropertyChanged += (_, _) => UpdateReviewSummary();
            Groups.Add(group);
        }
        UpdateReviewSummary();
        Step = WizardStep.Review;
    });

    /// <summary>
    /// The install's display name: <paramref name="known"/>, else the picker's entry, else asked from the service (the page was
    /// opened for a session id, e.g. from Session details); "Install #n" only when no name can be found.
    /// </summary>
    private async Task<string> SessionTitleAsync(long sessionId, string? known = null)
    {
        var name = !string.IsNullOrWhiteSpace(known) ? known : Candidates.FirstOrDefault(c => c.SessionId == sessionId)?.Summary.DisplayName;
        if (string.IsNullOrWhiteSpace(name))
        {
            try { name = (await Service.CallAsync<SessionDetail>("sessions.get", new SessionIdParams(sessionId))).DisplayName; }
            catch (Exception ex) when (ex is not OperationCanceledException) { AppLog.Error($"Could not read the name of install {sessionId}", ex); }
        }
        return string.IsNullOrWhiteSpace(name) ? Loc.Format("Uninstall_InstallFallback", sessionId) : name;
    }

    private IEnumerable<PlanItemVm> AllItems => Groups.SelectMany(g => g);

    private void UpdateReviewSummary()
    {
        var all = AllItems.Where(i => !i.IsReadOnly).ToList(); // "skip" items are informational and never processed
        var sel = all.Count(i => i.IsSelected);
        var needConfirm = all.Count(i => i.RequiresConfirmation);
        var skipped = AllItems.Count(i => i.IsReadOnly);
        ReviewSummary = Loc.Sentences(Loc.Format("Plan_Summary", sel, all.Count), Loc.Plural("Plan_SummaryConfirm", needConfirm),
            skipped > 0 ? Loc.Plural("Plan_SummaryInformational", skipped) : null,
            _plan?.Summary is { EstimatedQuarantineBytes: > 0 } s ? Loc.Format("Plan_SummaryQuarantine", Format.Bytes(s.EstimatedQuarantineBytes)) : null);
    }

    [RelayCommand]
    private async Task ExecuteAsync()
    {
        if (_plan is null) return;
        var sel = PlanSelection.Compute(AllItems.Select(i => (i.Item, i.IsSelected)));
        var confirmed = sel.Confirmed.ToList();
        var declined = sel.Declined.ToList();
        var text = new System.Text.StringBuilder();
        if (sel.NonRestorable.Count == 0)
        {
            text.Append(Loc.Sentences(Loc.Plural("Execute_ItemCount", sel.ToProcess.Count), Loc.Get("Execute_AllRestorable")));
        }
        else
        {
            text.Append(Loc.Sentences(Loc.Plural("Execute_ItemCount", sel.ToProcess.Count),
                Loc.Format("Execute_SomeRestorable", sel.ToProcess.Count - sel.NonRestorable.Count, sel.NonRestorable.Count)));
            foreach (var item in sel.NonRestorable.Take(6))
            {
                var display = Format.RegistryPath(item.Target);
                var target = display.Length > 90 ? display[..90] + "..." : display;
                text.Append("\n- ").Append(item.Stage == 1 ? Loc.Get("Execute_VendorUninstaller") : Format.Enum("Action", item.Action)).Append(": ").Append(target);
            }
            if (sel.NonRestorable.Count > 6) text.Append('\n').Append(Loc.Format("Common_AndMore", sel.NonRestorable.Count - 6));
        }
        var ok = await AppServices.Dialogs.ConfirmAsync(Loc.Get("Execute_Title"), text.ToString(), Loc.Get("Execute_Primary"));
        if (!ok) return;

        ClearError();
        IsBusy = true;
        try
        {
            var r = await Service.CallAsync<ExecuteResult>("uninstall.execute", new UninstallExecuteParams(
                RunId, confirmed, declined, new Client.ExecuteOptions(LockingApps: "prompt")));
            RunState = Format.Enum("RunState", r.State);
            _plannedRunId = 0; // executing: no longer an abandonable plan
            _handledPrompts.Clear();
            _finalizing = false;
            ProgressText = Loc.Get("Uninstall_Starting");
            ProgressIndeterminate = true;
            ProgressValue = 0;
            Step = WizardStep.Running;
            StartPolling();
        }
        catch (Exception ex) { ReportError(ex); }
        finally { IsBusy = false; }
    }

    [RelayCommand]
    private async Task CancelRunAsync()
    {
        if (!await AppServices.Dialogs.ConfirmAsync(Loc.Get("Uninstall_CancelTitle"), Loc.Get("Uninstall_CancelMessage"), Loc.Get("Uninstall_CancelPrimary"))) return;
        await GuardAsync(() => Service.CallAsync<EmptyResult>("uninstall.cancel", new RunIdParams(RunId)));
    }

    // ---- live progress ---------------------------------------------------------------------

    private void StartPolling()
    {
        _poll ??= _dispatcher.CreateTimer();
        _poll.Interval = TimeSpan.FromSeconds(2);
        _poll.Tick -= OnPollTick;
        _poll.Tick += OnPollTick;
        _poll.Start();
    }

    private async void OnPollTick(DispatcherQueueTimer sender, object args)
    {
        if (Step != WizardStep.Running || _finalizing) return;
        try { await RefreshStatusAsync(); }
        catch (Exception) { /* transient while the service reconnects; events/next tick will catch up */ }
    }

    private async Task RefreshStatusAsync()
    {
        var requestedAt = Stopwatch.GetTimestamp();
        var st = await Service.CallAsync<RunStatus>("uninstall.status", new RunIdParams(RunId));
        RunState = Format.Enum("RunState", st.State);
        // The prompt dialog follows the service: close it once the prompt is gone (answered elsewhere, run ended).
        // Only a status requested after the dialog opened can say so; an older answer may predate the prompt.
        if (_promptCts is not null && requestedAt > _promptShownAt && st.PendingPrompt?.PromptId != _openPromptId) DismissPrompt();
        if (st.Progress is { Total: > 0 } p)
        {
            ProgressIndeterminate = false; ProgressMax = p.Total; ProgressValue = p.Done;
            ProgressText = Loc.Format("Uninstall_ProgressStatus", st.CurrentStage, p.Done, p.Total);
        }
        if (st.PendingPrompt is { } prompt) await HandlePromptAsync(prompt);
        if (Client.RunStates.IsTerminal(st.State)) await FinishRunAsync(st);
    }

    private void OnServerEvent(object? sender, object evt)
    {
        switch (evt)
        {
            case UninstallProgress u when u.RunId == RunId && Step == WizardStep.Running:
                ProgressIndeterminate = u.Total <= 0;
                ProgressMax = Math.Max(1, u.Total); ProgressValue = u.Done;
                ProgressText = Loc.Format("Uninstall_ProgressEvent", u.Stage, string.IsNullOrEmpty(u.Message) ? Loc.Get("Uninstall_Working") : Format.ServerText(u.Message),
                    u.Done, u.Total);
                break;
            case PromptEvent p when p.RunId == RunId && Step == WizardStep.Running:
                _ = HandlePromptAsync(p.ToPrompt());
                break;
            case RunCompleted c when c.RunId == RunId && Step == WizardStep.Running:
                DismissPrompt();
                _ = CompleteFromEventAsync();
                break;
        }
    }

    private async Task CompleteFromEventAsync()
    {
        try { await RefreshStatusAsync(); }
        catch (Exception ex) { ReportError(ex); }
    }

    private async Task HandlePromptAsync(Prompt prompt)
    {
        if (!_handledPrompts.Add(prompt.PromptId)) return; // event + poll can deliver the same prompt
        var cts = new CancellationTokenSource();
        _promptCts = cts;
        _openPromptId = prompt.PromptId;
        _promptShownAt = Stopwatch.GetTimestamp();
        try
        {
            var decision = await AppServices.Dialogs.ShowLockPromptAsync(prompt, cts.Token);
            if (decision is null) return; // dismissed: the prompt is no longer pending, nothing to answer
            await Service.CallAsync<EmptyResult>("uninstall.respond", new UninstallRespondParams(RunId, prompt.PromptId, decision));
        }
        catch (Exception ex)
        {
            _handledPrompts.Remove(prompt.PromptId); // let the poll re-offer it
            ReportError(ex);
        }
        finally
        {
            if (ReferenceEquals(_promptCts, cts)) _promptCts = null;
            cts.Dispose();
        }
    }

    private void DismissPrompt()
    {
        try { _promptCts?.Cancel(); } catch (ObjectDisposedException) { }
    }

    private async Task FinishRunAsync(RunStatus st)
    {
        if (_finalizing) return;
        _finalizing = true;
        _poll?.Stop();
        DismissPrompt();
        RebootRequired = st.RebootRequired;
        var targets = (_plan?.Items ?? []).ToDictionary(i => i.ItemId, i => $"{Format.Enum("Action", i.Action)}: {Format.RegistryPath(i.Target)}");
        Results.Clear();
        foreach (var r in st.Results ?? []) Results.Add(new ResultRow(r, targets.GetValueOrDefault(r.ItemId, Loc.Format("Uninstall_ItemFallback", r.ItemId))));
        var rs = st.Results ?? [];
        SummaryText = Loc.Format("Uninstall_Summary", Format.Enum("RunState", st.State), rs.Count(r => r.Outcome == "success"),
            rs.Count(r => r.Outcome == "failure"), rs.Count(r => r.Outcome == "skipped"), rs.Count(r => r.Outcome == "scheduled_reboot"));

        HasRunError = !string.IsNullOrEmpty(st.Error);
        RunErrorText = Format.ServerText(st.Error);
        _leftoversError = Format.ServerText(st.LeftoversError); // display only

        Leftovers.Clear();
        LeftoverNote = "";
        if (st.Leftovers is { Count: > 0 } found) AddLeftovers(found);
        if (_leftoversError.Length > 0) LeftoverNote = Loc.Format("Uninstall_LeftoverScanReported", _leftoversError);
        Step = WizardStep.Summary;
    }

    private void AddLeftovers(IEnumerable<LeftoverFinding> found)
    {
        Leftovers.Clear();
        foreach (var f in found)
        {
            var vm = new LeftoverVm(f);
            vm.PropertyChanged += (_, _) => LeftoverSelectedCount = Leftovers.Count(l => l.IsSelected);
            Leftovers.Add(vm);
        }
        LeftoverSelectedCount = 0;
    }

    // ---- leftovers -------------------------------------------------------------------------

    [RelayCommand]
    private Task ReviewLeftoversAsync() => GuardAsync(async () =>
    {
        if (Leftovers.Count == 0)
        {
            var scan = await Service.CallAsync<ScanResult>("leftovers.scan", new SessionIdParams(SessionId), timeout: TimeSpan.FromMinutes(5));
            AddLeftovers(scan.Findings ?? []);
        }
        LeftoverNote = Loc.Sentences(Loc.Get(Leftovers.Count == 0 ? "Leftover_NoneFound" : "Leftover_NothingSelected"),
            _leftoversError.Length > 0 ? Loc.Format("Uninstall_LeftoverScanReported", _leftoversError) : null);
        Step = WizardStep.Leftovers;
    });

    [RelayCommand]
    private void ClearLeftoverSelection()
    {
        foreach (var l in Leftovers) l.IsSelected = false;
    }

    [RelayCommand]
    private async Task RemoveLeftoversAsync()
    {
        var chosen = Leftovers.Where(l => l.IsSelected).ToList();
        if (chosen.Count == 0) return;
        if (!await AppServices.Dialogs.ConfirmAsync(Loc.Get("Leftover_RemoveTitle"),
                Loc.Plural("Leftover_RemoveMessage", chosen.Count), Loc.Get("Leftover_RemovePrimary"))) return;
        await GuardAsync(async () =>
        {
            var res = await Service.CallAsync<RemoveResult>("leftovers.remove",
                new LeftoversRemoveParams(SessionId, chosen.Select(c => c.FindingId).ToList()));
            var byId = chosen.ToDictionary(c => c.FindingId, c => c.Path);
            LeftoverResults.Clear();
            foreach (var r in res.Results ?? []) LeftoverResults.Add(new ResultRow(r, byId.GetValueOrDefault(r.ItemId, Loc.Format("Leftover_FindingFallback", r.ItemId))));
            var ok = LeftoverResults.Count(r => r.Outcome == "success");
            DoneText = Loc.Format("Leftover_DoneText", ok, LeftoverResults.Count);
            Step = WizardStep.Done;
        });
    }

    [RelayCommand]
    private void FinishWithoutLeftovers()
    {
        DoneText = Loc.Get("Uninstall_Finished");
        LeftoverResults.Clear();
        Step = WizardStep.Done;
    }

    [RelayCommand]
    private void OpenQuarantine() => AppServices.Navigate(typeof(Views.QuarantinePage), new Views.QuarantineNav(SessionId: SessionId, RunId: RunId));
}
