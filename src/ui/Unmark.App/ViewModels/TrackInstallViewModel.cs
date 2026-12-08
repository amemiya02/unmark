using System.ComponentModel;
using System.Collections.ObjectModel;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Xaml.Controls;
using Unmark.App.Helpers;
using Unmark.App.Services;
using Unmark.Client;

namespace Unmark.App.ViewModels;

public enum TrackStep { Setup, Tracking, Finishing, Done }

public sealed partial class TrackInstallViewModel : PageViewModel
{
    public ObservableCollection<string> Log { get; } = [];

    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanStart))] public partial string InstallerPath { get; set; } = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanStart))] public partial string DisplayName { get; set; } = "";
    [ObservableProperty] public partial string Publisher { get; set; } = "";
    [ObservableProperty] public partial string ProductName { get; set; } = "";
    [ObservableProperty] public partial string InstallLocationHint { get; set; } = "";
    [ObservableProperty] public partial bool RunAsAdministrator { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsSetup), nameof(IsTracking), nameof(IsFinishing), nameof(IsDone), nameof(CanStart))]
    public partial TrackStep Step { get; set; }

    [ObservableProperty] public partial long SessionId { get; set; }
    [ObservableProperty] public partial string PhaseText { get; set; } = "";
    [ObservableProperty] public partial double Percent { get; set; }
    [ObservableProperty] public partial bool IsIndeterminate { get; set; } = true;
    [ObservableProperty] public partial string CountsText { get; set; } = "";
    [ObservableProperty] public partial string Notice { get; set; } = "";
    [ObservableProperty] public partial bool HasNotice { get; set; }
    [ObservableProperty] public partial string ResultText { get; set; } = "";
    [ObservableProperty] public partial bool InstallerFinished { get; set; }
    [ObservableProperty] public partial bool HasEtwWarning { get; set; }

    public bool IsSetup => Step == TrackStep.Setup;
    public bool IsTracking => Step == TrackStep.Tracking;
    public bool IsFinishing => Step == TrackStep.Finishing;
    public bool IsDone => Step == TrackStep.Done;
    public bool CanStart => Step == TrackStep.Setup && !string.IsNullOrWhiteSpace(InstallerPath) && !string.IsNullOrWhiteSpace(DisplayName) && !IsBusy;

    public TrackInstallViewModel()
    {
        Service.ServerEventReceived += OnServerEvent;
        PropertyChanged += (_, e) => { if (e.PropertyName == nameof(IsBusy)) OnPropertyChanged(nameof(CanStart)); };
    }

    public void SetInstaller(string path)
    {
        InstallerPath = path;
        if (!string.IsNullOrWhiteSpace(DisplayName)) return;
        try
        {
            var vi = FileVersionInfo.GetVersionInfo(path);
            DisplayName = FirstNonEmpty(vi.ProductName, vi.FileDescription, Path.GetFileNameWithoutExtension(path)) ?? "";
            if (string.IsNullOrWhiteSpace(Publisher)) Publisher = vi.CompanyName ?? "";
            if (string.IsNullOrWhiteSpace(ProductName)) ProductName = vi.ProductName ?? "";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception)
        {
            DisplayName = Path.GetFileNameWithoutExtension(path);
        }
    }

    private static string? FirstNonEmpty(params string?[] v) => v.FirstOrDefault(s => !string.IsNullOrWhiteSpace(s))?.Trim();

    /// <summary>Adopts a tracking session already running in the service (e.g. after restarting the app).</summary>
    public async Task AdoptActiveAsync()
    {
        if (Step != TrackStep.Setup) return;
        try
        {
            var st = await Service.CallAsync<SystemStatus>("system.status", new EmptyParams());
            if (st.ActiveSessions?.FirstOrDefault(s => s.State == SessionStates.Tracking) is { } s)
            {
                SessionId = s.SessionId;
                DisplayName = s.DisplayName;
                Step = TrackStep.Tracking;
                AddLog(Loc.Format("Track_LogResumed", s.SessionId, s.DisplayName));
                PhaseText = Loc.Get("Track_PhaseTracking");
            }
        }
        catch (Exception) { /* service offline: the Setup form still works once it is back */ }
    }

    /// <summary>After a client-side timeout of tracking.begin: adopts the matching session the service started, if any.</summary>
    private async Task<TrackingBeginResult?> TryAdoptStartedSessionAsync(string displayName)
    {
        try
        {
            var st = await Service.CallAsync<SystemStatus>("system.status", new EmptyParams());
            var s = st.ActiveSessions?.FirstOrDefault(x => x.State == SessionStates.Tracking
                && string.Equals(x.DisplayName, displayName, StringComparison.Ordinal));
            return s is null ? null : new TrackingBeginResult(s.SessionId, s.Uuid, s.StartedAt);
        }
        catch (Exception) { return null; }
    }

    [RelayCommand]
    private async Task StartAsync()
    {
        ClearError();
        HasNotice = false;
        var path = InstallerPath.Trim();
        if (!File.Exists(path))
        {
            ReportError(Loc.Get("Track_InstallerNotFound"), Loc.Format("Track_InstallerNotFoundMessage", path), InfoBarSeverity.Warning);
            return;
        }
        IsBusy = true;
        try
        {
            Log.Clear();
            InstallerFinished = false;
            HasEtwWarning = false;
            TrackingBeginResult begin;
            try
            {
                begin = await Service.CallAsync<TrackingBeginResult>("tracking.begin", new TrackingBeginParams(
                    DisplayName.Trim(), path, NullIfEmpty(ProductName), NullIfEmpty(Publisher), NullIfEmpty(InstallLocationHint)),
                    timeout: TimeSpan.FromMinutes(5)); // baseline capture can take a while
            }
            catch (RpcTimeoutException ex)
            {
                // The service may still have started the session: look, and adopt it rather than leave it orphaned.
                if (await TryAdoptStartedSessionAsync(DisplayName.Trim()) is not { } adopted)
                {
                    ReportError(ex);
                    return;
                }
                begin = adopted;
                AddLog(Loc.Format("Track_LogAdopted", adopted.SessionId));
            }
            SessionId = begin.SessionId;
            if (begin.Baseline is { Etw: false })
            {
                HasEtwWarning = true;
            }
            AddLog(Loc.Format("Track_LogBaseline", begin.SessionId));
            Step = TrackStep.Tracking;
            PhaseText = Loc.Get("Track_PhaseStartingInstaller");

            int? pid = null;
            try
            {
                var psi = new ProcessStartInfo(path) { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(path) ?? "" };
                if (RunAsAdministrator) psi.Verb = "runas"; // the installer is elevated at the user's request; Unmark itself never is
                using var proc = Process.Start(psi);
                pid = proc?.Id;
                AddLog(pid is null ? Loc.Get("Track_LogLaunched") : Loc.Format("Track_LogLaunchedPid", pid));
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or FileNotFoundException)
            {
                // e.g. the user declined the UAC prompt: do not leave a dangling tracking session.
                await TryCancelAsync();
                Step = TrackStep.Setup;
                ReportError(Loc.Get("Track_InstallerDidNotStart"),
                    ex is Win32Exception { NativeErrorCode: 1223 } ? Loc.Get("Track_UacDeclined") : Loc.Format("Track_StartFailed", ex.Message),
                    InfoBarSeverity.Warning);
                return;
            }

            if (pid is { } p)
            {
                try
                {
                    var att = await Service.CallAsync<AttachResult>("tracking.attachProcess", new AttachProcessParams(SessionId, p));
                    AddLog(Loc.Get(att.Attached ? "Track_LogAttached" : "Track_LogNotAttached"));
                }
                catch (Exception ex) when (ex is RpcException or RpcTimeoutException)
                {
                    Notice = Loc.Format("Track_AttachFailed", ex.Message);
                    HasNotice = true;
                    AddLog(Loc.Format("Track_LogAttachFailed", ex.Message));
                }
            }
            else
            {
                Notice = Loc.Get("Track_NoPid");
                HasNotice = true;
            }
            PhaseText = Loc.Get("Track_PhaseRunInstaller");
        }
        catch (Exception ex) { ReportError(ex); }
        finally { IsBusy = false; }
    }

    [RelayCommand]
    private async Task FinishAsync()
    {
        ClearError();
        Step = TrackStep.Finishing;
        PhaseText = Loc.Get("Track_PhaseFinishing");
        IsIndeterminate = true;
        try
        {
            var d = await Service.CallAsync<SessionDetail>("tracking.end", new TrackingEndParams(SessionId, 2000),
                timeout: TimeSpan.FromMinutes(15));
            var c = d.Counts;
            ResultText = c is null ? Loc.Get("Track_Finished") :
                Loc.Format("Track_Result", c.Files, c.Directories, c.RegistryKeys + c.RegistryValues, c.System, c.Excluded);
            InstallerFinished = false;
            Step = TrackStep.Done;
            AddLog(Loc.Get("Track_Finished"));
        }
        catch (Exception ex)
        {
            ReportError(ex);
            Step = TrackStep.Tracking; // allow retry
        }
    }

    [RelayCommand]
    private async Task CancelTrackingAsync()
    {
        var ok = await AppServices.Dialogs.ConfirmAsync(Loc.Get("Track_CancelTitle"), Loc.Get("Track_CancelMessage"), Loc.Get("Track_CancelPrimary"));
        if (!ok) return;
        await TryCancelAsync();
        Reset();
    }

    private async Task TryCancelAsync()
    {
        if (SessionId == 0) return;
        try { await Service.CallAsync<EmptyResult>("tracking.cancel", new SessionIdParams(SessionId)); }
        catch (Exception ex) { ReportError(ex); }
    }

    [RelayCommand]
    private void OpenSession() => AppServices.Navigate(typeof(Views.SessionDetailsPage), SessionId);

    [RelayCommand]
    public void Reset()
    {
        Step = TrackStep.Setup;
        SessionId = 0;
        InstallerPath = DisplayName = Publisher = ProductName = InstallLocationHint = "";
        Log.Clear();
        PhaseText = CountsText = ResultText = Notice = "";
        HasNotice = false;
        InstallerFinished = false;
        HasEtwWarning = false;
        Percent = 0;
        IsIndeterminate = true;
    }

    private void OnServerEvent(object? sender, object evt)
    {
        if (evt is not TrackingProgress t || t.SessionId != SessionId || SessionId == 0) return;
        if (t.Etw == false) HasEtwWarning = true;
        if (t.TrackedAlive is { } alive) InstallerFinished = !alive;
        PhaseText = t.TrackedAlive == false && t.Phase == "tracing"
            ? Loc.Get("Track_InstallerFinished")
            : Format.Enum("Phase", t.Phase) + (string.IsNullOrEmpty(t.Message) ? "" : ": " + Format.ServerText(t.Message));
        IsIndeterminate = t.Percent is null;
        if (t.Percent is { } p) Percent = p;
        CountsText = Loc.Plural("Track_ProcessCount", t.ProcessCount) + (t.EventsLost > 0 ? Loc.Get("Common_ListSeparator") + Loc.Format("Track_EventsLost", t.EventsLost) : "");
        AddLog(PhaseText);
    }

    private void AddLog(string line)
    {
        Log.Add($"{DateTime.Now.ToString("T", System.Globalization.CultureInfo.CurrentCulture)}  {line}");
        if (Log.Count > 500) Log.RemoveAt(0);
    }

    private static string? NullIfEmpty(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
