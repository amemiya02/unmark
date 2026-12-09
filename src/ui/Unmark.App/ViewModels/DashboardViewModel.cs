using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Unmark.App.Helpers;
using Unmark.Client;

namespace Unmark.App.ViewModels;

public sealed partial class DashboardViewModel : PageViewModel
{
    /// <summary>Display names of the installs being tracked (strings: a list item is announced by its ToString()).</summary>
    public ObservableCollection<string> ActiveSessions { get; } = [];

    [ObservableProperty] public partial bool IsServiceAvailable { get; set; }
    [ObservableProperty] public partial string StatusHeadline { get; set; } = Loc.Get("Dashboard_Checking");
    [ObservableProperty] public partial string StatusDetail { get; set; } = "";
    [ObservableProperty] public partial string ServiceVersion { get; set; } = "";
    [ObservableProperty] public partial string Uptime { get; set; } = "";
    [ObservableProperty] public partial string AccessText { get; set; } = "";
    [ObservableProperty] public partial string TotalSessions { get; set; } = "-";
    [ObservableProperty] public partial string QuarantineText { get; set; } = "-";
    [ObservableProperty] public partial string ActiveRunsText { get; set; } = Loc.Get("Common_None");
    [ObservableProperty] public partial string DatabaseText { get; set; } = "";
    [ObservableProperty] public partial string EtwText { get; set; } = "";
    [ObservableProperty] public partial bool HasActiveSessions { get; set; }
    [ObservableProperty] public partial bool HasDegraded { get; set; }
    [ObservableProperty] public partial string DegradedText { get; set; } = "";

    [RelayCommand]
    private async Task RefreshAsync(CancellationToken ct)
    {
        ClearError();
        IsBusy = true;
        try
        {
            // Never connect from here: the client's own reconnect loop (with backoff) owns (re)connecting, and the page
            // refreshes when the connection comes up. Refreshing on every failure would bypass that backoff.
            if (!Service.IsConnected)
            {
                _ = Service.RefreshServiceStateAsync();
                ShowUnavailable(Service.LastConnectError ?? Loc.Get("Dashboard_NotConnectedYet"));
                return;
            }
            var ping = await Service.CallAsync<PingResult>("system.ping", new PingParams(), ct);
            IsServiceAvailable = true;
            StatusHeadline = Loc.Get("Dashboard_ServiceRunning");
            StatusDetail = Loc.Format("Dashboard_ConnectedTo", Service.PipePath);
            ServiceVersion = Loc.Format("Dashboard_ServiceVersion", ping.ServiceVersion, ping.ProtocolVersion);
            AccessText = ping.ClientIsAdmin == true ? Loc.Get("Dashboard_AccessAdmin")
                : ping.ClientAuthorized == true ? Loc.Get("Dashboard_AccessAuthorized")
                : Loc.Get("Dashboard_AccessReadOnly");

            var status = await Service.CallAsync<SystemStatus>("system.status", new EmptyParams(), ct);
            Uptime = Format.Duration(status.UptimeSeconds);
            ActiveSessions.Clear();
            foreach (var s in status.ActiveSessions ?? [])
            {
                ActiveSessions.Add(string.IsNullOrWhiteSpace(s.DisplayName) ? Loc.Format("Installs_SessionFallback", s.SessionId) : s.DisplayName);
            }
            HasActiveSessions = ActiveSessions.Count > 0;
            ActiveRunsText = status.ActiveRuns is { Count: > 0 } r ? string.Join(", ", r.Select(x => $"#{x}")) : Loc.Get("Common_None");
            DatabaseText = status.Database is { } d
                ? Loc.Format(d.AuditChainValid ? "Dashboard_DatabaseValid" : "Dashboard_DatabaseBroken", d.SchemaVersion) : "";
            EtwText = status.EtwAvailable switch { true => Loc.Get("Dashboard_EtwAvailable"), false => Loc.Get("Dashboard_EtwUnavailable"), _ => "" };

            HasDegraded = !string.IsNullOrEmpty(status.Degraded);
            DegradedText = status.Degraded is { Length: > 0 } d2 ? Loc.Format("Dashboard_Degraded", Format.ServerText(d2)) : "";

            var sessions = await Service.CallAsync<PagedResult<SessionSummary>>("sessions.list", new SessionsListParams(Limit: 1), ct);
            TotalSessions = sessions.Total.ToString("N0", System.Globalization.CultureInfo.CurrentCulture);
            // Vault counts are null for non-administrators.
            QuarantineText = status.Vault is { Entries: { } n, Bytes: { } b }
                ? Loc.Plural("Dashboard_QuarantineItems", n, Format.Bytes(b)) : Loc.Get("Dashboard_AdministratorsOnly");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (ex is ServiceUnavailableException s and not ServerIdentityException)
            {
                ShowUnavailable(Services.UserError.DescribeUnavailable(s));
                return;
            }
            IsServiceAvailable = false;
            var e = Services.UserError.From(ex)!;
            StatusHeadline = e.Title;
            StatusDetail = e.Message;
            ReportError(ex);
            ActiveSessions.Clear();
            HasActiveSessions = false;
            HasDegraded = false;
        }
        finally { IsBusy = false; }
    }

    private void ShowUnavailable(string reason)
    {
        IsServiceAvailable = false;
        StatusHeadline = Loc.Get("Dashboard_ServiceUnavailable");
        StatusDetail = Loc.Format("Dashboard_ServiceUnavailableDetail", reason);
        ServiceVersion = AccessText = "";
        ActiveSessions.Clear();
        HasActiveSessions = false;
        HasDegraded = false;
    }
}
