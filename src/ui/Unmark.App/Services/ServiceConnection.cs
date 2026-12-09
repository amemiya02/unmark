using System.ComponentModel;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml.Controls;
using Unmark.App.Core;
using Unmark.App.Helpers;
using Unmark.Client;

namespace Unmark.App.Services;

/// <summary>App-wide wrapper around <see cref="UnmarkClient"/>: connection state, typed events on the UI thread.</summary>
public sealed partial class ServiceConnection : ObservableObject
{
    private readonly UnmarkClient _client;
    private readonly bool _isDevPipe;
    private DispatcherQueue? _dispatcher;
    private int _checkingServiceState;

    private static UnmarkClientOptions CreateOptions(out bool isDevPipe)
    {
        isDevPipe = false;
        var version = typeof(ServiceConnection).Assembly.GetName().Version?.ToString() ?? "0.1.3";
#if UNMARK_DEV_HARNESS
        // Developer harness (Debug builds only; Release builds do not contain this): talk to a sandboxed
        // "unmark-service.exe --console --sandbox <dir>" instead of the real service.
        var dev = Environment.GetEnvironmentVariable(Core.DevPipe.EnvironmentVariable);
        if (!string.IsNullOrEmpty(dev))
        {
            if (Core.DevPipe.TryParse(dev, out var pipeName))
            {
                isDevPipe = true;
                AppLog.Warn($"DEV HARNESS: connecting to \\\\.\\pipe\\{pipeName} WITHOUT verifying the server identity ({Core.DevPipe.EnvironmentVariable}).");
                return new UnmarkClientOptions { ClientVersion = version, PipeName = pipeName, VerifyServer = false };
            }
            AppLog.Warn($"DEV HARNESS: ignoring {Core.DevPipe.EnvironmentVariable}: it must be a full \\\\.\\pipe\\unmark-dev-... path.");
        }
#endif
        return new UnmarkClientOptions { ClientVersion = version };
    }

    public ServiceConnection()
    {
        _client = new UnmarkClient(CreateOptions(out _isDevPipe));
        _client.AutoSubscribeTopics = new[] { "tracking", "uninstall" };
        // The client delivers notifications one at a time in wire order; RunOnUi keeps that order.
        _client.NotificationReceived += (_, n) =>
        {
            if (ServerEvents.TryParse(n) is { } evt) RunOnUi(() => Deliver(evt));
        };
        _client.ConnectionStateChanged += (_, s) => RunOnUi(() =>
        {
            State = s;
            Ping = s == ConnectionState.Connected ? _client.ServerInfo : null;
            if (s == ConnectionState.Connected)
            {
                ServiceState = WindowsServiceState.Running;
                LastConnectError = null;
                StartServiceMessage = "";
                ServiceBarSeverity = InfoBarSeverity.Warning;
            }
            else if (s == ConnectionState.Disconnected)
            {
                _ = RefreshServiceStateAsync();
            }
            ConnectionChanged?.Invoke(this, s);
        });
    }

    [ObservableProperty] public partial ConnectionState State { get; set; }
    [ObservableProperty] public partial PingResult? Ping { get; set; }
    [ObservableProperty] public partial string? LastConnectError { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(ShowStartService), nameof(CanStartService))]
    public partial WindowsServiceState ServiceState { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(ShowStartService), nameof(CanStartService), nameof(HasServiceBarDetails), nameof(StartServiceDetail))]
    public partial bool IsStartingService { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasServiceBarDetails), nameof(StartServiceDetail))]
    public partial string StartServiceMessage { get; set; } = "";

    [ObservableProperty] public partial InfoBarSeverity ServiceBarSeverity { get; set; } = InfoBarSeverity.Warning;

    /// <summary>Whether the server says the caller is an administrator; null while unknown.</summary>
    public bool? IsAdmin => Ping?.ClientIsAdmin;

    /// <summary>True when the Start service button should be shown (real service is stopped, or a start is in progress).</summary>
    public bool ShowStartService => ServiceControl.CanOfferStart(IsConnected, _isDevPipe, ServiceState) || (IsStartingService && !IsConnected);

    /// <summary>True when clicking Start service can launch an elevated start request.</summary>
    public bool CanStartService => !IsStartingService && ServiceControl.CanOfferStart(IsConnected, _isDevPipe, ServiceState);

    public string StartServiceDetail => IsStartingService ? Loc.Get("ServiceStart_Starting") : StartServiceMessage;
    public bool HasServiceBarDetails => IsStartingService || !string.IsNullOrEmpty(StartServiceMessage);

    // Progress events are coalesced: only the newest per run/session is delivered per dispatcher turn.
    private readonly Dictionary<(Type, long), object> _latestProgress = [];
    private bool _flushQueued;

    private void Deliver(object evt)
    {
        switch (evt)
        {
            case UninstallProgress u:
                Coalesce((typeof(UninstallProgress), u.RunId), evt);
                break;
            case TrackingProgress t:
                Coalesce((typeof(TrackingProgress), t.SessionId), evt);
                break;
            default:
                FlushProgress(); // keep progress ahead of the prompt/completion that followed it
                ServerEventReceived?.Invoke(this, evt);
                break;
        }
    }

    private void Coalesce((Type, long) key, object evt)
    {
        _latestProgress[key] = evt;
        if (_flushQueued) return;
        if (_dispatcher is { } d && d.TryEnqueue(FlushProgress)) _flushQueued = true;
        else FlushProgress();
    }

    private void FlushProgress()
    {
        _flushQueued = false;
        if (_latestProgress.Count == 0) return;
        var batch = _latestProgress.Values.ToArray();
        _latestProgress.Clear();
        foreach (var evt in batch) ServerEventReceived?.Invoke(this, evt);
    }

    public bool IsConnected => State == ConnectionState.Connected;
    public bool IsDisconnected => State != ConnectionState.Connected;
    public string PipePath => _client.PipePath;

    /// <summary>Raised on the UI thread with TrackingProgress, UninstallProgress, PromptEvent or RunCompleted.</summary>
    public event EventHandler<object>? ServerEventReceived;
    public event EventHandler<ConnectionState>? ConnectionChanged;

    partial void OnStateChanged(ConnectionState value)
    {
        OnPropertyChanged(nameof(IsConnected));
        OnPropertyChanged(nameof(IsDisconnected));
        OnPropertyChanged(nameof(ShowStartService));
        OnPropertyChanged(nameof(CanStartService));
    }

    public void Start(DispatcherQueue dispatcher)
    {
        _dispatcher = dispatcher;
        _client.StartAutoReconnect();
        _ = RefreshServiceStateAsync();
        _ = TryConnectAsync();
    }

    /// <summary>Updates <see cref="ServiceState"/> from the SCM without blocking the UI thread.</summary>
    public async Task RefreshServiceStateAsync()
    {
        if (_isDevPipe || Interlocked.CompareExchange(ref _checkingServiceState, 1, 0) != 0) return;
        try
        {
            var state = await Task.Run(ServerVerifier.QueryServiceState).ConfigureAwait(false);
            RunOnUi(() => ServiceState = state);
        }
        finally
        {
            Volatile.Write(ref _checkingServiceState, 0);
        }
    }

    /// <summary>Attempts one connect now; records the failure text instead of throwing.</summary>
    public async Task TryConnectAsync(CancellationToken ct = default)
    {
        try
        {
            await _client.ConnectAsync(ct).ConfigureAwait(true);
            LastConnectError = null;
            Ping = _client.ServerInfo;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var msg = UserError.From(ex)?.Message;
            if (!string.Equals(msg, LastConnectError, StringComparison.Ordinal))
            {
                AppLog.Warn($"Service connection failed ({ex.GetType().Name}): {ex.Message}");
            }
            LastConnectError = msg;
            _ = RefreshServiceStateAsync();
        }
    }

    /// <summary>Starts the stopped UnmarkSvc Windows service on demand through an elevated System32\sc.exe invocation.</summary>
    [RelayCommand]
    public async Task StartServiceAsync()
    {
        if (IsStartingService || IsConnected || _isDevPipe) return;
        IsStartingService = true;
        StartServiceMessage = "";
        ServiceBarSeverity = InfoBarSeverity.Warning;
        try
        {
            var sc = ServiceControl.ScPath(Environment.SystemDirectory);
            var psi = new ProcessStartInfo(sc, ServiceControl.StartArguments())
            {
                UseShellExecute = true,
                Verb = "runas", // only sc.exe elevates, after the Windows prompt; Unmark itself never elevates
                WindowStyle = ProcessWindowStyle.Hidden,
                WorkingDirectory = Environment.SystemDirectory,
            };
            AppLog.Info($"Starting {ServiceControl.ServiceName} via '{sc}' {psi.Arguments}");
            int exitCode;
            try
            {
                using var p = await Task.Run(() => Process.Start(psi)).ConfigureAwait(true);
                if (p is null)
                {
                    SetStartError(Loc.Format("ServiceStart_LaunchFailed", Loc.Get("ServiceStart_NoProcess")), InfoBarSeverity.Error);
                    return;
                }
                using var waitCts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                await p.WaitForExitAsync(waitCts.Token).ConfigureAwait(true);
                exitCode = p.ExitCode;
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == ServiceControl.ErrorCancelled)
            {
                AppLog.Info($"Starting {ServiceControl.ServiceName} was cancelled by the user.");
                SetStartError(Loc.Get("ServiceStart_Cancelled"), InfoBarSeverity.Warning);
                return;
            }
            catch (OperationCanceledException)
            {
                AppLog.Warn($"Timed out waiting for sc.exe to start {ServiceControl.ServiceName}.");
                SetStartError(Loc.Get("ServiceStart_TimedOut"), InfoBarSeverity.Warning);
                return;
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
            {
                AppLog.Error($"Could not launch sc.exe to start {ServiceControl.ServiceName}", ex);
                SetStartError(Loc.Format("ServiceStart_LaunchFailed", ex.Message), InfoBarSeverity.Error);
                return;
            }

            var outcome = ServiceControl.ClassifyExitCode(exitCode);
            AppLog.Info($"sc.exe start {ServiceControl.ServiceName} exited with code {exitCode} ({outcome}).");
            if (ServiceControl.OutcomeMessageKey(outcome) is { } key)
            {
                var text = outcome == ServiceStartOutcome.Failed ? Loc.Format(key, exitCode) : Loc.Get(key);
                SetStartError(text, InfoBarSeverity.Error);
                return;
            }

            // sc.exe returns as soon as the SCM accepts the start request; wait briefly for RUNNING and reconnect.
            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(15);
            while (DateTime.UtcNow < deadline && !IsConnected)
            {
                var state = await Task.Run(ServerVerifier.QueryServiceState).ConfigureAwait(true);
                ServiceState = state;
                if (state == WindowsServiceState.Running)
                {
                    await TryConnectAsync().ConfigureAwait(true);
                    return;
                }
                if (state == WindowsServiceState.Stopped)
                {
                    SetStartError(Loc.Get("ServiceStart_StoppedDuringStart"), InfoBarSeverity.Error);
                    return;
                }
                await Task.Delay(250).ConfigureAwait(true);
            }

            if (!IsConnected)
            {
                SetStartError(Loc.Get("ServiceStart_TimedOut"), InfoBarSeverity.Warning);
            }
        }
        finally
        {
            IsStartingService = false;
            if (!IsConnected) _ = RefreshServiceStateAsync();
        }
    }

    private void SetStartError(string message, InfoBarSeverity severity)
    {
        StartServiceMessage = message;
        ServiceBarSeverity = severity;
    }

    public async Task<T> CallAsync<T>(string method, object? @params, CancellationToken ct = default, TimeSpan? timeout = null)
    {
        try
        {
            var result = await _client.CallAsync<T>(method, @params, ct, timeout).ConfigureAwait(true);
            Ping ??= _client.ServerInfo;
            return result;
        }
        catch (ServiceUnavailableException ex)
        {
            LastConnectError = UserError.From(ex)?.Message;
            throw;
        }
    }

    private void RunOnUi(Action a)
    {
        if (_dispatcher is null || _dispatcher.HasThreadAccess) a();
        else _dispatcher.TryEnqueue(() => a());
    }
}
