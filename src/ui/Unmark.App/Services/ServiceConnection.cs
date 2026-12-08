using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Dispatching;
using Unmark.Client;

namespace Unmark.App.Services;

/// <summary>App-wide wrapper around <see cref="UnmarkClient"/>: connection state, typed events on the UI thread.</summary>
public sealed partial class ServiceConnection : ObservableObject
{
    private readonly UnmarkClient _client = new(CreateOptions());
    private DispatcherQueue? _dispatcher;

    private static UnmarkClientOptions CreateOptions()
    {
        var version = typeof(ServiceConnection).Assembly.GetName().Version?.ToString() ?? "0.1.0";
#if UNMARK_DEV_HARNESS
        // Developer harness (Debug builds only; Release builds do not contain this): talk to a sandboxed
        // "unmark-service.exe --console --sandbox <dir>" instead of the real service.
        var dev = Environment.GetEnvironmentVariable(Core.DevPipe.EnvironmentVariable);
        if (!string.IsNullOrEmpty(dev))
        {
            if (Core.DevPipe.TryParse(dev, out var pipeName))
            {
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
            ConnectionChanged?.Invoke(this, s);
        });
    }

    [ObservableProperty] public partial ConnectionState State { get; set; }
    [ObservableProperty] public partial PingResult? Ping { get; set; }
    [ObservableProperty] public partial string? LastConnectError { get; set; }

    /// <summary>Whether the server says the caller is an administrator; null while unknown.</summary>
    public bool? IsAdmin => Ping?.ClientIsAdmin;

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
    }

    public void Start(DispatcherQueue dispatcher)
    {
        _dispatcher = dispatcher;
        _client.StartAutoReconnect();
        _ = TryConnectAsync();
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
            LastConnectError = UserError.From(ex)?.Message;
        }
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
