using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Text.Json;
using System.Threading.Channels;

namespace Unmark.Client;

public enum ConnectionState { Disconnected, Connecting, Connected, Disposed }

public sealed class UnmarkClientOptions
{
    public const string DefaultPipeName = "unmark-service-v1";

    public string PipeName { get; init; } = DefaultPipeName;
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(2);
    public TimeSpan DefaultCallTimeout { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>Verify the server process identity (disable only in tests).</summary>
    public bool VerifyServer { get; init; } = true;
    public string ClientVersion { get; init; } = "0.1.1";
    public TimeSpan ReconnectInitialDelay { get; init; } = TimeSpan.FromMilliseconds(500);
    public TimeSpan ReconnectMaxDelay { get; init; } = TimeSpan.FromSeconds(15);
    /// <summary>Test hook: supplies the transport instead of the named pipe (no identity check is run).</summary>
    public Func<CancellationToken, Task<Stream>>? ConnectorOverride { get; init; }
}

/// <summary>
/// JSON-RPC 2.0 client over the Unmark service named pipe. Thread-safe: any number of concurrent calls,
/// writes are serialized, responses are correlated by integer id.
/// </summary>
public sealed class UnmarkClient : IAsyncDisposable
{
    private readonly UnmarkClientOptions _options;
    private readonly ConcurrentDictionary<long, TaskCompletionSource<JsonElement>> _pending = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly SemaphoreSlim _connectLock = new(1, 1);
    private readonly CancellationTokenSource _lifetime = new();
    private long _nextId;
    private volatile ConnectionState _state = ConnectionState.Disconnected;
    private Stream? _stream;
    private CancellationTokenSource? _connectionCts;
    private Task? _readLoop;
    private Task? _reconnectLoop;
    // One ordered consumer for server notifications: events reach subscribers in wire order.
    private readonly Channel<RpcNotification> _notifications =
        Channel.CreateUnbounded<RpcNotification>(new UnboundedChannelOptions { SingleReader = true });
    private readonly Task _notificationLoop;
    // An error response without a request id (parse error, unauthorized client) seen on the current connection.
    private RpcException? _fatal;
    private long _fatalAt;

    public UnmarkClient(UnmarkClientOptions? options = null)
    {
        _options = options ?? new UnmarkClientOptions();
        _notificationLoop = Task.Run(NotificationLoopAsync);
    }

    public ConnectionState State => _state;
    /// <summary>Result of the handshake ping on the current connection.</summary>
    public PingResult? ServerInfo { get; private set; }
    /// <summary>Topics to (re)subscribe to after every successful connect.</summary>
    public IReadOnlyList<string>? AutoSubscribeTopics { get; set; }
    public string PipePath => @"\\.\pipe\" + _options.PipeName;

    /// <summary>Raised on a thread-pool thread, one notification at a time and in wire order.</summary>
    public event EventHandler<RpcNotification>? NotificationReceived;
    public event EventHandler<ConnectionState>? ConnectionStateChanged;

    // ---- connection ------------------------------------------------------------------------

    /// <summary>Connects (if needed), verifies the server, and performs the system.ping handshake.</summary>
    public async Task ConnectAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_state == ConnectionState.Disposed, this);
        if (_state == ConnectionState.Connected) return;

        await _connectLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_state == ConnectionState.Connected) return;
            SetState(ConnectionState.Connecting);
            Stream stream;
            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _lifetime.Token);
                timeoutCts.CancelAfter(_options.ConnectTimeout + TimeSpan.FromSeconds(1));
                stream = await OpenStreamAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch
            {
                SetState(ConnectionState.Disconnected);
                throw;
            }

            CancellationToken connToken;
            lock (_connectLockObj)
            {
                _fatal = null;
                var previous = _connectionCts;
                _stream = stream;
                _connectionCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
                connToken = _connectionCts.Token;
                previous?.Dispose();
            }
            _readLoop = Task.Run(() => ReadLoopAsync(stream, connToken));

            try
            {
                var ping = await CallCoreAsync<PingResult>("system.ping", new PingParams(_options.ClientVersion), ct, null)
                    .ConfigureAwait(false);
                if (ping.ProtocolVersion != 1)
                {
                    throw new ServiceUnavailableException(
                        $"Unsupported protocol version {ping.ProtocolVersion} (this app speaks version 1).");
                }
                ServerInfo = ping;
                if (AutoSubscribeTopics is { } topics)
                {
                    await CallCoreAsync<SubscribeResult>("events.subscribe", new SubscribeParams(topics), ct, null)
                        .ConfigureAwait(false);
                }
                // Only now is the connection usable by others: waiting callers queue on _connectLock until the handshake is done.
                SetState(ConnectionState.Connected);
            }
            catch
            {
                await DropConnectionAsync(null).ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            _connectLock.Release();
        }
    }

    private async Task<Stream> OpenStreamAsync(CancellationToken ct)
    {
        if (_options.ConnectorOverride is { } connector)
        {
            return await connector(ct).ConfigureAwait(false);
        }

        NamedPipeClientStream? pipe = null;
        try
        {
            // CreateFile and the SCM/OpenProcess verification block: keep them off the caller's (UI) thread.
            pipe = await Task.Run(() => PipeConnector.OpenAsync(_options.PipeName, _options.ConnectTimeout, ct), ct).ConfigureAwait(false);
            if (_options.VerifyServer)
            {
                var opened = pipe;
                await Task.Run(() => ServerVerifier.Verify(opened), ct).ConfigureAwait(false); // before a single byte is sent
            }
            return pipe;
        }
        catch (TimeoutException ex)
        {
            if (pipe is not null) await pipe.DisposeAsync().ConfigureAwait(false);
            throw new ServiceUnavailableException("The Unmark service is not running (pipe not found).", ex);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested || _lifetime.IsCancellationRequested)
        {
            if (pipe is not null) await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        catch (IOException ex) when (ex is not ServiceUnavailableException)
        {
            if (pipe is not null) await pipe.DisposeAsync().ConfigureAwait(false);
            throw new ServiceUnavailableException("Could not connect to the Unmark service: " + ex.Message, ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            if (pipe is not null) await pipe.DisposeAsync().ConfigureAwait(false);
            throw new ServiceUnavailableException("Access to the Unmark service pipe was denied.", ex);
        }
        catch
        {
            if (pipe is not null) await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Starts a background loop that reconnects with exponential backoff while disconnected.</summary>
    public void StartAutoReconnect()
    {
        if (_reconnectLoop is { IsCompleted: false } || _state == ConnectionState.Disposed) return;
        _reconnectLoop = Task.Run(ReconnectLoopAsync);
    }

    private async Task ReconnectLoopAsync()
    {
        var delay = _options.ReconnectInitialDelay;
        var rng = new Random();
        try
        {
            while (!_lifetime.IsCancellationRequested)
            {
                if (_state == ConnectionState.Connected)
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(500), _lifetime.Token).ConfigureAwait(false);
                    delay = _options.ReconnectInitialDelay;
                    continue;
                }
                try
                {
                    await ConnectAsync(_lifetime.Token).ConfigureAwait(false);
                    delay = _options.ReconnectInitialDelay;
                    continue;
                }
                catch (OperationCanceledException) when (_lifetime.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception)
                {
                    // fall through to backoff
                }
                var jitter = TimeSpan.FromMilliseconds(rng.Next(0, 250));
                await Task.Delay(delay + jitter, _lifetime.Token).ConfigureAwait(false);
                delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, _options.ReconnectMaxDelay.Ticks));
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <summary>Enables server notifications; re-applied automatically after reconnects.</summary>
    public async Task SubscribeAsync(IReadOnlyList<string> topics, CancellationToken ct = default)
    {
        var wasConnected = _state == ConnectionState.Connected;
        AutoSubscribeTopics = [.. topics];
        await ConnectAsync(ct).ConfigureAwait(false); // a fresh connect subscribes as part of the handshake
        if (wasConnected)
        {
            await CallAsync<SubscribeResult>("events.subscribe", new SubscribeParams(topics), ct).ConfigureAwait(false);
        }
    }

    // ---- calls -----------------------------------------------------------------------------

    /// <summary>
    /// Calls <paramref name="method"/>. Connects on demand. Throws <see cref="RpcException"/> for error responses,
    /// <see cref="ServiceUnavailableException"/> when the service cannot be reached, <see cref="RpcTimeoutException"/>
    /// on per-call timeout and <see cref="OperationCanceledException"/> when <paramref name="ct"/> is cancelled.
    /// </summary>
    public async Task<TResult> CallAsync<TResult>(string method, object? @params, CancellationToken ct = default, TimeSpan? timeout = null)
    {
        await ConnectAsync(ct).ConfigureAwait(false);
        return await CallCoreAsync<TResult>(method, @params, ct, timeout).ConfigureAwait(false);
    }

    private async Task<TResult> CallCoreAsync<TResult>(string method, object? @params, CancellationToken ct, TimeSpan? timeout)
    {
        ObjectDisposedException.ThrowIf(_state == ConnectionState.Disposed, this);
        Stream stream;
        CancellationToken connToken;
        lock (_connectLockObj)
        {
            stream = _stream ?? throw new ServiceUnavailableException("Not connected to the Unmark service.");
            connToken = _connectionCts!.Token;
        }
        var effective = timeout ?? _options.DefaultCallTimeout;

        var id = Interlocked.Increment(ref _nextId);
        var payload = JsonRpc.BuildRequest(id, method, @params);
        if (payload.Length > FrameCodec.MaxPayloadBytes)
        {
            throw new RequestTooLargeException(method, payload.Length); // nothing was written; the connection is fine
        }

        var tcs = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = tcs;
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(effective);
        try
        {
            await _writeLock.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
            try
            {
                // The write runs on the connection's own token: cancelling the caller must never leave half a frame on the wire.
                var write = FrameCodec.WriteFrameAsync(stream, payload, connToken).AsTask();
                try
                {
                    await write.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested && !write.IsCompleted)
                {
                    // The caller gave up while the frame was still being written: the stream is no longer frame-aligned.
                    _ = write.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                    await DropConnectionAsync(stream).ConfigureAwait(false);
                    throw;
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException
                                       || (ex is OperationCanceledException && connToken.IsCancellationRequested && !timeoutCts.IsCancellationRequested))
            {
                await DropConnectionAsync(stream).ConfigureAwait(false);
                throw TakeFatal() ?? (Exception)new ServiceUnavailableException("Connection to the Unmark service was lost.", ex);
            }
            finally
            {
                _writeLock.Release();
            }

            var element = await tcs.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
            return UnmarkJson.Deserialize<TResult>(element);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            throw new RpcTimeoutException(method, effective);
        }
        finally
        {
            _pending.TryRemove(id, out _);
        }
    }

    // ---- read loop -------------------------------------------------------------------------

    private async Task ReadLoopAsync(Stream stream, CancellationToken ct)
    {
        Exception? failure = null;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var frame = await FrameCodec.ReadFrameAsync(stream, ct).ConfigureAwait(false);
                if (frame is null) break; // clean EOF

                RpcMessage msg;
                try
                {
                    msg = JsonRpc.Parse(frame);
                }
                catch (JsonException ex)
                {
                    // Protocol error: the peer is not speaking JSON-RPC (or the stream is out of sync). Do not limp on.
                    failure = new ServiceUnavailableException("The Unmark service sent an undecodable message; the connection was dropped.", ex);
                    break;
                }
                Dispatch(msg);
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException or InvalidOperationException)
        {
            // connection lost or cancelled
        }
        catch (Exception ex)
        {
            Trace.TraceError("Unmark client read loop failed: " + ex);
            failure = new ServiceUnavailableException("The connection to the Unmark service failed unexpectedly: " + ex.Message, ex);
        }
        finally
        {
            await DropConnectionAsync(stream, failure).ConfigureAwait(false);
        }
    }

    private void Dispatch(RpcMessage msg)
    {
        switch (msg.Kind)
        {
            case RpcMessageKind.Result when msg.Id is { } rid && _pending.TryGetValue(rid, out var ok):
                ok.TrySetResult(msg.Result ?? default);
                break;
            case RpcMessageKind.Error when msg.Id is { } eid && _pending.TryGetValue(eid, out var bad):
                bad.TrySetException(new RpcException(msg.Error!));
                break;
            case RpcMessageKind.Error when msg.Id is null:
                // Not attributable to a request (parse error, unauthorized client): every waiting call fails with it.
                var fatal = new RpcException(msg.Error!);
                NoteFatal(fatal);
                FailAllPending(fatal);
                break;
            case RpcMessageKind.Notification:
                if (msg.Method is not null)
                {
                    _notifications.Writer.TryWrite(new RpcNotification(msg.Method, msg.Params ?? default));
                }
                break;
            case RpcMessageKind.Request when msg.Id is { } qid:
                _ = ReplyMethodNotFoundAsync(qid);
                break;
        }
    }

    private async Task NotificationLoopAsync()
    {
        await foreach (var n in _notifications.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            try { NotificationReceived?.Invoke(this, n); }
            catch { /* subscriber bugs must not kill the loop */ }
        }
    }

    private void NoteFatal(RpcException ex)
    {
        _fatalAt = Stopwatch.GetTimestamp();
        _fatal = ex;
    }

    /// <summary>The recent id-less error, if any: explains a connection that is then closed by the server.</summary>
    private RpcException? TakeFatal() =>
        _fatal is { } f && Stopwatch.GetElapsedTime(_fatalAt) < TimeSpan.FromSeconds(10) ? f : null;

    private void FailAllPending(Exception ex)
    {
        foreach (var kv in _pending)
        {
            if (_pending.TryRemove(kv.Key, out var tcs)) tcs.TrySetException(ex);
        }
    }

    private async Task ReplyMethodNotFoundAsync(long id)
    {
        Stream stream;
        CancellationToken connToken;
        lock (_connectLockObj)
        {
            if (_stream is null || _connectionCts is null) return;
            stream = _stream;
            connToken = _connectionCts.Token;
        }
        try
        {
            await _writeLock.WaitAsync(connToken).ConfigureAwait(false);
            try
            {
                await FrameCodec.WriteFrameAsync(stream, JsonRpc.BuildErrorResponse(id, RpcErrorCodes.MethodNotFound, "Method not found"), connToken)
                    .ConfigureAwait(false);
            }
            finally { _writeLock.Release(); }
        }
        catch (Exception) { await DropConnectionAsync(stream).ConfigureAwait(false); /* a failed write may be half a frame */ }
    }

    private async Task DropConnectionAsync(Stream? only, Exception? failure = null)
    {
        Stream? toClose;
        CancellationTokenSource? cts;
        lock (_connectLockObj)
        {
            if (only is not null && !ReferenceEquals(_stream, only)) return;
            toClose = _stream;
            cts = _connectionCts;
            _stream = null;
            ServerInfo = null;
        }
        if (toClose is null) return;

        try { cts?.Cancel(); } catch (ObjectDisposedException) { }
        try { await toClose.DisposeAsync().ConfigureAwait(false); } catch { /* ignore */ }

        FailAllPending(failure ?? TakeFatal() ?? (Exception)new ServiceUnavailableException("Connection to the Unmark service was lost."));
        if (_state != ConnectionState.Disposed) SetState(ConnectionState.Disconnected);
    }

    private readonly object _connectLockObj = new();

    private void SetState(ConnectionState s)
    {
        if (_state == s) return;
        _state = s;
        ConnectionStateChanged?.Invoke(this, s);
    }

    public async ValueTask DisposeAsync()
    {
        if (_state == ConnectionState.Disposed) return;
        await _lifetime.CancelAsync().ConfigureAwait(false);
        await DropConnectionAsync(null).ConfigureAwait(false);
        SetState(ConnectionState.Disposed);
        if (_reconnectLoop is not null) { try { await _reconnectLoop.ConfigureAwait(false); } catch { } }
        _notifications.Writer.TryComplete();
        try { await _notificationLoop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        lock (_connectLockObj) { _connectionCts?.Dispose(); _connectionCts = null; }
        _lifetime.Dispose();
    }
}
