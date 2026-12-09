using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using Unmark.Client;

namespace Unmark.App.Tests;

/// <summary>Drives UnmarkClient against an in-process fake pipe server.</summary>
public class ClientTests
{
    private sealed class FakeServer : IAsyncDisposable
    {
        public string Name { get; } = "unmark-test-" + Guid.NewGuid().ToString("N");
        private readonly CancellationTokenSource _cts = new();
        private readonly Func<string, JsonElement, long, FakeServer, Stream, Task>? _handler;
        private Task? _loop;
        public Stream? Current;
        public readonly List<string> Methods = [];

        public FakeServer(Func<string, JsonElement, long, FakeServer, Stream, Task>? handler = null) => _handler = handler;

        public void Start() => _loop = Task.Run(AcceptLoop);

        private async Task AcceptLoop()
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    var pipe = new NamedPipeServerStream(Name, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
                        PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                    await pipe.WaitForConnectionAsync(_cts.Token);
                    Current = pipe;
                    _ = Task.Run(() => Serve(pipe));
                }
            }
            catch (OperationCanceledException) { }
        }

        private async Task Serve(NamedPipeServerStream pipe)
        {
            try
            {
                while (true)
                {
                    var frame = await FrameCodec.ReadFrameAsync(pipe, _cts.Token);
                    if (frame is null) return;
                    using var doc = JsonDocument.Parse(frame);
                    var method = doc.RootElement.GetProperty("method").GetString()!;
                    var id = doc.RootElement.GetProperty("id").GetInt64();
                    lock (Methods) Methods.Add(method);
                    if (method == "system.ping")
                    {
                        await Reply(pipe, id, """{"protocolVersion":1,"serviceVersion":"9.9","serverTime":"2026-03-01T10:15:30.1234567Z"}""");
                    }
                    else if (method == "events.subscribe")
                    {
                        await Reply(pipe, id, """{"subscribed":["tracking","uninstall"]}""");
                    }
                    else if (_handler is not null)
                    {
                        _ = _handler(method, doc.RootElement.Clone().GetProperty("params"), id, this, pipe);
                    }
                }
            }
            catch (Exception) { }
        }

        public static Task Reply(Stream s, long id, string resultJson) =>
            Send(s, $$"""{"jsonrpc":"2.0","id":{{id}},"result":{{resultJson}}}""");

        private static readonly SemaphoreSlim SendLock = new(1, 1);

        public static async Task Send(Stream s, string json)
        {
            await SendLock.WaitAsync();
            try { await FrameCodec.WriteFrameAsync(s, Encoding.UTF8.GetBytes(json)); }
            finally { SendLock.Release(); }
        }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync();
            Current?.Dispose();
            if (_loop is not null) { try { await _loop; } catch { } }
        }
    }

    private static UnmarkClient NewClient(FakeServer s, TimeSpan? callTimeout = null) => new(new UnmarkClientOptions
    {
        PipeName = s.Name,
        VerifyServer = false,
        ConnectTimeout = TimeSpan.FromSeconds(3),
        DefaultCallTimeout = callTimeout ?? TimeSpan.FromSeconds(5),
        ReconnectInitialDelay = TimeSpan.FromMilliseconds(50),
        ReconnectMaxDelay = TimeSpan.FromMilliseconds(200),
    });

    [Fact]
    public async Task ConnectsPingsAndCorrelatesOutOfOrderResponses()
    {
        TaskCompletionSource<(long, Stream)> first = new();
        await using var server = new FakeServer(async (method, p, id, _, pipe) =>
        {
            if (method == "sessions.get" && p.GetProperty("sessionId").GetInt64() == 1)
            {
                first.SetResult((id, pipe)); // hold back the first answer
                return;
            }
            await FakeServer.Reply(pipe, id, $$"""{"sessionId":{{p.GetProperty("sessionId").GetInt64()}},"displayName":"B"}""");
            var (fid, fpipe) = await first.Task;
            await FakeServer.Reply(fpipe, fid, """{"sessionId":1,"displayName":"A"}""");
        });
        server.Start();
        await using var client = NewClient(server);

        var a = client.CallAsync<SessionDetail>("sessions.get", new SessionIdParams(1));
        await Task.Delay(100); // ensure A is in flight first
        var b = client.CallAsync<SessionDetail>("sessions.get", new SessionIdParams(2));

        Assert.Equal("B", (await b).DisplayName);
        Assert.Equal("A", (await a).DisplayName);
        Assert.Equal("9.9", client.ServerInfo!.ServiceVersion);
        Assert.Equal(ConnectionState.Connected, client.State);
    }

    [Fact]
    public async Task ErrorResponseBecomesRpcException()
    {
        await using var server = new FakeServer((m, p, id, _, pipe) => FakeServer.Send(pipe,
            """{"jsonrpc":"2.0","id":@@ID@@,"error":{"code":-32001,"message":"administrator required","data":{"errc":"access_denied"}}}""".Replace("@@ID@@", id.ToString())));
        server.Start();
        await using var client = NewClient(server);
        var ex = await Assert.ThrowsAsync<RpcException>(() =>
            client.CallAsync<UninstallPlan>("uninstall.plan", new UninstallPlanParams(1)));
        Assert.Equal(-32001, ex.Code);
        Assert.Equal("access_denied", ex.Errc);
        Assert.True(ex.IsUnauthorized);
    }

    [Fact]
    public async Task PerCallTimeoutThrowsRpcTimeoutAndClientStaysUsable()
    {
        await using var server = new FakeServer((m, p, id, _, pipe) =>
            m == "sessions.list" ? Task.CompletedTask : FakeServer.Reply(pipe, id, """{"items":[],"total":0}"""));
        server.Start();
        await using var client = NewClient(server);
        await Assert.ThrowsAsync<RpcTimeoutException>(() =>
            client.CallAsync<PagedResult<SessionSummary>>("sessions.list", new SessionsListParams(), default, TimeSpan.FromMilliseconds(200)));
        var ok = await client.CallAsync<PagedResult<SessionSummary>>("quarantine.x", new EmptyParams());
        Assert.Equal(0, ok.Total);
    }

    [Fact]
    public async Task CancellationThrowsOperationCanceled()
    {
        await using var server = new FakeServer((m, p, id, _, pipe) => Task.CompletedTask);
        server.Start();
        await using var client = NewClient(server);
        using var cts = new CancellationTokenSource(150);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.CallAsync<EmptyResult>("uninstall.cancel", new RunIdParams(1), cts.Token));
    }

    [Fact]
    public async Task NotificationsAreRaised()
    {
        await using var server = new FakeServer(async (m, p, id, _, pipe) =>
        {
            await FakeServer.Send(pipe, """{"jsonrpc":"2.0","method":"event.runCompleted","params":{"runId":4,"state":"completed","rebootRequired":false}}""");
            await FakeServer.Reply(pipe, id, "{}");
        });
        server.Start();
        await using var client = NewClient(server);
        var got = new TaskCompletionSource<RpcNotification>();
        client.NotificationReceived += (_, n) => got.TrySetResult(n);
        await client.SubscribeAsync(["uninstall"]);
        await client.CallAsync<EmptyResult>("x.y", new EmptyParams());
        var n = await got.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal("event.runCompleted", n.Method);
        Assert.IsType<RunCompleted>(ServerEvents.TryParse(n));
    }

    [Fact]
    public async Task ConnectionLossFailsPendingCallsAndReconnectResubscribes()
    {
        await using var server = new FakeServer((m, p, id, s, pipe) =>
        {
            if (m == "hang") { pipe.Dispose(); return Task.CompletedTask; } // drop connection mid-call
            return FakeServer.Reply(pipe, id, "{}");
        });
        server.Start();
        await using var client = NewClient(server);
        await client.SubscribeAsync(["tracking"]);
        await Assert.ThrowsAsync<ServiceUnavailableException>(() => client.CallAsync<EmptyResult>("hang", new EmptyParams()));

        client.StartAutoReconnect();
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (client.State != ConnectionState.Connected && DateTime.UtcNow < deadline) await Task.Delay(25);
        Assert.Equal(ConnectionState.Connected, client.State);
        await client.CallAsync<EmptyResult>("again", new EmptyParams());
        lock (server.Methods) Assert.Equal(2, server.Methods.Count(x => x == "events.subscribe")); // initial + after reconnect
    }

    [Fact]
    public async Task MissingServiceGivesServiceUnavailable()
    {
        await using var client = new UnmarkClient(new UnmarkClientOptions
        {
            PipeName = "unmark-test-absent-" + Guid.NewGuid().ToString("N"),
            ConnectTimeout = TimeSpan.FromMilliseconds(300),
            VerifyServer = false,
        });
        await Assert.ThrowsAsync<ServiceUnavailableException>(() => client.CallAsync<PingResult>("system.ping", new PingParams()));
        Assert.Equal(ConnectionState.Disconnected, client.State);
    }

    [Fact]
    public async Task ImpostorServerIsRefusedBeforeAnyRequestIsSent()
    {
        // The test host is not unmark-service.exe, so identity verification must reject it.
        await using var server = new FakeServer();
        server.Start();
        await using var client = new UnmarkClient(new UnmarkClientOptions
        {
            PipeName = server.Name,
            ConnectTimeout = TimeSpan.FromSeconds(3),
            VerifyServer = true,
        });
        await Assert.ThrowsAsync<ServerIdentityException>(() => client.CallAsync<PingResult>("system.ping", new PingParams()));
        await Task.Delay(100);
        lock (server.Methods) Assert.Empty(server.Methods);
    }

    [Fact]
    public async Task NullIdErrorFailsPendingCallsWithThatError()
    {
        await using var server = new FakeServer((m, p, id, _, pipe) => FakeServer.Send(pipe,
            """{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"client not authorized: not in the allowed group"}}"""));
        server.Start();
        await using var client = NewClient(server, TimeSpan.FromSeconds(10));
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var ex = await Assert.ThrowsAsync<RpcException>(() => client.CallAsync<EmptyResult>("sessions.list", new EmptyParams()));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), "must not wait for the call timeout");
        Assert.True(ex.IsUnauthorized);
        Assert.Contains("client not authorized", ex.Message);
    }

    [Fact]
    public async Task UndecodableFrameDropsTheConnectionAndFailsPendingCalls()
    {
        await using var server = new FakeServer(async (m, p, id, _, pipe) =>
        {
            await FrameCodec.WriteFrameAsync(pipe, Encoding.UTF8.GetBytes("this is not json"));
        });
        server.Start();
        await using var client = NewClient(server, TimeSpan.FromSeconds(10));
        var sw = System.Diagnostics.Stopwatch.StartNew();
        await Assert.ThrowsAsync<ServiceUnavailableException>(() => client.CallAsync<EmptyResult>("x.y", new EmptyParams()));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5));
        Assert.Equal(ConnectionState.Disconnected, client.State);
    }

    [Fact]
    public async Task NotificationsArriveInWireOrder()
    {
        const int count = 300;
        await using var server = new FakeServer(async (m, p, id, _, pipe) =>
        {
            for (var i = 0; i < count; i++)
            {
                await FakeServer.Send(pipe, """{"jsonrpc":"2.0","method":"event.uninstallProgress","params":{"runId":1,"stage":1,"total":300,"done":""" + i + "}}");
            }
            await FakeServer.Reply(pipe, id, "{}");
        });
        server.Start();
        await using var client = NewClient(server);
        var seen = new List<int>();
        var all = new TaskCompletionSource();
        client.NotificationReceived += (_, n) =>
        {
            var u = (UninstallProgress)ServerEvents.TryParse(n)!;
            lock (seen) { seen.Add(u.Done); if (seen.Count == count) all.TrySetResult(); }
            if (u.Done % 7 == 0) Thread.Sleep(1); // a slow subscriber must not reorder later events
        };
        await client.CallAsync<EmptyResult>("x.y", new EmptyParams());
        await all.Task.WaitAsync(TimeSpan.FromSeconds(10));
        lock (seen) Assert.Equal(Enumerable.Range(0, count), seen);
    }

    /// <summary>Delegating stream whose writes can be made to hang, to simulate a stalled pipe.</summary>
    private sealed class GateStream(Stream inner) : Stream
    {
        public volatile bool Block;
        public long BytesWritten;
        private readonly CancellationTokenSource _disposed = new();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            if (Block)
            {
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposed.Token);
                await Task.Delay(Timeout.Infinite, linked.Token); // never writes a partial frame
            }
            Interlocked.Add(ref BytesWritten, buffer.Length);
            await inner.WriteAsync(buffer, ct);
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => inner.ReadAsync(buffer, ct);
        public override Task FlushAsync(CancellationToken ct) => inner.FlushAsync(ct);
        public override void Flush() => inner.Flush();
        public override int Read(byte[] b, int o, int c) => inner.Read(b, o, c);
        public override void Write(byte[] b, int o, int c) => inner.Write(b, o, c);
        public override long Seek(long o, SeekOrigin so) => throw new NotSupportedException();
        public override void SetLength(long v) => throw new NotSupportedException();
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        protected override void Dispose(bool disposing)
        {
            if (disposing) { try { _disposed.Cancel(); } catch { } inner.Dispose(); }
            base.Dispose(disposing);
        }
        public override async ValueTask DisposeAsync() { Dispose(true); await Task.CompletedTask; }
    }

    [Fact]
    public async Task CancelledWriteDropsTheConnectionInsteadOfCorruptingTheStream()
    {
        await using var server = new FakeServer((m, p, id, _, pipe) => FakeServer.Reply(pipe, id, "{}"));
        server.Start();
        var streams = new List<GateStream>();
        await using var client = new UnmarkClient(new UnmarkClientOptions
        {
            VerifyServer = false,
            DefaultCallTimeout = TimeSpan.FromSeconds(5),
            ConnectorOverride = async ct =>
            {
                var pipe = new NamedPipeClientStream(".", server.Name, PipeDirection.InOut, PipeOptions.Asynchronous);
                await pipe.ConnectAsync(ct);
                var gate = new GateStream(pipe);
                lock (streams) streams.Add(gate);
                return gate;
            },
        });
        await client.ConnectAsync();
        streams[0].Block = true;
        using var cts = new CancellationTokenSource(150);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.CallAsync<EmptyResult>("stalled.call", new EmptyParams(), cts.Token));
        Assert.Equal(ConnectionState.Disconnected, client.State); // the interrupted stream was abandoned

        // A fresh connection works and the server never saw a fragment of the cancelled request.
        await client.CallAsync<EmptyResult>("after.call", new EmptyParams());
        Assert.Equal(2, streams.Count);
        lock (server.Methods) Assert.DoesNotContain("stalled.call", server.Methods);
    }

    [Fact]
    public async Task OversizedRequestIsReportedAsTooLargeNotConnectionLost()
    {
        await using var server = new FakeServer((m, p, id, _, pipe) => FakeServer.Reply(pipe, id, "{}"));
        server.Start();
        await using var client = NewClient(server);
        var huge = new TrackingBeginParams("x", InstallerPath: new string('a', FrameCodec.MaxPayloadBytes + 1));
        await Assert.ThrowsAsync<RequestTooLargeException>(() => client.CallAsync<EmptyResult>("tracking.begin", huge));
        Assert.Equal(ConnectionState.Connected, client.State);
        await client.CallAsync<EmptyResult>("still.works", new EmptyParams());
    }

    [Theory]
    [InlineData(@"C:\Program Files\Unmark\unmark-service.exe", true)]
    [InlineData(@"c:\x\UNMARK-SERVICE.EXE", true)]
    [InlineData(@"C:\Temp\unmark-service.exe.evil.exe", false)]
    [InlineData(@"C:\Temp\evil.exe", false)]
    [InlineData(@"C:\Temp\xunmark-service.exe", false)]
    public void ImageNameCheck(string path, bool expected) => Assert.Equal(expected, ServerVerifier.IsExpectedImage(path));

    [Theory]
    [InlineData(@"""C:\Program Files\Unmark\0.1.1\unmark-service.exe""", @"C:\Program Files\Unmark\0.1.1\unmark-service.exe")]
    [InlineData(@"""C:\Program Files\Unmark\unmark-service.exe"" --service -x ""y z""", @"C:\Program Files\Unmark\unmark-service.exe")]
    [InlineData(@"C:\Unmark\unmark-service.exe --service", @"C:\Unmark\unmark-service.exe")]
    [InlineData(@"C:\Unmark\unmark-service.exe", @"C:\Unmark\unmark-service.exe")]
    [InlineData(@"C:\Program Files\Unmark\unmark-service.exe", @"C:\Program")] // unquoted: up to the first space
    [InlineData("", null)]
    [InlineData(null, null)]
    [InlineData(@"""", null)]
    [InlineData(@"""""", null)]
    [InlineData(@"""C:\Unmark\unmark-service.exe", null)]
    [InlineData(@" C:\Unmark\unmark-service.exe", null)]
    [InlineData("unmark-service.exe", null)]
    [InlineData(@"""unmark-service.exe""", null)]
    [InlineData(@"C:\a""b""\unmark-service.exe", null)]
    public void ServiceBinaryPathIsParsedStrictly(string? binaryPath, string? expected) =>
        Assert.Equal(expected, ServerVerifier.ImageFromServiceBinaryPath(binaryPath));

    private const uint ServerPid = 4242;
    private const string ServiceBinary = @"""C:\Program Files\Unmark\0.1.1\unmark-service.exe""";

    // An elevated client: the process and its token are readable.
    private static readonly ServerFacts ReadableProcess = new(
        ServerPid, @"C:\Program Files\Unmark\0.1.1\unmark-service.exe", "S-1-5-18", ServerPid, ServiceBinary, "LocalSystem");

    // A standard or UAC-filtered client: OpenProcess is denied, the SCM answers.
    private static readonly ServerFacts AccessDenied = ReadableProcess with { ProcessImage = null, ProcessUserSid = null };

    [Fact]
    public void ServerCheckAcceptsTheRegisteredService()
    {
        ServerVerifier.Evaluate(ReadableProcess);
        ServerVerifier.Evaluate(ReadableProcess with { ProcessUserSid = null }); // token unreadable: the SCM account decides
        ServerVerifier.Evaluate(AccessDenied);
        ServerVerifier.Evaluate(AccessDenied with { ServiceBinaryPath = @"""C:\Program Files\Unmark\0.1.1\UNMARK-SERVICE.EXE"" --service" });
        ServerVerifier.Evaluate(AccessDenied with { ServiceAccount = "localsystem" });
    }

    [Fact]
    public void ServerCheckRejectsWhatTheScmDoesNotVouchFor()
    {
        (string Reason, ServerFacts Facts)[] rejected =
        [
            ("squatter, process readable", ReadableProcess with { ServicePid = ServerPid + 1 }),
            ("squatter, access denied", AccessDenied with { ServicePid = ServerPid + 1 }),
            ("service not running", AccessDenied with { ServicePid = null }),
            ("process image is not unmark-service.exe", ReadableProcess with { ProcessImage = @"C:\Users\me\Downloads\evil.exe" }),
            ("process token is not LocalSystem", ReadableProcess with { ProcessUserSid = "S-1-5-21-1-2-3-1001" }),
            ("token unreadable, SCM account is not LocalSystem",
                ReadableProcess with { ProcessUserSid = null, ServiceAccount = @"NT AUTHORITY\LocalService" }),
            ("access denied, SCM image is not unmark-service.exe",
                AccessDenied with { ServiceBinaryPath = @"""C:\Program Files\Other\other-service.exe""" }),
            ("access denied, SCM image is a lookalike",
                AccessDenied with { ServiceBinaryPath = @"""C:\Program Files\Unmark\unmark-service.exe.evil.exe""" }),
            ("access denied, SCM account is not LocalSystem", AccessDenied with { ServiceAccount = @"NT AUTHORITY\LocalService" }),
            ("access denied, SCM account is empty", AccessDenied with { ServiceAccount = "" }),
            ("access denied, SCM account unknown", AccessDenied with { ServiceAccount = null }),
            ("access denied, unterminated quote", AccessDenied with { ServiceBinaryPath = @"""C:\Program Files\Unmark\unmark-service.exe" }),
            ("access denied, unquoted path with spaces", AccessDenied with { ServiceBinaryPath = @"C:\Program Files\Unmark\unmark-service.exe" }),
            ("access denied, relative path", AccessDenied with { ServiceBinaryPath = "unmark-service.exe" }),
            ("access denied, SCM binary path unknown", AccessDenied with { ServiceBinaryPath = null }),
        ];
        foreach (var (reason, facts) in rejected)
        {
            Assert.True(Record.Exception(() => ServerVerifier.Evaluate(facts)) is ServerIdentityException, reason);
        }
    }

    [Fact]
    public void AccessDeniedWithoutTheRegisteredServiceAnchorIsRejected()
    {
        // Valid-looking SCM facts prove nothing without the PID anchor.
        Assert.Throws<ServerIdentityException>(() => ServerVerifier.Evaluate(AccessDenied, requireRegisteredService: false));
        Assert.Throws<ServerIdentityException>(() =>
            ServerVerifier.Evaluate(AccessDenied with { ServicePid = null }, requireRegisteredService: false));
        // Nor can the SCM account vouch for a readable process whose token is not readable.
        Assert.Throws<ServerIdentityException>(() =>
            ServerVerifier.Evaluate(ReadableProcess with { ProcessUserSid = null }, requireRegisteredService: false));
        // Image and token readable: decided from the process alone.
        ServerVerifier.Evaluate(ReadableProcess with { ServicePid = null }, requireRegisteredService: false);
    }

    [Theory]
    [InlineData(4u, ServerPid, ServerPid)]   // SERVICE_RUNNING
    [InlineData(4u, 0u, null)]               // running without a process: nothing to trust
    [InlineData(1u, ServerPid, null)]        // SERVICE_STOPPED
    [InlineData(2u, ServerPid, null)]        // SERVICE_START_PENDING: may not own its pipe yet
    [InlineData(3u, ServerPid, null)]        // SERVICE_STOP_PENDING
    [InlineData(5u, ServerPid, null)]        // SERVICE_CONTINUE_PENDING
    [InlineData(6u, ServerPid, null)]        // SERVICE_PAUSE_PENDING
    [InlineData(7u, ServerPid, null)]        // SERVICE_PAUSED
    public void OnlyARunningServiceAnchorsThePipe(uint state, uint pid, uint? expected) =>
        Assert.Equal(expected, ServerVerifier.RunningServicePid(state, pid));

    [Theory]
    [InlineData("LocalSystem", true)]
    [InlineData("localsystem", true)]
    [InlineData(@".\LocalSystem", true)]
    [InlineData(@"NT AUTHORITY\SYSTEM", true)]
    [InlineData(@"nt authority\system", true)]
    [InlineData(@"NT AUTHORITY\LocalService", false)]
    [InlineData(@"NT AUTHORITY\NetworkService", false)]
    [InlineData(@".\Administrator", false)]
    [InlineData("SYSTEM", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void LocalSystemSpellingsMatchTheNativeClient(string? account, bool expected) =>
        Assert.Equal(expected, ServerVerifier.IsLocalSystemAccount(account));

    [Theory]
    [InlineData(1u, WindowsServiceState.Stopped)]
    [InlineData(2u, WindowsServiceState.StartPending)]
    [InlineData(3u, WindowsServiceState.StopPending)]
    [InlineData(4u, WindowsServiceState.Running)]
    [InlineData(5u, WindowsServiceState.ContinuePending)]
    [InlineData(6u, WindowsServiceState.PausePending)]
    [InlineData(7u, WindowsServiceState.Paused)]
    [InlineData(0u, WindowsServiceState.Unknown)]
    [InlineData(8u, WindowsServiceState.Unknown)]
    [InlineData(99u, WindowsServiceState.Unknown)]
    public void MapsScmServiceStates(uint currentState, WindowsServiceState expected) =>
        Assert.Equal(expected, ServerVerifier.ServiceStateFromStatus(currentState));
}
