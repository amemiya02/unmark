using System.Text.Json;
using Unmark.Client;

namespace Unmark.App.Tests;

public class DtoTests
{
    private const string Prov = """{"attribution":"process","confidence":"high","excluded":false,"firstSeen":"2026-03-01T10:15:30.1234567Z","lastSeen":"2026-03-01T10:15:31.0000000Z","pid":4321,"exclusionReason":null}""";

    [Fact]
    public void SessionSummary_WithCounts()
    {
        var s = UnmarkJson.Deserialize<SessionSummary>("""
            {"sessionId":12,"uuid":"6f1b2c3d-0000-4000-8000-000000000001","displayName":"7-Zip 24.08","productName":"7-Zip",
             "publisher":"Igor Pavlov","productVersion":"24.08","installLocation":"C:\\Program Files\\7-Zip","state":"partially_uninstalled",
             "startedAt":"2026-03-01T10:15:30.1234567Z","endedAt":null,
             "counts":{"files":120,"directories":14,"registryKeys":30,"registryValues":88,"system":2,"excluded":5,"processes":3}}
            """);
        Assert.Equal(12, s.SessionId);
        Assert.Equal("partially_uninstalled", s.State);
        Assert.Equal(@"C:\Program Files\7-Zip", s.InstallLocation);
        Assert.Null(s.EndedAt);
        Assert.Equal(new DateTimeOffset(2026, 3, 1, 10, 15, 30, TimeSpan.Zero).AddTicks(1234567), s.StartedAt);
        Assert.Equal(88, s.Counts!.RegistryValues);
    }

    [Fact]
    public void SessionDetail_FlatWithProcessesAndStats()
    {
        var d = UnmarkJson.Deserialize<SessionDetail>("""
            {"sessionId":3,"uuid":"u","displayName":"Foo","productName":"","publisher":"","productVersion":"","installLocation":"",
             "state":"completed","startedAt":"2026-03-01T10:00:00.0000000Z","endedAt":"2026-03-01T10:05:00.0000000Z",
             "msiProductCode":"{AAAA}","uninstallString":"msiexec /x {AAAA}","quietUninstallString":"","uninstallKeyPath":"",
             "installerPath":"C:\\dl\\setup.exe","installerSha256":"ab","userSid":"S-1-5-21-1","etwEventsLost":0,"etwBuffersLost":2,
             "errorMessage":"","stats":{"filesCreated":5},
             "processes":[{"pid":10,"parentPid":null,"imagePath":"C:\\dl\\setup.exe","commandLine":"setup.exe /S",
               "startedAt":"2026-03-01T10:00:01.0000000Z","endedAt":null,"isRoot":true,"isBroker":false,"exitCode":null}]}
            """);
        Assert.Equal("{AAAA}", d.MsiProductCode);
        Assert.Equal(2, d.EtwBuffersLost);
        Assert.Equal(5, d.Stats!.Value.GetProperty("filesCreated").GetInt32());
        var p = Assert.Single(d.Processes!);
        Assert.True(p.IsRoot);
        Assert.Null(p.ParentPid);
        Assert.Null(p.ExitCode);
    }

    [Fact]
    public void FileArtifactPage_WithNullsAndProvenance()
    {
        var page = UnmarkJson.Deserialize<PagedResult<FileArtifact>>("""
            {"items":[
              {"id":1,"path":"C:\\Program Files\\Foo\\foo.exe","stream":null,"op":"created","isDirectory":false,
               "sha256":"@@SHA@@","size":1048576,"mtime":"2026-03-01T10:01:00.0000000Z","attributes":32,
               "isReparsePoint":false,"reparseTag":null,"reparseTarget":null,"hardLinkCount":1,"renamedFrom":null,
               "renamedOriginModified":false,"quarantined":false,"provenance":@@PROV@@},
              {"id":2,"path":"C:\\Users\\a\\AppData\\Local\\Temp\\x.tmp","stream":null,"op":"deleted","isDirectory":false,
               "sha256":null,"size":null,"mtime":null,"attributes":null,"isReparsePoint":false,"reparseTag":null,
               "reparseTarget":null,"hardLinkCount":null,"renamedFrom":"C:\\old.dat","renamedOriginModified":true,"quarantined":true,
               "provenance":{"attribution":"unattributed","confidence":"low","excluded":true,"exclusionReason":"temp noise","firstSeen":null,"lastSeen":null,"pid":null}}
            ],"total":2}
            """.Replace("@@PROV@@", Prov).Replace("@@SHA@@", new string('a', 64)));
        Assert.Equal(2, page.Total);
        var a = page.Items![0];
        Assert.Equal(1048576, a.Size);
        Assert.Equal("process", a.Provenance!.Attribution);
        Assert.Equal(4321, a.Provenance.Pid);
        var b = page.Items[1];
        Assert.True(b.Provenance!.Excluded);
        Assert.Equal("temp noise", b.Provenance.ExclusionReason);
        Assert.Null(b.Provenance.FirstSeen);
        Assert.True(b.RenamedOriginModified);
        Assert.True(b.Quarantined);
    }

    [Fact]
    public void RegistryArtifact_ValueTypes()
    {
        var page = UnmarkJson.Deserialize<PagedResult<RegistryArtifact>>("""
            {"items":[{"id":5,"hive":"HKLM","subkey":"SOFTWARE\\Foo","path":"HKLM\\SOFTWARE\\Foo","kind":"value","valueName":"Version","view":64,"op":"modified",
              "before":{"type":"REG_SZ","typeId":1,"size":8,"data":"MQAuADAAAAA=","display":"1.0"},
              "after":{"type":"REG_DWORD","typeId":4,"size":4,"data":"BAAAAA==","display":"0x00000004 (4)","number":4},
              "provenance":@@PROV@@},
             {"id":6,"hive":"HKU","subkey":"S-1-5-21-1\\Software\\Foo","path":"HKU\\S-1-5-21-1\\Software\\Foo","kind":"key","valueName":null,"view":32,"op":"created",
              "before":null,"after":{"type":"REG_MULTI_SZ","typeId":7,"size":10,"data":"AA==","display":"a | b","items":["a","b"]},
              "provenance":@@PROV@@},
             {"id":7,"hive":"HKLM","subkey":"S","path":"HKLM\\S","kind":"value","valueName":"Big","view":64,"op":"created","before":null,
              "after":{"type":"REG_QWORD","typeId":11,"size":8,"data":"AAAAAAAAAIA=","display":"0x8000000000000000 (9223372036854775808)","number":9223372036854775808},
              "provenance":@@PROV@@}],"total":3}
            """.Replace("@@PROV@@", Prov).Replace("@@SHA@@", new string('a', 64)));
        var a = page.Items![0];
        Assert.Equal("Version", a.ValueName);
        Assert.Equal("1.0", a.Before!.Display);
        Assert.Equal(4UL, a.After!.Number);
        Assert.Equal(4u, a.After.TypeId);
        Assert.Equal(["a", "b"], page.Items[1].After!.Items);
        Assert.Equal(32, page.Items[1].View);
        Assert.Null(page.Items[1].ValueName);
        Assert.Equal(9223372036854775808UL, page.Items[2].After!.Number);
    }

    [Fact]
    public void SystemArtifact_FreeFormBeforeAfter()
    {
        var page = UnmarkJson.Deserialize<PagedResult<SystemArtifact>>("""
            {"items":[{"id":9,"type":"scheduled_task","identifier":"\\Foo\\Updater","op":"created","before":null,"after":{"path":"\\Foo\\Updater","enabled":true},"provenance":@@PROV@@}],"total":1}
            """.Replace("@@PROV@@", Prov).Replace("@@SHA@@", new string('a', 64)));
        var s = page.Items![0];
        Assert.Equal("scheduled_task", s.Type);
        Assert.True(s.After!.Value.GetProperty("enabled").GetBoolean());
        Assert.Null(s.Before);
    }

    [Fact]
    public void UninstallPlan_ParsesItemsAndIgnoresUnknownMembers()
    {
        var plan = UnmarkJson.Deserialize<UninstallPlan>("""
            {"runId":4,"sessionId":3,"summary":{"total":3,"requiresConfirmation":1,"byStage":{"1":1,"3":2},"estimatedQuarantineBytes":2048},
             "items":[
              {"itemId":1,"stage":1,"category":"uninstaller","action":"run_uninstaller","target":"msiexec /x {A}","artifactId":null,"reason":"vendor uninstaller",
               "flags":[],"requiresConfirmation":false,"defaultSelected":true,"quarantine":false,"confidence":"high","data":{"kind":"msi"}},
              {"itemId":2,"stage":3,"category":"file","action":"delete_file","target":"C:\\Program Files\\Foo\\foo.dll","artifactId":17,"reason":"created by install",
               "flags":["modified_since_install","shared_component"],"requiresConfirmation":true,"defaultSelected":false,"quarantine":true,"confidence":"medium","data":{}},
              {"itemId":3,"stage":3,"category":"registry","action":"delete_registry_key","target":"HKLM\\SOFTWARE\\Foo","artifactId":18,"reason":"","flags":["low_confidence"],
               "requiresConfirmation":false,"defaultSelected":true,"quarantine":true,"confidence":"low","futureField":1}]}
            """);
        Assert.Equal(4, plan.RunId);
        Assert.Equal(3, plan.Items!.Count);
        Assert.Equal(2048, plan.Summary!.EstimatedQuarantineBytes);
        Assert.Equal(1, plan.Summary.RequiresConfirmation);
        Assert.Null(plan.Items[0].ArtifactId);
        var i = plan.Items[1];
        Assert.True(i.RequiresConfirmation);
        Assert.False(i.DefaultSelected);
        Assert.Equal(["modified_since_install", "shared_component"], i.Flags);
        Assert.Equal(17, i.ArtifactId);
    }

    [Fact]
    public void RunStatus_WithPendingPrompt()
    {
        var st = UnmarkJson.Deserialize<RunStatus>("""
            {"runId":4,"sessionId":3,"state":"awaiting_input","currentStage":3,"progress":{"done":2,"total":9},"rebootRequired":false,
             "results":[{"itemId":1,"outcome":"success","message":"done","quarantineEntryId":null},{"itemId":2,"outcome":"scheduled_reboot","message":"in use","quarantineEntryId":55}],
             "pendingPrompt":{"promptId":7,"kind":"locked_files","paths":["C:\\Program Files\\Foo\\foo.dll"],
               "processes":[{"pid":900,"name":"foo.exe","appType":"main_window","serviceName":null,"restartable":true}],
               "options":["close_apps","skip","schedule_reboot","cancel"]}}
            """);
        Assert.Equal(RunStates.AwaitingInput, st.State);
        Assert.False(RunStates.IsTerminal(st.State));
        Assert.Equal(9, st.Progress!.Total);
        Assert.Equal(55, st.Results![1].QuarantineEntryId);
        var p = st.PendingPrompt!;
        Assert.Equal(7, p.PromptId);
        Assert.Equal("foo.exe", p.Processes![0].Name);
        Assert.True(p.Processes[0].Restartable);
        Assert.Contains("schedule_reboot", p.Options!);
    }

    [Fact]
    public void RunStatus_NullPendingPrompt()
    {
        var st = UnmarkJson.Deserialize<RunStatus>(
            """{"runId":1,"sessionId":1,"state":"completed","currentStage":5,"progress":{"done":1,"total":1},"rebootRequired":true,"results":[],"pendingPrompt":null}""");
        Assert.Null(st.PendingPrompt);
        Assert.True(st.RebootRequired);
        Assert.True(RunStates.IsTerminal(st.State));
    }

    [Fact]
    public void LeftoverFindings()
    {
        var r = UnmarkJson.Deserialize<ScanResult>("""
            {"findings":[{"findingId":1,"path":"C:\\ProgramData\\Foo","kind":"directory","confidence":"medium","score":55,"signals":["name_match","publisher_match"],"sizeBytes":4096,"lastWrite":"2026-02-01T00:00:00.0000000Z"},
                         {"findingId":2,"path":"HKLM\\SOFTWARE\\Foo","kind":"registry_key","confidence":"low","score":20,"signals":[],"sizeBytes":null,"lastWrite":null}]}
            """);
        Assert.Equal(2, r.Findings!.Count);
        Assert.Equal(55, r.Findings[0].Score);
        Assert.Equal(["name_match", "publisher_match"], r.Findings[0].Signals);
        Assert.Null(r.Findings[1].SizeBytes);
    }

    [Fact]
    public void QuarantineList_WithTotalBytes()
    {
        var q = UnmarkJson.Deserialize<QuarantineList>("""
            {"items":[{"entryId":3,"uuid":"abc","sessionId":12,"runId":null,"kind":"registry_tree","originalIdentifier":"HKLM\\SOFTWARE\\Foo","sizeBytes":512,
              "createdAt":"2026-03-02T00:00:00.0000000Z","expiresAt":"2026-03-23T00:00:00.0000000Z","state":"stored"}],"total":1,"totalBytes":512}
            """);
        Assert.Equal(512, q.TotalBytes);
        Assert.Equal("registry_tree", q.Items![0].Kind);
        Assert.Null(q.Items[0].RunId);
        Assert.Equal(12, q.Items[0].SessionId);
    }

    [Fact]
    public void AuditQuery_ChainValidAndDetail()
    {
        var a = UnmarkJson.Deserialize<AuditQueryResult>("""
            {"items":[{"id":1,"ts":"2026-03-02T00:00:00.0000000Z","sessionId":null,"runId":4,"stage":3,"actorSid":"S-1-5-18","action":"uninstall.delete_file","target":"C:\\x","outcome":"failure",
               "detail":{"error":"locked"},"rowHash":"deadbeef"},
              {"id":2,"ts":"2026-03-02T00:00:01.0000000Z","sessionId":null,"runId":null,"stage":null,"actorSid":"","action":"service.start","target":"","outcome":"info","detail":null,"rowHash":"cafe"}],
             "total":2,"chainValid":true}
            """);
        Assert.True(a.ChainValid);
        Assert.Equal("locked", a.Items![0].Detail!.Value.GetProperty("error").GetString());
        Assert.Null(a.Items[1].Stage);
    }

    [Fact]
    public void AuditQuery_ChainValidNull()
    {
        Assert.Null(UnmarkJson.Deserialize<AuditQueryResult>("""{"items":[],"total":0,"chainValid":null}""").ChainValid);
    }

    [Fact]
    public void SystemStatusAndPing()
    {
        var st = UnmarkJson.Deserialize<SystemStatus>("""
            {"uptimeSeconds":3600,"activeSessions":[],"activeRuns":[4],"database":{"schemaVersion":3,"auditChainValid":true},"vault":{"entries":2,"bytes":1024},"etwAvailable":true}
            """);
        Assert.Equal(3600, st.UptimeSeconds);
        Assert.Equal([4L], st.ActiveRuns);
        Assert.True(st.Database!.AuditChainValid);
        var ping = UnmarkJson.Deserialize<PingResult>(
            """{"protocolVersion":1,"serviceVersion":"0.4.2","serverTime":"2026-03-01T10:15:30.1234567Z","clientAuthorized":false,"clientIsAdmin":true}""");
        Assert.Equal(1, ping.ProtocolVersion);
        Assert.False(ping.ClientAuthorized);
        Assert.True(ping.ClientIsAdmin);
    }

    [Fact]
    public void PingWithoutOptionalFlags()
    {
        var ping = UnmarkJson.Deserialize<PingResult>("""{"protocolVersion":1,"serviceVersion":"1","serverTime":"2026-03-01T10:15:30.1234567Z"}""");
        Assert.Null(ping.ClientAuthorized);
    }

    [Fact]
    public void Notifications_AllFourKinds()
    {
        static object? P(string method, string json) =>
            ServerEvents.TryParse(new RpcNotification(method, JsonDocument.Parse(json).RootElement));

        var t = Assert.IsType<TrackingProgress>(P("event.trackingProgress",
            """{"sessionId":2,"phase":"usn","message":"reading journal","percent":null,"processCount":3,"eventsLost":0}"""));
        Assert.Equal("usn", t.Phase);
        Assert.Null(t.Percent);

        var pr = Assert.IsType<PromptEvent>(P("event.prompt",
            """{"runId":4,"promptId":9,"kind":"locked_files","paths":["C:\\a"],"processes":[{"pid":1,"name":"a.exe"}],"options":["skip","cancel"]}"""));
        Assert.Equal(4, pr.RunId);
        Assert.Equal(9, pr.ToPrompt().PromptId);

        var rc = Assert.IsType<RunCompleted>(P("event.runCompleted", """{"runId":4,"state":"completed_with_warnings","rebootRequired":true}"""));
        Assert.True(rc.RebootRequired);

        Assert.Null(P("event.somethingNew", "{}"));
        Assert.Null(P("event.runCompleted", "[]"));
    }

    [Fact]
    public void ExecuteAndPurgeAndRestoreResults()
    {
        Assert.Equal("running", UnmarkJson.Deserialize<ExecuteResult>("""{"runId":1,"state":"running"}""").State);
        Assert.Equal(1024, UnmarkJson.Deserialize<PurgeResult>("""{"purged":3,"bytesFreed":1024}""").BytesFreed);
        var r = UnmarkJson.Deserialize<RestoreResult>("""{"results":[{"entryId":1,"outcome":"success"},{"entryId":2,"outcome":"failure","message":"exists"}]}""");
        Assert.Equal("exists", r.Results![1].Message);
    }
}

public class RunStatusLeftoverTests
{
    [Fact]
    public void RunStatus_AcceptsOptionalLeftovers()
    {
        var st = UnmarkJson.Deserialize<RunStatus>("""
            {"runId":1,"sessionId":1,"state":"completed","currentStage":5,"progress":{"done":1,"total":1},"rebootRequired":false,"results":[],
             "leftovers":[{"findingId":1,"path":"C:\\x","kind":"file","confidence":"low","score":10,"signals":[]}],"leftoversError":null}
            """);
        Assert.Single(st.Leftovers!);
    }

    [Fact]
    public void SystemStatus_NullVaultFieldsForStandardUsers_AndDegraded()
    {
        var st = UnmarkJson.Deserialize<SystemStatus>("""
            {"uptimeSeconds":5,"activeSessions":[],"activeRuns":[7],"database":{"schemaVersion":3,"auditChainValid":true},
             "vault":{"entries":null,"bytes":null},"etwAvailable":true,"degraded":"audit key unavailable"}
            """);
        Assert.Null(st.Vault!.Entries);
        Assert.Null(st.Vault.Bytes);
        Assert.Equal("audit key unavailable", st.Degraded);
        var admin = UnmarkJson.Deserialize<SystemStatus>("""{"vault":{"entries":4,"bytes":1024}}""");
        Assert.Equal(4, admin.Vault!.Entries);
        Assert.Null(admin.Degraded);
    }

    [Fact]
    public void RunStatus_WithErrorAndLeftoversError()
    {
        var st = UnmarkJson.Deserialize<RunStatus>("""
            {"runId":9,"sessionId":2,"state":"failed","currentStage":3,"rebootRequired":false,"results":[],
             "pendingPrompt":null,"error":"vendor uninstaller exited with 1603","leftoversError":"scan aborted"}
            """);
        Assert.Equal("vendor uninstaller exited with 1603", st.Error);
        Assert.Equal("scan aborted", st.LeftoversError);
        Assert.Null(UnmarkJson.Deserialize<RunStatus>("""{"runId":1}""").Error);
    }

    [Fact]
    public void TrackingProgress_BaselineAndChainError()
    {
        var tp = UnmarkJson.Deserialize<TrackingProgress>("""{"sessionId":1,"phase":"tracing","trackedAlive":false,"etw":false,"processCount":2}""");
        Assert.False(tp.TrackedAlive);
        Assert.False(tp.Etw);
        var begin = UnmarkJson.Deserialize<TrackingBeginResult>("""{"sessionId":1,"baseline":{"etw":true,"usn":false}}""");
        Assert.True(begin.Baseline!.Etw);
        Assert.False(begin.Baseline.Usn);
        var audit = UnmarkJson.Deserialize<AuditQueryResult>("""{"items":[],"total":0,"chainValid":false,"chainError":"row 5 hash mismatch"}""");
        Assert.Equal("row 5 hash mismatch", audit.ChainError);
    }

    private static PlanItem Item(long id, int stage = 3, string action = "delete", bool confirm = false, bool def = true, bool quarantine = true) =>
        new(ItemId: id, Stage: stage, Action: action, RequiresConfirmation: confirm, DefaultSelected: def, Quarantine: quarantine);

    [Fact]
    public void PlanSelection_ConfirmedDeclinedAndRestorability()
    {
        var def = Item(1);
        var defUnchecked = Item(2);
        var confirmChecked = Item(3, confirm: true, def: false);
        var confirmUnchecked = Item(4, confirm: true, def: false);
        var nonDefaultChecked = Item(5, def: false);
        var skip = Item(6, action: "skip");
        var vendor = Item(7, stage: 1, quarantine: false);
        var noQuarantine = Item(8, quarantine: false);

        var r = PlanSelection.Compute(
        [
            (def, true), (defUnchecked, false), (confirmChecked, true), (confirmUnchecked, false),
            (nonDefaultChecked, true), (skip, true), (vendor, true), (noQuarantine, true),
        ]);

        Assert.Equal([3L, 5L], r.Confirmed.Order().ToArray());
        Assert.Equal([2L], r.Declined);
        Assert.DoesNotContain(6L, r.Confirmed);
        Assert.Equal([1L, 3L, 5L, 7L, 8L], r.ToProcess.Select(i => i.ItemId).Order().ToArray());
        Assert.Equal([7L, 8L], r.NonRestorable.Select(i => i.ItemId).Order().ToArray());
    }

    [Fact]
    public void PlanSelection_InitialStateAndSkip()
    {
        Assert.True(PlanSelection.InitiallySelected(Item(1)));
        Assert.False(PlanSelection.InitiallySelected(Item(2, confirm: true)));
        Assert.False(PlanSelection.InitiallySelected(Item(3, def: false)));
        Assert.False(PlanSelection.InitiallySelected(Item(4, action: "skip")));
        Assert.True(PlanSelection.IsSkip(Item(5, action: "SKIP")));
    }

    [Theory]
    [InlineData("LocalSystem", true)]
    [InlineData("localsystem", true)]
    [InlineData("NT AUTHORITY\\LocalService", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void ServiceAccountCheck(string? name, bool expected) => Assert.Equal(expected, ServerVerifier.IsLocalSystemAccount(name));
}
