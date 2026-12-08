using System.Text.Json;

namespace Unmark.Client;

// Enumerations are kept as the wire strings (forward compatible). Constants below avoid typos.

public static class SessionStates
{
    public const string Tracking = "tracking", Reconciling = "reconciling", Completed = "completed", Failed = "failed",
        Cancelled = "cancelled", Uninstalling = "uninstalling", Uninstalled = "uninstalled",
        PartiallyUninstalled = "partially_uninstalled";
    public static readonly string[] All =
        [Tracking, Reconciling, Completed, Failed, Cancelled, Uninstalling, Uninstalled, PartiallyUninstalled];
}

public static class RunStates
{
    public const string Planned = "planned", Running = "running", AwaitingInput = "awaiting_input", Completed = "completed",
        CompletedWithWarnings = "completed_with_warnings", Failed = "failed", Cancelled = "cancelled", RolledBack = "rolled_back";
    public static bool IsTerminal(string? s) =>
        s is Completed or CompletedWithWarnings or Failed or Cancelled or RolledBack;
}

public static class ArtifactCategories
{
    public const string File = "file", Registry = "registry", System = "system", Process = "process";
}

public static class PromptDecisions
{
    public const string CloseApps = "close_apps", RestartExplorer = "restart_explorer", Skip = "skip",
        ScheduleReboot = "schedule_reboot", Cancel = "cancel";
}

public sealed record Provenance(
    string Attribution = "unattributed",
    string Confidence = "low",
    int? Pid = null,
    bool Excluded = false,
    string? ExclusionReason = null,
    DateTimeOffset? FirstSeen = null,
    DateTimeOffset? LastSeen = null);

public sealed record ArtifactCounts(
    int Files = 0, int Directories = 0, int RegistryKeys = 0, int RegistryValues = 0,
    int System = 0, int Excluded = 0, int Processes = 0);

public sealed record ProcessInfo(
    int Pid = 0,
    int? ParentPid = null,
    string ImagePath = "",
    string? CommandLine = null,
    DateTimeOffset StartedAt = default,
    DateTimeOffset? EndedAt = null,
    long? ExitCode = null,
    bool IsRoot = false,
    bool IsBroker = false);

public sealed record SessionSummary(
    long SessionId = 0,
    string Uuid = "",
    string DisplayName = "",
    string? ProductName = null,
    string? Publisher = null,
    string? ProductVersion = null,
    string? InstallLocation = null,
    string State = "",
    DateTimeOffset StartedAt = default,
    DateTimeOffset? EndedAt = null,
    ArtifactCounts? Counts = null);

/// <summary>SessionDetail = SessionSummary members + detail members (flat on the wire).</summary>
public sealed record SessionDetail(
    long SessionId = 0,
    string Uuid = "",
    string DisplayName = "",
    string? ProductName = null,
    string? Publisher = null,
    string? ProductVersion = null,
    string? InstallLocation = null,
    string State = "",
    DateTimeOffset StartedAt = default,
    DateTimeOffset? EndedAt = null,
    ArtifactCounts? Counts = null,
    string? MsiProductCode = null,
    string? UninstallString = null,
    string? QuietUninstallString = null,
    string? UninstallKeyPath = null,
    string? InstallerPath = null,
    string? InstallerSha256 = null,
    string? UserSid = null,
    long EtwEventsLost = 0,
    long EtwBuffersLost = 0,
    string? ErrorMessage = null,
    JsonElement? Stats = null,
    IReadOnlyList<ProcessInfo>? Processes = null);

public sealed record FileArtifact(
    long Id = 0,
    string Path = "",
    string? Stream = null,
    string Op = "",
    bool IsDirectory = false,
    string? Sha256 = null,
    long? Size = null,
    DateTimeOffset? Mtime = null,
    long? Attributes = null,
    bool IsReparsePoint = false,
    long? ReparseTag = null,
    string? ReparseTarget = null,
    long? HardLinkCount = null,
    string? RenamedFrom = null,
    bool RenamedOriginModified = false,
    bool Quarantined = false,
    Provenance? Provenance = null);

public sealed record RegistryValue(
    string Type = "",
    uint TypeId = 0,
    long Size = 0,
    string? Data = null,
    string Display = "",
    IReadOnlyList<string>? Items = null,
    ulong? Number = null);

public sealed record RegistryArtifact(
    long Id = 0,
    string Hive = "",
    string Subkey = "",
    string Path = "",
    string Kind = "",
    string? ValueName = null,
    int View = 64,
    string Op = "",
    RegistryValue? Before = null,
    RegistryValue? After = null,
    Provenance? Provenance = null);

public sealed record SystemArtifact(
    long Id = 0,
    string Type = "",
    string Identifier = "",
    string Op = "",
    JsonElement? Before = null,
    JsonElement? After = null,
    Provenance? Provenance = null);

public sealed record PagedResult<T>(IReadOnlyList<T>? Items = null, long Total = 0);

public sealed record PlanItem(
    long ItemId = 0,
    int Stage = 1,
    string? Category = null,
    string Action = "",
    string Target = "",
    long? ArtifactId = null,
    string? Reason = null,
    IReadOnlyList<string>? Flags = null,
    bool RequiresConfirmation = false,
    bool DefaultSelected = false,
    bool Quarantine = false,
    string? Confidence = null,
    JsonElement? Data = null);

public sealed record PlanSummary(
    int Total = 0, int RequiresConfirmation = 0, JsonElement? ByStage = null, long EstimatedQuarantineBytes = 0);

public sealed record UninstallPlan(
    long RunId = 0, long SessionId = 0, IReadOnlyList<PlanItem>? Items = null, PlanSummary? Summary = null);

public sealed record ItemResult(long ItemId = 0, string Outcome = "", string? Message = null, long? QuarantineEntryId = null);

public sealed record LockingProcess(
    int Pid = 0, string Name = "", string? AppType = null, string? ServiceName = null, bool Restartable = false);

public sealed record Prompt(
    long PromptId = 0,
    string Kind = "",
    IReadOnlyList<LockingProcess>? Processes = null,
    IReadOnlyList<string>? Paths = null,
    IReadOnlyList<string>? Options = null);

public sealed record RunProgress(int Done = 0, int Total = 0);

public sealed record RunStatus(
    long RunId = 0,
    long SessionId = 0,
    string State = "",
    int CurrentStage = 0,
    RunProgress? Progress = null,
    bool RebootRequired = false,
    IReadOnlyList<ItemResult>? Results = null,
    Prompt? PendingPrompt = null,
    // Not in the schema: the engine stores "leftovers"/"leftoversError" in the run result (pipeline.cpp);
    // accepted here if the service passes them through.
    IReadOnlyList<LeftoverFinding>? Leftovers = null,
    string? LeftoversError = null,
    // Why a failed run failed (uninstall.status "error").
    string? Error = null);

public sealed record LeftoverFinding(
    long FindingId = 0,
    string Path = "",
    string Kind = "",
    string Confidence = "low",
    int Score = 0,
    IReadOnlyList<string>? Signals = null,
    long? SizeBytes = null,
    DateTimeOffset? LastWrite = null);

public sealed record QuarantineEntry(
    long EntryId = 0,
    string Uuid = "",
    long? SessionId = null,
    long? RunId = null,
    string Kind = "",
    string OriginalIdentifier = "",
    long SizeBytes = 0,
    DateTimeOffset CreatedAt = default,
    DateTimeOffset ExpiresAt = default,
    string State = "");

public sealed record AuditEntry(
    long Id = 0,
    DateTimeOffset Ts = default,
    long? SessionId = null,
    long? RunId = null,
    int? Stage = null,
    string? ActorSid = null,
    string Action = "",
    string? Target = null,
    string Outcome = "",
    JsonElement? Detail = null,
    string RowHash = "");

// ---- results of individual methods -----------------------------------------------------------

public sealed record PingResult(
    int ProtocolVersion = 0, string ServiceVersion = "", DateTimeOffset ServerTime = default,
    bool? ClientAuthorized = null, bool? ClientIsAdmin = null);

public sealed record DatabaseStatus(int SchemaVersion = 0, bool AuditChainValid = false);
/// <summary>Both fields are null for non-administrators (the server does not disclose vault contents to them).</summary>
public sealed record VaultStatus(long? Entries = null, long? Bytes = null);

public sealed record SystemStatus(
    long UptimeSeconds = 0,
    IReadOnlyList<SessionSummary>? ActiveSessions = null,
    IReadOnlyList<long>? ActiveRuns = null,
    DatabaseStatus? Database = null,
    VaultStatus? Vault = null,
    bool? EtwAvailable = null,
    // Present when the audit key is unavailable and mutations are disabled.
    string? Degraded = null);

public sealed record SubscribeResult(IReadOnlyList<string>? Subscribed = null);

public sealed record BaselineInfo(bool Etw = false, bool Usn = false);
public sealed record TrackingBeginResult(long SessionId = 0, string Uuid = "", DateTimeOffset StartedAt = default, BaselineInfo? Baseline = null);
public sealed record AttachResult(bool Attached = false, string? ImagePath = null);
public sealed record EmptyResult();

public sealed record ExecuteResult(long RunId = 0, string State = "");
public sealed record ScanResult(IReadOnlyList<LeftoverFinding>? Findings = null);
public sealed record RemoveResult(IReadOnlyList<ItemResult>? Results = null);

public sealed record QuarantineList(IReadOnlyList<QuarantineEntry>? Items = null, long Total = 0, long TotalBytes = 0);
public sealed record RestoreItemResult(long EntryId = 0, string Outcome = "", string? Message = null);
public sealed record RestoreResult(IReadOnlyList<RestoreItemResult>? Results = null);
public sealed record PurgeResult(long Purged = 0, long BytesFreed = 0);

public sealed record AuditQueryResult(IReadOnlyList<AuditEntry>? Items = null, long Total = 0, bool? ChainValid = null, string? ChainError = null);
public sealed record LocksQueryResult(IReadOnlyList<LockingProcess>? Processes = null, bool RebootRequired = false);

// ---- notifications ---------------------------------------------------------------------------

public sealed record TrackingProgress(
    long SessionId = 0, string Phase = "", string? Message = null, int? Percent = null,
    int ProcessCount = 0, long EventsLost = 0, bool? TrackedAlive = null, bool? Etw = null);

public sealed record UninstallProgress(
    long RunId = 0, int Stage = 0, long? ItemId = null, string? Message = null, int Done = 0, int Total = 0);

/// <summary>event.prompt = Prompt members + runId.</summary>
public sealed record PromptEvent(
    long RunId = 0,
    long PromptId = 0,
    string Kind = "",
    IReadOnlyList<LockingProcess>? Processes = null,
    IReadOnlyList<string>? Paths = null,
    IReadOnlyList<string>? Options = null)
{
    public Prompt ToPrompt() => new(PromptId, Kind, Processes, Paths, Options);
}

public sealed record RunCompleted(long RunId = 0, string State = "", bool RebootRequired = false);

// ---- request parameters ----------------------------------------------------------------------

public sealed record EmptyParams();
public sealed record PingParams(string? ClientVersion = null);
public sealed record SubscribeParams(IReadOnlyList<string>? Topics = null);

public sealed record TrackingBeginParams(
    string DisplayName, string? InstallerPath = null, string? ExpectedProductName = null,
    string? ExpectedPublisher = null, string? InstallLocationHint = null, bool? CaptureEtw = null,
    IReadOnlyList<string>? Volumes = null);
public sealed record AttachProcessParams(long SessionId, int Pid);
public sealed record TrackingEndParams(long SessionId, int? SettleMilliseconds = null);
public sealed record SessionIdParams(long SessionId);

public sealed record SessionsListParams(string? State = null, string? Search = null, int? Offset = null, int? Limit = null);
public sealed record SessionsArtifactsParams(
    long SessionId, string Category, bool? IncludeExcluded = null, int? Offset = null, int? Limit = null);

public sealed record PlanOptions(
    bool? RunOfficialUninstaller = null, bool? PreferQuietUninstall = null, long? QuarantineMaxFileBytes = null,
    bool? IncludeLeftoverScan = null, int? RetentionDays = null);
public sealed record UninstallPlanParams(long SessionId, PlanOptions? Options = null);

public sealed record ExecuteOptions(
    string? LockingApps = null, bool? AllowRebootCleanup = null, bool? SkipOfficialUninstaller = null,
    int? UninstallerTimeoutSeconds = null);
public sealed record UninstallExecuteParams(
    long RunId, IReadOnlyList<long>? ConfirmedItemIds = null, IReadOnlyList<long>? DeclinedItemIds = null,
    ExecuteOptions? Options = null);
public sealed record RunIdParams(long RunId);
public sealed record UninstallRespondParams(long RunId, long PromptId, string Decision);

public sealed record LeftoversRemoveParams(long SessionId, IReadOnlyList<long> FindingIds);

public sealed record QuarantineListParams(
    long? SessionId = null, long? RunId = null, string? State = null, int? Offset = null, int? Limit = null);
public sealed record QuarantineRestoreParams(
    long? RunId = null, IReadOnlyList<long>? EntryIds = null, bool? OverwriteExisting = null);
public sealed record QuarantinePurgeParams(bool? ExpiredOnly = null, IReadOnlyList<long>? EntryIds = null);

public sealed record AuditQueryParams(
    long? SessionId = null, long? RunId = null, bool? VerifyChain = null, int? Offset = null, int? Limit = null);
public sealed record LocksQueryParams(IReadOnlyList<string> Paths);
