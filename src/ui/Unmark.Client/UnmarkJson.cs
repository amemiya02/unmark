using System.Text.Json;
using System.Text.Json.Serialization;

namespace Unmark.Client;

/// <summary>Source-generated (reflection-free) serializer context for every wire type.</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    PropertyNameCaseInsensitive = true,
    NumberHandling = JsonNumberHandling.Strict,
    UseStringEnumConverter = false)]
[JsonSerializable(typeof(PingResult))]
[JsonSerializable(typeof(SystemStatus))]
[JsonSerializable(typeof(SubscribeResult))]
[JsonSerializable(typeof(TrackingBeginResult))]
[JsonSerializable(typeof(AttachResult))]
[JsonSerializable(typeof(EmptyResult))]
[JsonSerializable(typeof(SessionDetail))]
[JsonSerializable(typeof(PagedResult<SessionSummary>))]
[JsonSerializable(typeof(PagedResult<FileArtifact>))]
[JsonSerializable(typeof(PagedResult<RegistryArtifact>))]
[JsonSerializable(typeof(PagedResult<SystemArtifact>))]
[JsonSerializable(typeof(PagedResult<ProcessInfo>))]
[JsonSerializable(typeof(UninstallPlan))]
[JsonSerializable(typeof(ExecuteResult))]
[JsonSerializable(typeof(RunStatus))]
[JsonSerializable(typeof(ScanResult))]
[JsonSerializable(typeof(RemoveResult))]
[JsonSerializable(typeof(QuarantineList))]
[JsonSerializable(typeof(RestoreResult))]
[JsonSerializable(typeof(PurgeResult))]
[JsonSerializable(typeof(AuditQueryResult))]
[JsonSerializable(typeof(LocksQueryResult))]
[JsonSerializable(typeof(TrackingProgress))]
[JsonSerializable(typeof(UninstallProgress))]
[JsonSerializable(typeof(PromptEvent))]
[JsonSerializable(typeof(RunCompleted))]
[JsonSerializable(typeof(EmptyParams))]
[JsonSerializable(typeof(PingParams))]
[JsonSerializable(typeof(SubscribeParams))]
[JsonSerializable(typeof(TrackingBeginParams))]
[JsonSerializable(typeof(AttachProcessParams))]
[JsonSerializable(typeof(TrackingEndParams))]
[JsonSerializable(typeof(SessionIdParams))]
[JsonSerializable(typeof(SessionsListParams))]
[JsonSerializable(typeof(SessionsArtifactsParams))]
[JsonSerializable(typeof(UninstallPlanParams))]
[JsonSerializable(typeof(UninstallExecuteParams))]
[JsonSerializable(typeof(RunIdParams))]
[JsonSerializable(typeof(UninstallRespondParams))]
[JsonSerializable(typeof(LeftoversRemoveParams))]
[JsonSerializable(typeof(QuarantineListParams))]
[JsonSerializable(typeof(QuarantineRestoreParams))]
[JsonSerializable(typeof(QuarantinePurgeParams))]
[JsonSerializable(typeof(AuditQueryParams))]
[JsonSerializable(typeof(LocksQueryParams))]
public sealed partial class UnmarkJsonContext : JsonSerializerContext;

public static class UnmarkJson
{
    public static JsonSerializerOptions Options => UnmarkJsonContext.Default.Options;

    public static T Deserialize<T>(JsonElement element)
    {
        var info = (System.Text.Json.Serialization.Metadata.JsonTypeInfo<T>)Options.GetTypeInfo(typeof(T));
        return JsonSerializer.Deserialize(element, info)
            ?? throw new JsonException($"Unexpected null for {typeof(T).Name}.");
    }

    public static T Deserialize<T>(string json)
    {
        var info = (System.Text.Json.Serialization.Metadata.JsonTypeInfo<T>)Options.GetTypeInfo(typeof(T));
        return JsonSerializer.Deserialize(json, info) ?? throw new JsonException($"Unexpected null for {typeof(T).Name}.");
    }

    public static string Serialize<T>(T value)
    {
        var info = (System.Text.Json.Serialization.Metadata.JsonTypeInfo<T>)Options.GetTypeInfo(typeof(T));
        return JsonSerializer.Serialize(value, info);
    }
}

/// <summary>Typed view of server notifications.</summary>
public static class ServerEvents
{
    public const string TrackingProgressMethod = "event.trackingProgress";
    public const string UninstallProgressMethod = "event.uninstallProgress";
    public const string PromptMethod = "event.prompt";
    public const string RunCompletedMethod = "event.runCompleted";

    /// <summary>Returns TrackingProgress, UninstallProgress, PromptEvent, RunCompleted, or null if unknown/malformed.</summary>
    public static object? TryParse(RpcNotification n)
    {
        try
        {
            return n.Method switch
            {
                TrackingProgressMethod => UnmarkJson.Deserialize<TrackingProgress>(n.Params),
                UninstallProgressMethod => UnmarkJson.Deserialize<UninstallProgress>(n.Params),
                PromptMethod => UnmarkJson.Deserialize<PromptEvent>(n.Params),
                RunCompletedMethod => UnmarkJson.Deserialize<RunCompleted>(n.Params),
                _ => null,
            };
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
