using System.Text.Json;

namespace Unmark.Client;

public enum RpcMessageKind
{
    /// <summary>Success response carrying a result.</summary>
    Result,
    /// <summary>Error response.</summary>
    Error,
    /// <summary>Server notification (method without id).</summary>
    Notification,
    /// <summary>Server-initiated request (method with id); not used by protocol v1.</summary>
    Request,
}

/// <summary>A decoded JSON-RPC 2.0 message. JsonElements are cloned and safe to keep.</summary>
public sealed record RpcMessage(
    RpcMessageKind Kind,
    long? Id,
    JsonElement? Result,
    RpcError? Error,
    string? Method,
    JsonElement? Params);

public sealed record RpcNotification(string Method, JsonElement Params);

/// <summary>Encoding and decoding of JSON-RPC 2.0 envelopes.</summary>
public static class JsonRpc
{
    public static byte[] BuildRequest(long id, string method, object? @params)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("jsonrpc", "2.0");
            w.WriteString("method", method);
            if (@params is not null)
            {
                w.WritePropertyName("params");
                var info = UnmarkJson.Options.GetTypeInfo(@params.GetType());
                JsonSerializer.Serialize(w, @params, info);
            }
            w.WriteNumber("id", id);
            w.WriteEndObject();
        }
        return ms.ToArray();
    }

    public static byte[] BuildErrorResponse(long? id, int code, string message)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("jsonrpc", "2.0");
            w.WritePropertyName("error");
            w.WriteStartObject();
            w.WriteNumber("code", code);
            w.WriteString("message", message);
            w.WriteEndObject();
            if (id is { } v) w.WriteNumber("id", v); else w.WriteNull("id");
            w.WriteEndObject();
        }
        return ms.ToArray();
    }

    /// <summary>Parses one inbound message; throws <see cref="JsonException"/> on malformed envelopes.</summary>
    public static RpcMessage Parse(ReadOnlySpan<byte> utf8)
    {
        using var doc = JsonDocument.Parse(utf8.ToArray());
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new JsonException("JSON-RPC message must be an object (batches are not supported by this client).");
        }

        long? id = null;
        if (root.TryGetProperty("id", out var idEl) && idEl.ValueKind == JsonValueKind.Number && idEl.TryGetInt64(out var idv))
        {
            id = idv;
        }

        var hasMethod = root.TryGetProperty("method", out var methodEl) && methodEl.ValueKind == JsonValueKind.String;
        if (hasMethod)
        {
            JsonElement? p = root.TryGetProperty("params", out var pe) ? pe.Clone() : null;
            return new RpcMessage(id is null ? RpcMessageKind.Notification : RpcMessageKind.Request,
                id, null, null, methodEl.GetString(), p);
        }

        if (root.TryGetProperty("error", out var errEl) && errEl.ValueKind == JsonValueKind.Object)
        {
            return new RpcMessage(RpcMessageKind.Error, id, null, RpcErrorParser.Parse(errEl), null, null);
        }

        if (root.TryGetProperty("result", out var resEl))
        {
            return new RpcMessage(RpcMessageKind.Result, id, resEl.Clone(), null, null, null);
        }

        throw new JsonException("Message has neither method, result nor error.");
    }
}
