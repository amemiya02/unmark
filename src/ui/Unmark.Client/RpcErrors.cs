using System.Text.Json;

namespace Unmark.Client;

public static class RpcErrorCodes
{
    public const int ParseError = -32700;
    public const int InvalidRequest = -32600;
    public const int MethodNotFound = -32601;
    public const int InvalidParams = -32602;
    public const int InternalError = -32603;
    public const int ServerError = -32000;
    public const int Unauthorized = -32001;
    public const int NotFound = -32002;
    public const int Conflict = -32003;
    public const int PreconditionFailed = -32004;
    public const int Cancelled = -32005;
    public const int RequiresConfirmation = -32006;
    public const int Unsupported = -32007;
    public const int Busy = -32008;
    public const int IntegrityViolation = -32009;
    public const int Timeout = -32010;

    public static string NameOf(int code) => code switch
    {
        ParseError => "parse_error",
        InvalidRequest => "invalid_request",
        MethodNotFound => "method_not_found",
        InvalidParams => "invalid_params",
        InternalError => "internal_error",
        ServerError => "server_error",
        Unauthorized => "unauthorized",
        NotFound => "not_found",
        Conflict => "conflict",
        PreconditionFailed => "precondition_failed",
        Cancelled => "cancelled",
        RequiresConfirmation => "requires_confirmation",
        Unsupported => "unsupported",
        Busy => "busy",
        IntegrityViolation => "integrity_violation",
        Timeout => "timeout",
        _ => "unknown",
    };
}

/// <summary>JSON-RPC error object as received from the service.</summary>
public sealed record RpcError(int Code, string Message, string? Errc = null, string? Hresult = null);

/// <summary>A JSON-RPC error response mapped to a typed exception.</summary>
public sealed class RpcException : Exception
{
    public RpcException(int code, string message, string? errc = null, string? hresult = null)
        : base(message)
    {
        Code = code;
        Errc = errc;
        Hresult = hresult;
    }

    public RpcException(RpcError error) : this(error.Code, error.Message, error.Errc, error.Hresult) { }

    public int Code { get; }
    public string CodeName => RpcErrorCodes.NameOf(Code);
    /// <summary>Engine error category from error.data.errc, when present.</summary>
    public string? Errc { get; }
    public string? Hresult { get; }
    public bool IsUnauthorized => Code == RpcErrorCodes.Unauthorized;
}

/// <summary>The service cannot be reached (not running, timed out, or connection lost).</summary>
public class ServiceUnavailableException : IOException
{
    public ServiceUnavailableException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>The pipe server failed identity verification (possible pipe squatting).</summary>
public sealed class ServerIdentityException : ServiceUnavailableException
{
    public ServerIdentityException(string message) : base(message) { }
}

/// <summary>The request payload exceeds the protocol's frame limit; nothing was sent.</summary>
public sealed class RequestTooLargeException : InvalidOperationException
{
    public RequestTooLargeException(string method, long size)
        : base($"The request for '{method}' is too large ({size:N0} bytes; the limit is {FrameCodec.MaxPayloadBytes:N0} bytes).") { }
}

/// <summary>A call exceeded its per-call timeout.</summary>
public sealed class RpcTimeoutException : TimeoutException
{
    public RpcTimeoutException(string method, TimeSpan timeout)
        : base($"'{method}' did not respond within {timeout.TotalSeconds:0.#} s.") { }
}

internal static class RpcErrorParser
{
    public static RpcError Parse(JsonElement error)
    {
        var code = error.TryGetProperty("code", out var c) && c.ValueKind == JsonValueKind.Number && c.TryGetInt32(out var ci)
            ? ci : RpcErrorCodes.InternalError;
        var message = error.TryGetProperty("message", out var m) && m.ValueKind == JsonValueKind.String
            ? m.GetString() ?? string.Empty : string.Empty;
        string? errc = null, hresult = null;
        if (error.TryGetProperty("data", out var d) && d.ValueKind == JsonValueKind.Object)
        {
            if (d.TryGetProperty("errc", out var e) && e.ValueKind == JsonValueKind.String) errc = e.GetString();
            if (d.TryGetProperty("hresult", out var h) && h.ValueKind == JsonValueKind.String) hresult = h.GetString();
        }
        return new RpcError(code, message, errc, hresult);
    }
}
