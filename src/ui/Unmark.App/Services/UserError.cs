using Microsoft.UI.Xaml.Controls;
using Unmark.App.Helpers;
using Unmark.Client;

namespace Unmark.App.Services;

/// <summary>
/// Plain-language presentation of a failure for an InfoBar. Unmark.Client's exception texts are English diagnostics;
/// the localized text is chosen here from the exception type and the JSON-RPC error code. Server messages stay as sent.
/// </summary>
public sealed record UserError(string Title, string Message, InfoBarSeverity Severity)
{
    public static UserError? From(Exception ex) => ex switch
    {
        OperationCanceledException => null,
        // The server's unauthorized messages are meaningful ("listing the whole quarantine requires an administrator; ...").
        RpcException { IsUnauthorized: true } r when ExplainsItself(r.Message) => new UserError(
            Loc.Get("Err_NotPermitted_Title"), r.Message + Suffix(r), InfoBarSeverity.Warning),
        RpcException { IsUnauthorized: true } r => new UserError(
            Loc.Get("Err_AdminRequired_Title"), Loc.Get("Err_AdminRequired_Message") + Suffix(r), InfoBarSeverity.Warning),
        RpcException { Code: RpcErrorCodes.NotFound } r => new UserError(
            Loc.Get("Err_NotFound_Title"), Loc.Format("Err_NotFound_Message", r.Message) + Suffix(r), InfoBarSeverity.Warning),
        RpcException { Code: RpcErrorCodes.Busy } r => new UserError(
            Loc.Get("Err_Busy_Title"), Loc.Format("Err_Busy_Message", r.Message) + Suffix(r), InfoBarSeverity.Warning),
        RpcException { Code: RpcErrorCodes.RequiresConfirmation } r => new UserError(
            Loc.Get("Err_RequiresConfirmation_Title"), r.Message + Suffix(r), InfoBarSeverity.Warning),
        RpcException r => new UserError(RpcTitle(r), r.Message + Suffix(r), InfoBarSeverity.Error),
        RequestTooLargeException => new UserError(
            Loc.Get("Err_RequestTooLarge_Title"), Loc.Get("Err_RequestTooLarge_Message"), InfoBarSeverity.Warning),
        ServerIdentityException s => new UserError(
            Loc.Get("Err_ServerIdentity_Title"), Loc.Format("Err_ServerIdentity_Message", s.Message), InfoBarSeverity.Error),
        ServiceUnavailableException s => new UserError(
            Loc.Get("Err_ServiceUnavailable_Title"), DescribeUnavailable(s), InfoBarSeverity.Warning),
        RpcTimeoutException => new UserError(Loc.Get("Err_Timeout_Title"), Loc.Get("Err_Timeout_Message"), InfoBarSeverity.Warning),
        _ => new UserError(Loc.Get("Err_Unexpected_Title"), ex.Message, InfoBarSeverity.Error),
    };

    /// <summary>Why the service cannot be reached, from the client's exception (its message is an English diagnostic).</summary>
    public static string DescribeUnavailable(ServiceUnavailableException s) => s.InnerException switch
    {
        TimeoutException => Loc.Get("Err_ServiceNotRunning"),
        UnauthorizedAccessException => Loc.Get("Err_ServiceAccessDenied"),
        _ => Loc.Format("Err_ServiceConnectionFailed", s.Message),
    };

    /// <summary>Localized title for a JSON-RPC error code (RpcError_&lt;code name&gt;).</summary>
    private static string RpcTitle(RpcException r) => Loc.TryGet("RpcError_" + r.CodeName) ?? Loc.Get("RpcError_server_error");

    /// <summary>True when an unauthorized message says why (more than a bare "unauthorized"/"access denied").</summary>
    internal static bool ExplainsItself(string? message) =>
        message is { } m && m.Trim().Length >= 25 && m.Trim().Contains(' ');

    private static string Suffix(RpcException r) =>
        $" ({r.CodeName}{(r.Errc is null ? "" : ", errc: " + r.Errc)}{(r.Hresult is null ? "" : ", " + r.Hresult)})";
}
