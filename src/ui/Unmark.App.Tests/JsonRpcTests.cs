using System.Text;
using System.Text.Json;
using Unmark.Client;

namespace Unmark.App.Tests;

public class JsonRpcTests
{
    private static string Utf8(byte[] b) => Encoding.UTF8.GetString(b);

    [Fact]
    public void BuildRequest_HasEnvelopeMembersAndIntegerId()
    {
        var json = Utf8(JsonRpc.BuildRequest(42, "sessions.get", new SessionIdParams(7)));
        using var doc = JsonDocument.Parse(json);
        var r = doc.RootElement;
        Assert.Equal("2.0", r.GetProperty("jsonrpc").GetString());
        Assert.Equal("sessions.get", r.GetProperty("method").GetString());
        Assert.Equal(JsonValueKind.Number, r.GetProperty("id").ValueKind);
        Assert.Equal(42, r.GetProperty("id").GetInt64());
        Assert.Equal(7, r.GetProperty("params").GetProperty("sessionId").GetInt64());
    }

    [Fact]
    public void BuildRequest_OmitsNullParamMembers()
    {
        var json = Utf8(JsonRpc.BuildRequest(1, "sessions.list", new SessionsListParams(State: "completed", Limit: 50)));
        Assert.Contains("\"state\":\"completed\"", json);
        Assert.Contains("\"limit\":50", json);
        Assert.DoesNotContain("search", json);
        Assert.DoesNotContain("offset", json);
    }

    [Fact]
    public void BuildRequest_EmptyParamsIsEmptyObject()
    {
        var json = Utf8(JsonRpc.BuildRequest(3, "system.status", new EmptyParams()));
        Assert.Contains("\"params\":{}", json);
    }

    [Fact]
    public void BuildRequest_WithoutParamsOmitsMember()
    {
        Assert.DoesNotContain("params", Utf8(JsonRpc.BuildRequest(3, "system.status", null)));
    }

    [Fact]
    public void BuildRequest_UsesCamelCaseAndKeepsEmptyArrays()
    {
        var json = Utf8(JsonRpc.BuildRequest(9, "uninstall.execute",
            new UninstallExecuteParams(5, [1, 2], [], new ExecuteOptions(LockingApps: "prompt"))));
        Assert.Contains("\"runId\":5", json);
        Assert.Contains("\"confirmedItemIds\":[1,2]", json);
        Assert.Contains("\"declinedItemIds\":[]", json);
        Assert.Contains("\"lockingApps\":\"prompt\"", json);
    }

    [Fact]
    public void Parse_SuccessResponse()
    {
        var m = JsonRpc.Parse("""{"jsonrpc":"2.0","id":5,"result":{"protocolVersion":1}}"""u8);
        Assert.Equal(RpcMessageKind.Result, m.Kind);
        Assert.Equal(5, m.Id);
        Assert.Equal(1, m.Result!.Value.GetProperty("protocolVersion").GetInt32());
    }

    [Fact]
    public void Parse_ErrorResponseWithData()
    {
        var m = JsonRpc.Parse("""
            {"jsonrpc":"2.0","id":6,"error":{"code":-32001,"message":"administrator required","data":{"errc":"access_denied","hresult":"0x80070005"}}}
            """u8);
        Assert.Equal(RpcMessageKind.Error, m.Kind);
        Assert.Equal(6, m.Id);
        Assert.Equal(-32001, m.Error!.Code);
        Assert.Equal("access_denied", m.Error.Errc);
        Assert.Equal("0x80070005", m.Error.Hresult);
        var ex = new RpcException(m.Error);
        Assert.True(ex.IsUnauthorized);
        Assert.Equal("unauthorized", ex.CodeName);
        Assert.Equal("administrator required", ex.Message);
    }

    [Fact]
    public void Parse_ErrorWithoutDataAndNullId()
    {
        var m = JsonRpc.Parse("""{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}"""u8);
        Assert.Equal(RpcMessageKind.Error, m.Kind);
        Assert.Null(m.Id);
        Assert.Null(m.Error!.Errc);
    }

    [Fact]
    public void Parse_NotificationHasNoId()
    {
        var m = JsonRpc.Parse("""
            {"jsonrpc":"2.0","method":"event.uninstallProgress","params":{"runId":3,"stage":2,"itemId":null,"done":4,"total":10}}
            """u8);
        Assert.Equal(RpcMessageKind.Notification, m.Kind);
        Assert.Null(m.Id);
        var evt = ServerEvents.TryParse(new RpcNotification(m.Method!, m.Params!.Value));
        var p = Assert.IsType<UninstallProgress>(evt);
        Assert.Equal(3, p.RunId);
        Assert.Null(p.ItemId);
        Assert.Equal(4, p.Done);
    }

    [Fact]
    public void Parse_ServerRequestIsDistinguishedFromNotification()
    {
        var m = JsonRpc.Parse("""{"jsonrpc":"2.0","id":1,"method":"x"}"""u8);
        Assert.Equal(RpcMessageKind.Request, m.Kind);
    }

    [Fact]
    public void Parse_RejectsGarbageAndBatches()
    {
        Assert.ThrowsAny<JsonException>(() => JsonRpc.Parse("not json"u8));
        Assert.Throws<JsonException>(() => JsonRpc.Parse("[]"u8));
        Assert.Throws<JsonException>(() => JsonRpc.Parse("""{"jsonrpc":"2.0","id":1}"""u8));
    }

    [Fact]
    public void ParsedResultOutlivesDocument()
    {
        var m = JsonRpc.Parse("""{"jsonrpc":"2.0","id":1,"result":{"a":[1,2,3]}}"""u8);
        Assert.Equal(3, m.Result!.Value.GetProperty("a").GetArrayLength());
    }

    [Theory]
    [InlineData(-32700, "parse_error")]
    [InlineData(-32001, "unauthorized")]
    [InlineData(-32006, "requires_confirmation")]
    [InlineData(-32010, "timeout")]
    [InlineData(-1, "unknown")]
    public void ErrorCodeNames(int code, string name) => Assert.Equal(name, RpcErrorCodes.NameOf(code));

    [Fact]
    public void ErrorResponseBuilder_RoundTrips()
    {
        var m = JsonRpc.Parse(JsonRpc.BuildErrorResponse(8, RpcErrorCodes.MethodNotFound, "nope"));
        Assert.Equal(RpcMessageKind.Error, m.Kind);
        Assert.Equal(8, m.Id);
        Assert.Equal(-32601, m.Error!.Code);
    }
}
