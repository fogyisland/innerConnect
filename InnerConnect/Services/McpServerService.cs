using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Core;
using InnerConnect.Data;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 内置 HTTP MCP（Model Context Protocol）服务端。
///
/// ## 协议与传输
///
/// 采用 MCP Streamable HTTP（JSON-RPC 2.0 over HTTP POST），监听本机端口：
/// - <c>POST /mcp</c>（兼容 <c>POST /</c>）：处理 <c>initialize</c>、<c>notifications/initialized</c>、
///   <c>ping</c>、<c>tools/list</c>、<c>tools/call</c>；
/// - <c>GET /health</c>：返回运行状态、协议版本与已暴露工具数，便于快速自检。
///
/// ## 安全边界
///
/// 1. 默认关闭；启用后默认仅绑定 <c>127.0.0.1</c>（本机回环），避免局域网未授权访问；
/// 2. 可选 Bearer 访问密钥使用 Windows DPAPI（CurrentUser）单独加密存库，绝不写入明文设置 JSON；
/// 3. 远程连接（RDP/SSH/Telnet）与 SSH 命令执行受 <c>McpAllowRemoteControl</c> 总开关控制；
/// 4. 任何工具均绝不返回凭据库密码明文，所有远程连接与命令均强制写入审计日志。
/// </summary>
public sealed class McpServerService : IDisposable
{
    public const string ProtocolVersion = "2024-11-05";
    public const string ServerName = "innerconnect";
    private static readonly string ServerVersion =
        typeof(McpServerService).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
    private const string AuthSection = "Mcp";
    private const string AuthKey = "AuthKey";
    private static readonly byte[] AuthEntropy = Encoding.UTF8.GetBytes("InnerConnect.McpAuth.v1");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private readonly DatabaseService _database;
    private readonly McpToolDispatcher _dispatcher;
    private readonly object _sync = new();

    private HttpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;
    private string _endpointUrl = string.Empty;
    private bool _allowRemoteControl = true;
    private string _cachedAuthKey = string.Empty;

    public McpServerService(DatabaseService database)
        : this(database, new McpToolDispatcher())
    {
    }

    internal McpServerService(DatabaseService database, McpToolDispatcher dispatcher)
    {
        _database = database;
        _dispatcher = dispatcher;
    }

    public bool IsRunning
    {
        get
        {
            lock (_sync)
            {
                return _listener is { IsListening: true };
            }
        }
    }

    public string EndpointUrl
    {
        get
        {
            lock (_sync)
            {
                return _endpointUrl;
            }
        }
    }

    public string LastError { get; private set; } = string.Empty;

    /// <summary>按当前 AppSettings 启动、重启或停止 HTTP MCP 服务。</summary>
    public bool ApplySettings(AppSettings settings, out string error)
    {
        error = string.Empty;
        Stop();

        if (!settings.McpEnabled)
        {
            LastError = string.Empty;
            return true;
        }

        string host = NormalizeBindHost(settings.McpHost);
        int port = settings.McpPort is >= 1024 and <= 65535 ? settings.McpPort : 18920;

        // 明文 HTTP 绑定到非回环地址会把资产信息、控制接口暴露到局域网。
        // 仅允许回环绑定；若确实需要远程访问，必须经过可信反向代理并自行承担风险。
        if (!IsLoopbackBindHost(host))
        {
            error = Core.LocalizationService.Format("L.Mcp.LoopbackOnly", host);
            LastError = error;
            return false;
        }

        return Start(host, port, settings.McpAllowRemoteControl, out error);
    }

    public bool Start(string host, int port, bool allowRemoteControl, out string error)
    {
        error = string.Empty;
        host = NormalizeBindHost(host);
        if (port is < 1024 or > 65535)
        {
            error = Core.LocalizationService.Get("L.Mcp.PortRange");
            LastError = error;
            return false;
        }

        if (!IsLoopbackBindHost(host))
        {
            error = Core.LocalizationService.Format("L.Mcp.LoopbackOnly", host);
            LastError = error;
            return false;
        }

        lock (_sync)
        {
            StopLocked();

            string prefix = $"http://{host}:{port}/";
            HttpListener listener = new();
            listener.Prefixes.Add(prefix);

            try
            {
                listener.Start();
            }
            catch (Exception exception)
            {
                listener.Close();
                error = Core.LocalizationService.Format(
                    "L.Mcp.StartFailed", prefix, exception.Message);
                LastError = error;
                return false;
            }

            _listener = listener;
            _allowRemoteControl = allowRemoteControl;
            _cachedAuthKey = LoadAuthKey();
            _endpointUrl = $"http://{host}:{port}/mcp";
            _cts = new CancellationTokenSource();
            LastError = string.Empty;

            CancellationToken token = _cts.Token;
            _acceptLoop = Task.Run(() => AcceptLoopAsync(listener, token), token);
            return true;
        }
    }

    public void Stop()
    {
        lock (_sync)
        {
            StopLocked();
        }
    }

    private void StopLocked()
    {
        try
        {
            _cts?.Cancel();
        }
        catch
        {
            // 忽略取消异常
        }

        try
        {
            if (_listener is not null)
            {
                if (_listener.IsListening)
                {
                    _listener.Stop();
                }

                _listener.Close();
            }
        }
        catch
        {
            // 忽略关闭异常
        }

        _listener = null;
        _cts?.Dispose();
        _cts = null;
        _acceptLoop = null;
        _endpointUrl = string.Empty;
    }

    // ---------- DPAPI 加密保存的 Bearer 访问密钥 ----------

    public string LoadAuthKey()
    {
        try
        {
            string? cipher = AppServices.Config.Get(AuthSection, AuthKey);
            if (string.IsNullOrWhiteSpace(cipher))
            {
                return string.Empty;
            }

            byte[] data = Convert.FromBase64String(cipher);
            byte[] plain = ProtectedData.Unprotect(data, AuthEntropy, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(plain);
        }
        catch
        {
            return string.Empty;
        }
    }

    public void SaveAuthKey(string? authKey)
    {
        string trimmed = authKey?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
        {
            AppServices.Config.Set(AuthSection, AuthKey, null);
        }
        else
        {
            byte[] cipher = ProtectedData.Protect(
                Encoding.UTF8.GetBytes(trimmed), AuthEntropy, DataProtectionScope.CurrentUser);
            AppServices.Config.Set(AuthSection, AuthKey, Convert.ToBase64String(cipher));
        }

        lock (_sync)
        {
            _cachedAuthKey = trimmed;
        }
    }

    public static string GenerateRandomAuthKey()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(24);
        return "ic_" + Convert.ToHexString(bytes).ToLowerInvariant();
    }

    /// <summary>
    /// 生成标准 MCP Streamable HTTP 客户端配置用例（可直接复制到 AI 客户端的 mcpServers 配置中）。
    /// </summary>
    public static string BuildClientConfigExample(string host, int port, string? authKey)
    {
        string bindHost = NormalizeBindHost(host);
        int validPort = port is >= 1024 and <= 65535 ? port : 18920;
        string url = $"http://{bindHost}:{validPort}/mcp";
        string key = authKey?.Trim() ?? string.Empty;

        JsonObject serverObj = new()
        {
            ["type"] = "http",
            ["url"] = url
        };

        if (key.Length > 0)
        {
            serverObj["headers"] = new JsonObject
            {
                ["Authorization"] = $"Bearer {key}"
            };
        }

        JsonObject root = new()
        {
            ["mcpServers"] = new JsonObject
            {
                [ServerName] = serverObj
            }
        };

        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    /// <summary>生成给 AI 对接远程协议的示例提示词与工具调用用例。</summary>
    public static string BuildUsagePromptExample(string host, int port)
    {
        string bindHost = NormalizeBindHost(host);
        int validPort = port is >= 1024 and <= 65535 ? port : 18920;
        return
            Core.LocalizationService.Format("L.Mcp.Usage.HealthCheck", bindHost, validPort)
            + Core.LocalizationService.Get("L.Mcp.Usage.Title")
            + Core.LocalizationService.Get("L.Mcp.Usage.Example1")
            + Core.LocalizationService.Get("L.Mcp.Usage.Example2")
            + Core.LocalizationService.Get("L.Mcp.Usage.Example3");
    }

    // ---------- HTTP 请求循环 ----------

    private async Task AcceptLoopAsync(HttpListener listener, CancellationToken token)
    {
        while (!token.IsCancellationRequested && listener.IsListening)
        {
            HttpListenerContext context;
            try
            {
                context = await listener.GetContextAsync().ConfigureAwait(false);
            }
            catch (HttpListenerException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception exception)
            {
                System.Diagnostics.Debug.WriteLine("MCP Accept 异常：" + exception.Message);
                continue;
            }

            _ = Task.Run(() => HandleHttpContextAsync(context, token), token);
        }
    }

    private async Task HandleHttpContextAsync(HttpListenerContext context, CancellationToken token)
    {
        HttpListenerRequest request = context.Request;
        HttpListenerResponse response = context.Response;

        try
        {
            ApplyCorsHeaders(response);

            if (string.Equals(request.HttpMethod, "OPTIONS", StringComparison.OrdinalIgnoreCase))
            {
                response.StatusCode = 204;
                response.Close();
                return;
            }

            string path = (request.Url?.AbsolutePath ?? "/").TrimEnd('/');
            if (string.IsNullOrEmpty(path))
            {
                path = "/";
            }

            // 健康检查端点
            if (string.Equals(request.HttpMethod, "GET", StringComparison.OrdinalIgnoreCase)
                && string.Equals(path, "/health", StringComparison.OrdinalIgnoreCase))
            {
                bool allowRemote;
                string endpoint;
                lock (_sync)
                {
                    allowRemote = _allowRemoteControl;
                    endpoint = _endpointUrl;
                }

                string healthJson = JsonSerializer.Serialize(new
                {
                    status = "ok",
                    server = ServerName,
                    version = ServerVersion,
                    protocolVersion = ProtocolVersion,
                    endpoint,
                    allowRemoteControl = allowRemote,
                    toolsCount = _dispatcher.ListTools(allowRemote).Count
                }, JsonOptions);

                await WriteJsonResponseAsync(response, 200, healthJson).ConfigureAwait(false);
                return;
            }

            // MCP Streamable HTTP 端点（POST /mcp 或 POST /）
            if (!string.Equals(path, "/mcp", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(path, "/", StringComparison.OrdinalIgnoreCase))
            {
                await WriteJsonResponseAsync(response, 404,
                    """{"error":"Not Found. Use POST /mcp or GET /health."}""").ConfigureAwait(false);
                return;
            }

            // 鉴权检查（若设置了 Bearer 密钥）
            if (!IsAuthorized(request.Headers["Authorization"]))
            {
                response.Headers["WWW-Authenticate"] = "Bearer realm=\"InnerConnect MCP\"";
                await WriteJsonResponseAsync(response, 401,
                    """{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"Unauthorized: missing or invalid Bearer token."}}""")
                    .ConfigureAwait(false);
                return;
            }

            if (string.Equals(request.HttpMethod, "GET", StringComparison.OrdinalIgnoreCase))
            {
                // 无状态 Streamable HTTP 服务器不支持 GET SSE 流，按规范返回 405。
                await WriteJsonResponseAsync(response, 405,
                    """{"error":"Method Not Allowed. Send JSON-RPC 2.0 requests via HTTP POST to /mcp."}""")
                    .ConfigureAwait(false);
                return;
            }

            if (!string.Equals(request.HttpMethod, "POST", StringComparison.OrdinalIgnoreCase))
            {
                response.StatusCode = 405;
                response.Close();
                return;
            }

            string body;
            using (StreamReader reader = new(request.InputStream, request.ContentEncoding ?? Encoding.UTF8))
            {
                body = await reader.ReadToEndAsync(token).ConfigureAwait(false);
            }

            bool allowRemoteControl;
            lock (_sync)
            {
                allowRemoteControl = _allowRemoteControl;
            }

            string? rpcResponse = await HandleJsonRpcAsync(body, allowRemoteControl, token).ConfigureAwait(false);
            if (rpcResponse is null)
            {
                // JSON-RPC Notification（如 notifications/initialized）按规范返回 202 Accepted。
                response.StatusCode = 202;
                response.Close();
                return;
            }

            response.Headers["Mcp-Session-Id"] = "innerconnect-stateless";
            await WriteJsonResponseAsync(response, 200, rpcResponse).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            // 服务停止时中断请求：不算错误，直接关闭连接。
            try
            {
                response.Close();
            }
            catch (ObjectDisposedException)
            {
            }
        }
        catch (Exception exception)
        {
            System.Diagnostics.Debug.WriteLine("MCP 请求处理异常：" + exception.Message);
            try
            {
                string err = BuildJsonRpcError(null, -32603, "Internal server error: " + exception.Message);
                await WriteJsonResponseAsync(response, 500, err).ConfigureAwait(false);
            }
            catch
            {
                // 响应已关闭时忽略
            }
        }
    }

    /// <summary>
    /// 纯 JSON-RPC 2.0 协议分发入口（无 HTTP 依赖，可直接做单元测试）。
    /// 返回 null 表示收到无需响应的 Notification。
    /// </summary>
    internal async Task<string?> HandleJsonRpcAsync(
        string requestBody, bool allowRemoteControl, CancellationToken cancellationToken)
    {
        JsonNode? rootNode;
        try
        {
            rootNode = JsonNode.Parse(requestBody);
        }
        catch (JsonException exception)
        {
            return BuildJsonRpcError(null, -32700, "Parse error: " + exception.Message);
        }

        if (rootNode is not JsonObject requestObj)
        {
            return BuildJsonRpcError(null, -32600, "Invalid Request: body must be a JSON object.");
        }

        JsonNode? idNode = requestObj["id"];
        bool isNotification = !requestObj.ContainsKey("id");
        string method = requestObj["method"]?.GetValue<string>() ?? string.Empty;

        if (string.IsNullOrWhiteSpace(method))
        {
            return BuildJsonRpcError(idNode, -32600, "Invalid Request: missing 'method'.");
        }

        if (method.StartsWith("notifications/", StringComparison.Ordinal))
        {
            return null;
        }

        switch (method)
        {
            case "initialize":
            {
                string clientVersion = requestObj["params"]?["protocolVersion"]?.GetValue<string>() ?? ProtocolVersion;
                string negotiated = string.IsNullOrWhiteSpace(clientVersion) ? ProtocolVersion : ProtocolVersion;
                JsonObject result = new()
                {
                    ["protocolVersion"] = negotiated,
                    ["capabilities"] = new JsonObject
                    {
                        ["tools"] = new JsonObject { ["listChanged"] = false }
                    },
                    ["serverInfo"] = new JsonObject
                    {
                        ["name"] = ServerName,
                        ["version"] = ServerVersion
                    },
                    ["instructions"] = Core.LocalizationService.Get("L.Mcp.Instructions")
                };
                return BuildJsonRpcResult(idNode, result);
            }

            case "ping":
                return BuildJsonRpcResult(idNode, new JsonObject());

            case "tools/list":
            {
                JsonArray toolsArray = new();
                foreach (McpToolDefinition tool in _dispatcher.ListTools(allowRemoteControl))
                {
                    toolsArray.Add(tool.ToJsonObject());
                }

                return BuildJsonRpcResult(idNode, new JsonObject { ["tools"] = toolsArray });
            }

            case "tools/call":
            {
                JsonObject? parameters = requestObj["params"] as JsonObject;
                string toolName = parameters?["name"]?.GetValue<string>() ?? string.Empty;
                if (string.IsNullOrWhiteSpace(toolName))
                {
                    return BuildJsonRpcError(idNode, -32602, "Invalid params: missing tool 'name'.");
                }

                JsonObject arguments = parameters?["arguments"] as JsonObject ?? new JsonObject();
                McpToolCallResult callResult = await _dispatcher
                    .CallToolAsync(toolName, arguments, allowRemoteControl, cancellationToken)
                    .ConfigureAwait(false);

                JsonObject result = new()
                {
                    ["content"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["type"] = "text",
                            ["text"] = callResult.Text
                        }
                    },
                    ["isError"] = callResult.IsError
                };

                return BuildJsonRpcResult(idNode, result);
            }

            default:
                return isNotification
                    ? null
                    : BuildJsonRpcError(idNode, -32601, $"Method not found: {method}");
        }
    }

    internal bool IsAuthorized(string? authorizationHeader)
    {
        string expected;
        lock (_sync)
        {
            expected = _cachedAuthKey;
        }

        if (string.IsNullOrEmpty(expected))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(authorizationHeader))
        {
            return false;
        }

        const string prefix = "Bearer ";
        if (!authorizationHeader.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string provided = authorizationHeader[prefix.Length..].Trim();
        byte[] a = Encoding.UTF8.GetBytes(expected);
        byte[] b = Encoding.UTF8.GetBytes(provided);
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }

    internal static string NormalizeBindHost(string? host)
    {
        string value = host?.Trim() ?? string.Empty;
        if (value.Length == 0 || string.Equals(value, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return "127.0.0.1";
        }

        return value;
    }

    /// <summary>是否为本机回环绑定地址：MCP 明文服务只能监听在回环接口上。</summary>
    internal static bool IsLoopbackBindHost(string? host)
    {
        string value = NormalizeBindHost(host);
        if (string.Equals(value, "127.0.0.1", StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, "::1", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return System.Net.IPAddress.TryParse(value, out System.Net.IPAddress? address)
            && System.Net.IPAddress.IsLoopback(address);
    }

    private static string BuildJsonRpcResult(JsonNode? idNode, JsonNode result)
    {
        JsonObject envelope = new()
        {
            ["jsonrpc"] = "2.0",
            ["id"] = idNode?.DeepClone(),
            ["result"] = result
        };
        return envelope.ToJsonString(JsonOptions);
    }

    private static string BuildJsonRpcError(JsonNode? idNode, int code, string message)
    {
        JsonObject envelope = new()
        {
            ["jsonrpc"] = "2.0",
            ["id"] = idNode?.DeepClone(),
            ["error"] = new JsonObject
            {
                ["code"] = code,
                ["message"] = message
            }
        };
        return envelope.ToJsonString(JsonOptions);
    }

    private static void ApplyCorsHeaders(HttpListenerResponse response)
    {
        response.Headers["Access-Control-Allow-Origin"] = "*";
        response.Headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
        response.Headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, Mcp-Session-Id";
    }

    private static async Task WriteJsonResponseAsync(
        HttpListenerResponse response, int statusCode, string json)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        response.StatusCode = statusCode;
        response.ContentType = "application/json; charset=utf-8";
        response.ContentLength64 = bytes.Length;
        await response.OutputStream.WriteAsync(bytes).ConfigureAwait(false);
        response.Close();
    }

    public void Dispose() => Stop();
}
