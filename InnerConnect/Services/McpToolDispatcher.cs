using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using InnerConnect.Core;
using InnerConnect.Models;
using Renci.SshNet;

namespace InnerConnect.Services;

/// <summary>单个 MCP 工具的元定义（名称、说明、JSON Schema、注解）。</summary>
public sealed class McpToolDefinition
{
    public string Name { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public JsonObject InputSchema { get; init; } = new();
    public bool ReadOnlyHint { get; init; } = true;
    public bool DestructiveHint { get; init; }
    public bool OpenWorldHint { get; init; }

    public JsonObject ToJsonObject() => new()
    {
        ["name"] = Name,
        ["description"] = Description,
        ["inputSchema"] = InputSchema.DeepClone(),
        ["annotations"] = new JsonObject
        {
            ["readOnlyHint"] = ReadOnlyHint,
            ["destructiveHint"] = DestructiveHint,
            ["openWorldHint"] = OpenWorldHint
        }
    };
}

/// <summary>MCP 工具调用返回结果。</summary>
public sealed class McpToolCallResult
{
    public string Text { get; init; } = string.Empty;
    public bool IsError { get; init; }

    public static McpToolCallResult Ok(object payload) => new()
    {
        Text = JsonSerializer.Serialize(payload, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            WriteIndented = true
        }),
        IsError = false
    };

    public static McpToolCallResult Fail(string message) => new()
    {
        Text = message,
        IsError = true
    };
}

/// <summary>
/// InnerConnect 的 MCP 工具调度器：将程序全部核心能力安全地暴露给外部 AI 客户端。
/// </summary>
public sealed class McpToolDispatcher
{
    private const int MaxMcpScanTargets = 256;
    private const int MaxMcpScanCombinations = 5000;

    /// <summary>
    /// 取工具文案。
    ///
    /// 工具说明与参数说明同时是**给 AI 的指令**与 **MCP 客户端界面上可见的文案**，
    /// 所以要随语言变化；这里只是把长调用收短，语义与
    /// <c>Core.LocalizationService.Get</c> 完全一致。
    /// </summary>
    private static string T(string key) => Core.LocalizationService.Get(key);

    /// <summary>返回当前模式下所有可用 MCP 工具定义。</summary>
    public IReadOnlyList<McpToolDefinition> ListTools(bool allowRemoteControl)
    {
        List<McpToolDefinition> tools = new()
        {
            new()
            {
                Name = "innerconnect_list_hosts",
                Description = T("L.Mcp.Tool.ListHosts.Desc"),
                ReadOnlyHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["keyword"] = Prop("string", T("L.Mcp.Tool.ListHosts.Keyword")),
                        ["group"] = Prop("string", T("L.Mcp.Tool.ListHosts.Group")),
                        ["limit"] = Prop("integer", T("L.Mcp.Tool.ListHosts.Limit"))
                    })
            },
            new()
            {
                Name = "innerconnect_list_groups",
                Description = T("L.Mcp.Tool.ListGroups.Desc"),
                ReadOnlyHint = true,
                InputSchema = BuildSchema(new())
            },
            new()
            {
                Name = "innerconnect_list_credentials",
                Description = T("L.Mcp.Tool.ListCredentials.Desc"),
                ReadOnlyHint = true,
                InputSchema = BuildSchema(new())
            },
            new()
            {
                Name = "innerconnect_scan_ports",
                Description = T("L.Mcp.Tool.ScanPorts.Desc"),
                ReadOnlyHint = true,
                OpenWorldHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["target"] = Prop("string", T("L.Mcp.Tool.ScanPorts.Target")),
                        ["ports"] = Prop("string", T("L.Mcp.Tool.ScanPorts.Ports")),
                        ["timeout_ms"] = Prop("integer", T("L.Mcp.Tool.ScanPorts.TimeoutMs"))
                    },
                    "target", "ports")
            },
            new()
            {
                Name = "innerconnect_network_diagnose",
                Description = T("L.Mcp.Tool.NetworkDiagnose.Desc"),
                ReadOnlyHint = true,
                OpenWorldHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["action"] = Prop("string", T("L.Mcp.Tool.NetworkDiagnose.Action")),
                        ["target"] = Prop("string", T("L.Mcp.Tool.NetworkDiagnose.Target"))
                    },
                    "action", "target")
            },
            new()
            {
                Name = "innerconnect_run_security_scan",
                Description = T("L.Mcp.Tool.RunSecurityScan.Desc"),
                ReadOnlyHint = true,
                OpenWorldHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["targets"] = Prop("string", T("L.Mcp.Tool.RunSecurityScan.Targets")),
                        ["check_exposure"] = Prop("boolean", T("L.Mcp.Tool.RunSecurityScan.CheckExposure")),
                        ["check_certificates"] = Prop("boolean", T("L.Mcp.Tool.RunSecurityScan.CheckCertificates")),
                        ["check_fingerprint"] = Prop("boolean", T("L.Mcp.Tool.RunSecurityScan.CheckFingerprint")),
                        ["check_vulns"] = Prop("boolean", T("L.Mcp.Tool.RunSecurityScan.CheckVulns"))
                    },
                    "targets")
            },
            new()
            {
                Name = "innerconnect_run_ad_audit",
                Description = T("L.Mcp.Tool.RunAdAudit.Desc"),
                ReadOnlyHint = true,
                OpenWorldHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["server"] = Prop("string", T("L.Mcp.Tool.RunAdAudit.Server")),
                        ["port"] = Prop("integer", T("L.Mcp.Tool.RunAdAudit.Port")),
                        ["use_ssl"] = Prop("boolean", T("L.Mcp.Tool.RunAdAudit.UseSsl")),
                        ["use_current_account"] = Prop("boolean", T("L.Mcp.Tool.RunAdAudit.UseCurrentAccount")),
                        ["username"] = Prop("string", T("L.Mcp.Tool.RunAdAudit.Username")),
                        ["password"] = Prop("string", T("L.Mcp.Tool.RunAdAudit.Password")),
                        ["domain"] = Prop("string", T("L.Mcp.Tool.RunAdAudit.Domain")),
                        ["credential_id"] = Prop("integer", T("L.Mcp.Tool.RunAdAudit.CredentialId")),
                        ["stale_days"] = Prop("integer", T("L.Mcp.Tool.RunAdAudit.StaleDays"))
                    },
                    "server")
            },
            new()
            {
                Name = "innerconnect_list_snapshots",
                Description = T("L.Mcp.Tool.ListSnapshots.Desc"),
                ReadOnlyHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["limit"] = Prop("integer", T("L.Mcp.Tool.ListSnapshots.Limit"))
                    })
            },
            new()
            {
                Name = "innerconnect_get_audit_summary",
                Description = T("L.Mcp.Tool.GetAuditSummary.Desc"),
                ReadOnlyHint = true,
                InputSchema = BuildSchema(new())
            },
            new()
            {
                Name = "innerconnect_generate_report",
                Description = T("L.Mcp.Tool.GenerateReport.Desc"),
                ReadOnlyHint = false,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["format"] = Prop("string", T("L.Mcp.Tool.GenerateReport.Format")),
                        ["output_path"] = Prop("string", T("L.Mcp.Tool.GenerateReport.OutputPath")),
                        ["organization_name"] = Prop("string", T("L.Mcp.Tool.GenerateReport.OrganizationName")),
                        ["assessor_name"] = Prop("string", T("L.Mcp.Tool.GenerateReport.AssessorName")),
                        ["snapshot_ids"] = Prop("string", T("L.Mcp.Tool.GenerateReport.SnapshotIds"))
                    })
            }
        };

        if (allowRemoteControl)
        {
            tools.Add(new McpToolDefinition
            {
                Name = "innerconnect_open_connection",
                Description = T("L.Mcp.Tool.OpenConnection.Desc"),
                ReadOnlyHint = false,
                DestructiveHint = false,
                OpenWorldHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["host"] = Prop("string", T("L.Mcp.Tool.OpenConnection.Host")),
                        ["host_id"] = Prop("integer", T("L.Mcp.Tool.OpenConnection.HostId")),
                        ["protocol"] = Prop("string", T("L.Mcp.Tool.OpenConnection.Protocol")),
                        ["port"] = Prop("integer", T("L.Mcp.Tool.OpenConnection.Port")),
                        ["username"] = Prop("string", T("L.Mcp.Tool.OpenConnection.Username")),
                        ["password"] = Prop("string", T("L.Mcp.Tool.OpenConnection.Password")),
                        ["domain"] = Prop("string", T("L.Mcp.Tool.OpenConnection.Domain")),
                        ["credential_id"] = Prop("integer", T("L.Mcp.Tool.OpenConnection.CredentialId")),
                        ["credential_name"] = Prop("string", T("L.Mcp.Tool.OpenConnection.CredentialName")),
                        ["mode"] = Prop("string", T("L.Mcp.Tool.OpenConnection.Mode")),
                        ["use_gateway"] = Prop("boolean", T("L.Mcp.Tool.OpenConnection.UseGateway")),
                        ["gateway_host"] = Prop("string", T("L.Mcp.Tool.OpenConnection.GatewayHost")),
                        ["gateway_name"] = Prop("string", T("L.Mcp.Tool.OpenConnection.GatewayName"))
                    })
            });

            tools.Add(new McpToolDefinition
            {
                Name = "innerconnect_run_ssh_command",
                Description = T("L.Mcp.Tool.RunSshCommand.Desc"),
                ReadOnlyHint = false,
                DestructiveHint = true,
                OpenWorldHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["host"] = Prop("string", T("L.Mcp.Tool.RunSshCommand.Host")),
                        ["host_id"] = Prop("integer", T("L.Mcp.Tool.RunSshCommand.HostId")),
                        ["port"] = Prop("integer", T("L.Mcp.Tool.RunSshCommand.Port")),
                        ["username"] = Prop("string", T("L.Mcp.Tool.RunSshCommand.Username")),
                        ["password"] = Prop("string", T("L.Mcp.Tool.RunSshCommand.Password")),
                        ["credential_id"] = Prop("integer", T("L.Mcp.Tool.RunSshCommand.CredentialId")),
                        ["credential_name"] = Prop("string", T("L.Mcp.Tool.RunSshCommand.CredentialName")),
                        ["command"] = Prop("string", T("L.Mcp.Tool.RunSshCommand.Command")),
                        ["timeout_seconds"] = Prop("integer", T("L.Mcp.Tool.RunSshCommand.TimeoutSeconds"))
                    },
                    "command")
            });
        }

        return tools;
    }

    public async Task<McpToolCallResult> CallToolAsync(
        string toolName,
        JsonObject arguments,
        bool allowRemoteControl,
        CancellationToken cancellationToken)
    {
        try
        {
            return toolName switch
            {
                "innerconnect_list_hosts" => HandleListHosts(arguments),
                "innerconnect_list_groups" => HandleListGroups(),
                "innerconnect_list_credentials" => HandleListCredentials(),
                "innerconnect_scan_ports" => await HandleScanPortsAsync(arguments, cancellationToken).ConfigureAwait(false),
                "innerconnect_network_diagnose" => await HandleNetworkDiagnoseAsync(arguments, cancellationToken).ConfigureAwait(false),
                "innerconnect_run_security_scan" => await HandleRunSecurityScanAsync(arguments, cancellationToken).ConfigureAwait(false),
                "innerconnect_run_ad_audit" => await HandleRunAdAuditAsync(arguments, cancellationToken).ConfigureAwait(false),
                "innerconnect_list_snapshots" => HandleListSnapshots(arguments),
                "innerconnect_get_audit_summary" => HandleGetAuditSummary(),
                "innerconnect_generate_report" => HandleGenerateReport(arguments),
                "innerconnect_open_connection" => allowRemoteControl
                    ? HandleOpenConnection(arguments)
                    : McpToolCallResult.Fail(T("L.Mcp.Err.RemoteConnectDisabled")),
                "innerconnect_run_ssh_command" => allowRemoteControl
                    ? await HandleRunSshCommandAsync(arguments, cancellationToken).ConfigureAwait(false)
                    : McpToolCallResult.Fail(T("L.Mcp.Err.SshCommandDisabled")),
                _ => McpToolCallResult.Fail(
                    Core.LocalizationService.Format("L.Mcp.Err.UnknownTool", toolName))
            };
        }
        catch (OperationCanceledException)
        {
            return McpToolCallResult.Fail(T("L.Mcp.Err.Cancelled"));
        }
        catch (Exception exception)
        {
            return McpToolCallResult.Fail(
                Core.LocalizationService.Format("L.Mcp.Err.ToolFailed", exception.Message));
        }
    }

    // ---------- 资产与凭据 ----------

    private static McpToolCallResult HandleListHosts(JsonObject args)
    {
        string keyword = GetString(args, "keyword");
        string group = GetString(args, "group");
        int limit = Math.Clamp(GetInt(args, "limit", 50), 1, 500);

        List<HostInfo> all = AppServices.Database.GetAllHosts();
        IEnumerable<HostInfo> query = all;

        if (!string.IsNullOrWhiteSpace(group))
        {
            query = query.Where(h => string.Equals(h.GroupName, group, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(keyword))
        {
            query = query.Where(h =>
                h.IpAddress.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                || h.DisplayName.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                || h.Note.Contains(keyword, StringComparison.OrdinalIgnoreCase));
        }

        List<object> items = query.Take(limit).Select(h => (object)new
        {
            id = h.Id,
            ip = h.IpAddress,
            name = h.DisplayName,
            os = h.SystemType,
            group = h.GroupName,
            rdpOpen = h.IsPort3389Open,
            rdpPort = h.RdpPort,
            sshOpen = h.IsPort22Open,
            sshPort = h.SshPort,
            telnetOpen = h.IsPort23Open,
            note = h.Note
        }).ToList();

        return McpToolCallResult.Ok(new
        {
            totalInDatabase = all.Count,
            returned = items.Count,
            hosts = items
        });
    }

    private static McpToolCallResult HandleListGroups()
    {
        List<HostGroup> flat = AppServices.Database.GetAllGroups();
        List<HostGroup> tree = HostGroup.BuildTree(flat);

        return McpToolCallResult.Ok(new
        {
            count = tree.Count,
            groups = tree.Select(g => new
            {
                id = g.Id,
                name = g.Name,
                parentId = g.ParentId,
                depth = g.Depth,
                hasChildren = g.HasChildren,
                hostCount = g.HostCount,
                totalHostCount = g.TotalHostCount,
                note = g.Note
            })
        });
    }

    private static McpToolCallResult HandleListCredentials()
    {
        // 严格安全边界：includePasswords=false，绝不把密码解密或暴露给 AI。
        List<CredentialEntry> entries = AppServices.Credentials.GetAll(includePasswords: false);
        return McpToolCallResult.Ok(new
        {
            count = entries.Count,
            note = T("L.Mcp.Credentials.Note"),
            credentials = entries.Select(c => new
            {
                id = c.Id,
                name = c.Name,
                username = c.UserName,
                domain = c.Domain,
                protocol = c.Protocol,
                hasStoredPassword = c.HasStoredPassword,
                note = c.Note
            })
        });
    }

    // ---------- 远程协议对接（RDP / SSH / Telnet）与 SSH 命令 ----------

    private static McpToolCallResult HandleOpenConnection(JsonObject args)
    {
        string rawHost = GetString(args, "host");
        int hostId = GetInt(args, "host_id", 0);
        if (!TryResolveHostTarget(rawHost, hostId, AppServices.Database.GetAllHosts(),
                out string resolvedIp, out HostInfo? matchedHost, out string hostErr))
        {
            return McpToolCallResult.Fail(hostErr);
        }

        string requestedProtocol = GetString(args, "protocol");
        if (!TryResolveProtocol(requestedProtocol, matchedHost, out string protocol, out string protoErr))
        {
            return McpToolCallResult.Fail(protoErr);
        }

        string userName = GetString(args, "username");
        string password = GetString(args, "password");
        string domain = GetString(args, "domain");
        int credId = GetInt(args, "credential_id", 0);
        string credName = GetString(args, "credential_name");

        if (credId > 0 || !string.IsNullOrWhiteSpace(credName))
        {
            if (!TryResolveCredential(credId, credName, out string credUser, out string credPwd, out string credDomain, out string credErr))
            {
                return McpToolCallResult.Fail(credErr);
            }

            if (string.IsNullOrWhiteSpace(userName)) userName = credUser;
            if (string.IsNullOrEmpty(password)) password = credPwd;
            if (string.IsNullOrWhiteSpace(domain)) domain = credDomain;
        }

        int defaultPort = protocol switch
        {
            "SSH" => matchedHost is { SshPort: >= 1 and <= 65535 } ? matchedHost.SshPort : AppServices.Settings.Current.SshPort,
            "TELNET" => AppServices.Settings.Current.TelnetPort,
            _ => matchedHost is { RdpPort: >= 1 and <= 65535 } ? matchedHost.RdpPort : AppServices.Settings.Current.RdpPort
        };
        int port = GetInt(args, "port", defaultPort);
        if (port is < 1 or > 65535)
        {
            return McpToolCallResult.Fail(T("L.Mcp.Err.PortRange"));
        }

        string mode = GetString(args, "mode", "embedded").ToLowerInvariant();
        bool embedded = mode != "external" && protocol is "RDP" or "SSH";

        RdpGatewaySettings? gateway = null;

        // 网关是共享资源：优先按名字从网关库里取，取不到再考虑手填地址。
        string gatewayName = GetString(args, "gateway_name");
        if (gatewayName.Length > 0)
        {
            InnerConnect.Models.RdpGatewayProfile? profile = AppServices.Database.GetRdpGateways()
                .FirstOrDefault(item => string.Equals(
                    item.Name, gatewayName, StringComparison.OrdinalIgnoreCase));

            if (profile is null)
            {
                return McpToolCallResult.Fail(T("L.Mcp.Err.GatewayNameNotFound"));
            }

            gateway = profile.ToConnectionSettings();
        }
        else if (GetBool(args, "use_gateway", false))
        {
            string gwHost = GetString(args, "gateway_host");
            if (string.IsNullOrWhiteSpace(gwHost))
            {
                return McpToolCallResult.Fail(T("L.Mcp.Err.GatewayHostRequired"));
            }

            gateway = new RdpGatewaySettings
            {
                IsEnabled = true,
                Hostname = gwHost,
                UseSameCredentialAsHost = true
            };
        }

        DirectConnectionRequest request = new()
        {
            Protocol = protocol,
            Host = resolvedIp,
            Port = port,
            UserName = userName,
            Domain = domain,
            Password = password,
            Embedded = embedded,
            Gateway = gateway
        };

        Application? app = Application.Current;
        if (app is null)
        {
            return McpToolCallResult.Fail(T("L.Mcp.Err.NoGuiWindow"));
        }

        app.Dispatcher.Invoke(() => AppEvents.RaiseDirectConnectionRequested(request));

        return request.Succeeded
            ? McpToolCallResult.Ok(new
            {
                succeeded = true,
                protocol,
                host = resolvedIp,
                matchedHostName = matchedHost?.DisplayName ?? string.Empty,
                port,
                mode = embedded ? "embedded" : "external",
                username = userName,
                message = request.Message
            })
            : McpToolCallResult.Fail(string.IsNullOrWhiteSpace(request.Message)
                ? T("L.Mcp.Err.MainWindowNotReady")
                : request.Message);
    }

    private static async Task<McpToolCallResult> HandleRunSshCommandAsync(
        JsonObject args, CancellationToken cancellationToken)
    {
        string rawHost = GetString(args, "host");
        int hostId = GetInt(args, "host_id", 0);
        string commandText = GetString(args, "command");
        if (string.IsNullOrWhiteSpace(commandText))
        {
            return McpToolCallResult.Fail(T("L.Mcp.Err.MissingCommand"));
        }

        if (!TryResolveHostTarget(rawHost, hostId, AppServices.Database.GetAllHosts(),
                out string host, out HostInfo? matchedHost, out string hostErr))
        {
            return McpToolCallResult.Fail(hostErr);
        }

        int defaultPort = matchedHost is { SshPort: >= 1 and <= 65535 }
            ? matchedHost.SshPort
            : AppServices.Settings.Current.SshPort;
        int port = GetInt(args, "port", defaultPort);
        if (port is < 1 or > 65535)
        {
            return McpToolCallResult.Fail(T("L.Mcp.Err.PortRange"));
        }

        string userName = GetString(args, "username");
        string password = GetString(args, "password");
        int credId = GetInt(args, "credential_id", 0);
        string credName = GetString(args, "credential_name");
        if (credId > 0 || !string.IsNullOrWhiteSpace(credName))
        {
            if (!TryResolveCredential(credId, credName, out string credUser, out string credPwd, out _, out string credErr))
            {
                return McpToolCallResult.Fail(credErr);
            }

            if (string.IsNullOrWhiteSpace(userName)) userName = credUser;
            if (string.IsNullOrEmpty(password)) password = credPwd;
        }

        if (string.IsNullOrWhiteSpace(userName))
        {
            return McpToolCallResult.Fail(T("L.Mcp.Err.SshUserRequired"));
        }

        int timeoutSec = Math.Clamp(GetInt(args, "timeout_seconds", 15), 1, 60);

        return await Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            ConnectionInfo info = new(host, port, userName, new PasswordAuthenticationMethod(userName, password))
            {
                Timeout = TimeSpan.FromSeconds(Math.Min(timeoutSec, 15))
            };

            using SshClient client = new(info);
            try
            {
                client.Connect();
                using SshCommand cmd = client.CreateCommand(commandText);
                cmd.CommandTimeout = TimeSpan.FromSeconds(timeoutSec);
                string stdout = cmd.Execute();
                string stderr = cmd.Error ?? string.Empty;
                int exitCode = cmd.ExitStatus ?? 0;

                // 遵守安全边界：只记录命令文本，不记录输出内容。
                // 状态写稳定的中文原值（会落库），显示由 LocalizationCommandStatuses 映射。
                AppServices.Database.LogCommand(host, userName, commandText, exitCode == 0 ? "MCP 已执行" : $"MCP 退出码 {exitCode}");
                AppEvents.RaiseCommandLogged();

                return McpToolCallResult.Ok(new
                {
                    host,
                    port,
                    username = userName,
                    command = commandText,
                    exitCode,
                    stdout = Truncate(stdout, 16000),
                    stderr = Truncate(stderr, 4000)
                });
            }
            catch (Exception exception)
            {
                // 失败状态同样写稳定原值（会落库）。
                AppServices.Database.LogCommand(host, userName, commandText, "MCP 执行失败");
                AppEvents.RaiseCommandLogged();
                return McpToolCallResult.Fail(Core.LocalizationService.Format(
                    "L.Mcp.Err.SshCommandFailed", exception.Message));
            }
            finally
            {
                if (client.IsConnected)
                {
                    client.Disconnect();
                }
            }
        }, cancellationToken).ConfigureAwait(false);
    }

    // ---------- 端口扫描与网络诊断 ----------

    private static async Task<McpToolCallResult> HandleScanPortsAsync(
        JsonObject args, CancellationToken cancellationToken)
    {
        string targetRaw = GetString(args, "target");
        string portsRaw = GetString(args, "ports");
        if (string.IsNullOrWhiteSpace(targetRaw) || string.IsNullOrWhiteSpace(portsRaw))
        {
            return McpToolCallResult.Fail(T("L.Mcp.Err.MissingTargetOrPorts"));
        }

        List<string> targets = ExpandTargets(targetRaw, MaxMcpScanTargets, out string targetError);
        if (targetError.Length > 0)
        {
            return McpToolCallResult.Fail(targetError);
        }

        List<int> ports = ParsePorts(portsRaw, out string portError);
        if (portError.Length > 0)
        {
            return McpToolCallResult.Fail(portError);
        }

        long combinations = (long)targets.Count * ports.Count;
        if (combinations > MaxMcpScanCombinations)
        {
            return McpToolCallResult.Fail(Core.LocalizationService.Format(
                "L.Mcp.Err.TooManyCombinations",
                targets.Count, ports.Count, combinations, MaxMcpScanCombinations));
        }

        int timeoutMs = Math.Clamp(GetInt(args, "timeout_ms", 500), 100, 5000);
        using SemaphoreSlim gate = new(Math.Min(64, Math.Max(4, AppServices.Settings.Current.MaxConcurrency)));
        List<Task<(string Host, int Port, bool Open)>> tasks = new();

        foreach (string host in targets)
        {
            foreach (int port in ports)
            {
                tasks.Add(ProbePortAsync(host, port, timeoutMs, gate, cancellationToken));
            }
        }

        (string Host, int Port, bool Open)[] results = await Task.WhenAll(tasks).ConfigureAwait(false);
        var openByHost = results
            .Where(r => r.Open)
            .GroupBy(r => r.Host, StringComparer.OrdinalIgnoreCase)
            .Select(g => new
            {
                host = g.Key,
                openPorts = g.Select(x => x.Port).OrderBy(p => p).ToList()
            })
            .ToList();

        return McpToolCallResult.Ok(new
        {
            scannedTargets = targets.Count,
            scannedPortsPerTarget = ports.Count,
            openCount = results.Count(r => r.Open),
            results = openByHost
        });
    }

    private static async Task<McpToolCallResult> HandleNetworkDiagnoseAsync(
        JsonObject args, CancellationToken cancellationToken)
    {
        string action = GetString(args, "action").ToLowerInvariant();
        string target = GetString(args, "target");
        if (string.IsNullOrWhiteSpace(action) || string.IsNullOrWhiteSpace(target))
        {
            return McpToolCallResult.Fail(T("L.Mcp.Err.MissingActionOrTarget"));
        }

        if (action == "ping")
        {
            using Ping ping = new();
            PingReply reply = await ping.SendPingAsync(target, 2000).ConfigureAwait(false);
            return McpToolCallResult.Ok(new
            {
                action = "ping",
                target,
                status = reply.Status.ToString(),
                address = reply.Address?.ToString() ?? string.Empty,
                roundtripMs = reply.RoundtripTime
            });
        }

        NetworkToolService tool = new();
        List<NetworkQueryResult> results = action switch
        {
            "dns" => await tool.ResolveAsync(target, cancellationToken).ConfigureAwait(false),
            "reverse_dns" => await tool.ReverseLookupAsync(target, cancellationToken).ConfigureAwait(false),
            "mx" => await tool.QueryMxAsync(target, cancellationToken).ConfigureAwait(false),
            "ns" => await tool.QueryNsAsync(target, cancellationToken).ConfigureAwait(false),
            "http_headers" => await tool.GetHttpHeadersAsync(target, cancellationToken).ConfigureAwait(false),
            _ => throw new InvalidOperationException(Core.LocalizationService.Format(
                "L.Mcp.Err.UnsupportedDiagnose", action))
        };

        return McpToolCallResult.Ok(new
        {
            action,
            target,
            count = results.Count,
            records = results.Select(r => new { category = r.Category, value = r.Value, detail = r.Detail })
        });
    }

    // ---------- 安全检测、AD 审计、快照与正式报告 ----------

    private static async Task<McpToolCallResult> HandleRunSecurityScanAsync(
        JsonObject args, CancellationToken cancellationToken)
    {
        string raw = GetString(args, "targets");
        List<string> targets = raw.Split(new[] { ',', ';', '\n', '\r', ' ' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(s => s.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (targets.Count == 0)
        {
            return McpToolCallResult.Fail(T("L.Mcp.Err.NoScanTargets"));
        }

        if (targets.Count > 64)
        {
            return McpToolCallResult.Fail(T("L.Mcp.Err.TooManyScanTargets"));
        }

        SecurityScanOptions options = new()
        {
            Targets = targets,
            CheckExposure = GetBool(args, "check_exposure", true),
            CheckCertificates = GetBool(args, "check_certificates", true),
            CheckBaseline = false,
            CheckLogonAudit = false,
            CheckFingerprint = GetBool(args, "check_fingerprint", true),
            CheckKnownVulnerabilities = GetBool(args, "check_vulns", false),
            Concurrency = Math.Max(4, AppServices.Settings.Current.MaxConcurrency),
            TimeoutMs = Math.Max(200, AppServices.Settings.Current.PortTimeoutMs)
        };

        // 模块名是写进快照与 PDF 的中文业务数据（显示由 LocalizationModules 映射），不翻译。
        List<string> modules = new();
        if (options.CheckExposure) modules.Add("暴露面检测");
        if (options.CheckCertificates) modules.Add("证书与协议");
        if (options.CheckFingerprint) modules.Add("资产指纹");
        if (options.CheckKnownVulnerabilities) modules.Add(VulnScanScanner.ModuleName);

        Progress<SecurityProgress> progress = new(_ => { });
        List<SecurityFinding> findings = await new SecurityScanRunner()
            .RunAsync(options, targets, progress, cancellationToken)
            .ConfigureAwait(false);

        ReportDataStore.LastSecurityFindings = findings;
        ReportDataStore.LastSecurityAt = DateTime.Now;
        ReportDataStore.LastSecurityTargetCount = targets.Count;
        ReportDataStore.LastSecurityTargets = targets;
        ReportDataStore.LastSecurityModules = modules;
        SavedReportSnapshot saved = new ReportSnapshotStore().SaveSecurityScan(findings, targets, modules);

        return McpToolCallResult.Ok(new
        {
            snapshotId = saved.Id,
            targetCount = targets.Count,
            findingCount = findings.Count,
            critical = findings.Count(f => f.Severity == SecuritySeverity.Critical),
            high = findings.Count(f => f.Severity == SecuritySeverity.High),
            medium = findings.Count(f => f.Severity == SecuritySeverity.Medium),
            findings = findings.Take(100).Select(f => new
            {
                severity = f.SeverityText,
                module = f.Module,
                target = f.Target,
                item = f.Item,
                evidence = f.Evidence,
                recommendation = f.Recommendation
            })
        });
    }

    private static async Task<McpToolCallResult> HandleRunAdAuditAsync(
        JsonObject args, CancellationToken cancellationToken)
    {
        string server = GetString(args, "server");
        if (string.IsNullOrWhiteSpace(server))
        {
            return McpToolCallResult.Fail(T("L.Mcp.Err.MissingServer"));
        }

        bool useSsl = GetBool(args, "use_ssl", false);
        int port = GetInt(args, "port", useSsl ? 636 : 389);
        bool useCurrent = GetBool(args, "use_current_account", true);
        string userName = GetString(args, "username");
        string password = GetString(args, "password");
        string domain = GetString(args, "domain");

        int credId = GetInt(args, "credential_id", 0);
        string credName = GetString(args, "credential_name");
        if (credId > 0 || !string.IsNullOrWhiteSpace(credName))
        {
            if (!TryResolveCredential(credId, credName, out string credUser, out string credPwd, out string credDomain, out string credErr))
            {
                return McpToolCallResult.Fail(credErr);
            }

            useCurrent = false;
            if (string.IsNullOrWhiteSpace(userName)) userName = credUser;
            if (string.IsNullOrEmpty(password)) password = credPwd;
            if (string.IsNullOrWhiteSpace(domain)) domain = credDomain;
        }

        AuditLoginOptions options = new()
        {
            Server = server,
            Port = port,
            UseSsl = useSsl,
            UseCurrentWindowsAccount = useCurrent,
            UserName = userName,
            Password = password,
            Domain = domain,
            StaleDays = Math.Clamp(GetInt(args, "stale_days", 180), 7, 3650)
        };

        AdAuditResult result = await Task.Run(
            () => new AdAuditService(options).Run(cancellationToken), cancellationToken).ConfigureAwait(false);
        List<PolicyGapResult> gaps = new PolicyGapService().Evaluate(result);

        ReportDataStore.LastAdAudit = result;
        ReportDataStore.LastAdAuditAt = DateTime.Now;
        SavedReportSnapshot saved = new ReportSnapshotStore().SaveAdAudit(result, null, null, false);

        return McpToolCallResult.Ok(new
        {
            snapshotId = saved.Id,
            domain = result.DomainName,
            domainController = result.DomainController,
            domainFunctionalLevel = result.DomainFunctionalLevel,
            forestFunctionalLevel = result.ForestFunctionalLevel,
            machineAccountQuota = result.MachineAccountQuota,
            users = result.UserCount,
            groups = result.GroupCount,
            computers = result.ComputerCount,
            findingCount = result.Findings.Count,
            findings = result.Findings.Select(f => new
            {
                severity = f.SeverityText,
                isUnknown = f.IsUnknown,
                category = f.Category,
                title = f.Title,
                detail = f.Detail,
                recommendation = f.Recommendation,
                affectedCount = f.AffectedItems.Count
            }),
            policyGaps = gaps.Select(g => new
            {
                id = g.Id,
                requirement = g.Requirement,
                status = g.StatusText,
                evidence = g.Evidence
            })
        });
    }

    private static McpToolCallResult HandleListSnapshots(JsonObject args)
    {
        int limit = Math.Clamp(GetInt(args, "limit", 20), 1, 60);
        List<SavedReportSnapshot> all = new ReportSnapshotStore().LoadAll();
        return McpToolCallResult.Ok(new
        {
            total = all.Count,
            snapshots = all.Take(limit).Select(s => new
            {
                id = s.Id,
                kind = s.KindText,
                capturedAt = s.CapturedAtText,
                title = s.Title,
                scope = s.ScopeSummary,
                riskSummary = s.RiskSummary
            })
        });
    }

    private static McpToolCallResult HandleGetAuditSummary()
    {
        List<SavedReportSnapshot> latest = SelectLatestPerModule(new ReportSnapshotStore().LoadAll());
        ReportInputData data = latest.Count > 0
            ? ReportSnapshotStore.MergeSnapshots(latest)
            : ReportInputData.FromMemoryStore();

        List<PolicyGapResult> gaps = data.AdAudit is not null
            ? new PolicyGapService().Evaluate(data.AdAudit)
            : new List<PolicyGapResult>();

        int critical = (data.AdAudit?.Findings.Count(f => !f.IsUnknown && f.Severity == FindingSeverity.Critical) ?? 0)
            + data.SecurityFindings.Count(f => f.Severity == SecuritySeverity.Critical);
        int high = (data.AdAudit?.Findings.Count(f => !f.IsUnknown && f.Severity == FindingSeverity.High) ?? 0)
            + data.SecurityFindings.Count(f => f.Severity == SecuritySeverity.High);
        int medium = (data.AdAudit?.Findings.Count(f => !f.IsUnknown && f.Severity == FindingSeverity.Medium) ?? 0)
            + data.SecurityFindings.Count(f => f.Severity == SecuritySeverity.Medium);
        int low = (data.AdAudit?.Findings.Count(f => !f.IsUnknown && f.Severity == FindingSeverity.Low) ?? 0)
            + data.SecurityFindings.Count(f => f.Severity == SecuritySeverity.Low);
        int unknown = (data.AdAudit?.Findings.Count(f => f.IsUnknown) ?? 0) + gaps.Count(g => g.IsUnknown);
        int weakPwd = data.OfflineEntries.Count(e => e.IsCracked && e.Strength is PasswordStrength.Critical or PasswordStrength.Weak);

        var (level, _, summary) = PdfReportService.EvaluateOverallRisk(critical, high, medium, low, unknown, weakPwd);
        List<RemediationItem> plan = PdfReportService.BuildRemediationPlan(
            data.AdAudit, data.SecurityFindings, data.OfflineEntries, gaps);

        return McpToolCallResult.Ok(new
        {
            overallRiskLevel = level,
            summary,
            counts = new { critical, high, medium, low, unknown, weakPasswords = weakPwd },
            remediationCount = plan.Count,
            topRemediations = plan.Take(10).Select(r => new
            {
                id = r.Id,
                priority = r.Priority,
                title = r.Title,
                affected = r.AffectedSummary,
                action = r.Action
            })
        });
    }

    private static McpToolCallResult HandleGenerateReport(JsonObject args)
    {
        string format = GetString(args, "format", "pdf").ToLowerInvariant();
        string outputPath = GetString(args, "output_path");
        string org = GetString(args, "organization_name");
        string assessor = GetString(args, "assessor_name");
        string snapshotIdsRaw = GetString(args, "snapshot_ids");

        List<SavedReportSnapshot> all = new ReportSnapshotStore().LoadAll();
        List<SavedReportSnapshot> selected;
        if (!string.IsNullOrWhiteSpace(snapshotIdsRaw))
        {
            HashSet<string> ids = snapshotIdsRaw
                .Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            selected = all.Where(s => ids.Contains(s.Id)).ToList();
        }
        else
        {
            selected = SelectLatestPerModule(all);
        }

        ReportInputData data = selected.Count > 0
            ? ReportSnapshotStore.MergeSnapshots(selected)
            : ReportInputData.FromMemoryStore();

        if (string.IsNullOrWhiteSpace(outputPath))
        {
            Directory.CreateDirectory(ScanHistoryService.DefaultReportFolder);
            string ext = format == "csv" ? "csv" : "pdf";
            // 文件名前缀随语言变化：没有任何代码按文件名反查，报告名是给用户看的。
            // 资源值里不能含 \ / : * ? " < > | 这些 Windows 文件名非法字符。
            string prefix = format == "csv"
                ? T("L.Mcp.ReportPrefix.Csv")
                : T("L.Mcp.ReportPrefix.Pdf");
            outputPath = Path.Combine(
                ScanHistoryService.DefaultReportFolder,
                $"{prefix}_{DateTime.Now:yyyyMMdd_HHmmss}.{ext}");
        }

        ReportOptions options = new()
        {
            OrganizationName = org,
            AssessorName = assessor
        };

        PdfReportService service = new();
        if (format == "csv")
        {
            int count = service.ExportRemediationCsvFromData(outputPath, options, data);
            return McpToolCallResult.Ok(new
            {
                format = "csv",
                path = outputPath,
                remediationCount = count
            });
        }

        ReportSummary summary = service.BuildFromData(outputPath, options, data);
        return McpToolCallResult.Ok(new
        {
            format = "pdf",
            path = outputPath,
            reportId = summary.ReportId,
            overallRiskLevel = summary.OverallRiskLevel,
            moduleCount = summary.ModuleCount,
            remediationCount = summary.RemediationCount
        });
    }

    // ---------- 辅助 ----------

    /// <summary>
    /// 按 host_id 或服务器名称/别名/IP 从主机库解析目标。
    /// - 命中唯一主机：返回其 IP 与 HostInfo（用于自动识别协议与端口）；
    /// - 命中多台同名/模糊主机：拒绝盲猜并列出候选清单；
    /// - 未在主机库命中：若传入了 host，则原样作为直连 IP/主机名。
    /// </summary>
    internal static bool TryResolveHostTarget(
        string rawHost,
        int hostId,
        IReadOnlyList<HostInfo> allHosts,
        out string resolvedIp,
        out HostInfo? matchedHost,
        out string error)
    {
        resolvedIp = string.Empty;
        matchedHost = null;
        error = string.Empty;

        if (hostId > 0)
        {
            matchedHost = allHosts.FirstOrDefault(h => h.Id == hostId);
            if (matchedHost is null)
            {
                error = Core.LocalizationService.Format("L.Mcp.Err.HostIdNotFound", hostId);
                return false;
            }

            resolvedIp = matchedHost.IpAddress;
            return true;
        }

        string key = rawHost?.Trim() ?? string.Empty;
        if (key.Length == 0)
        {
            error = T("L.Mcp.Err.HostRequired");
            return false;
        }

        // 1. 精确匹配 IP / 别名 / 主机名 / 显示名
        List<HostInfo> exact = allHosts.Where(h =>
            string.Equals(h.IpAddress, key, StringComparison.OrdinalIgnoreCase)
            || string.Equals(h.Alias, key, StringComparison.OrdinalIgnoreCase)
            || string.Equals(h.Hostname, key, StringComparison.OrdinalIgnoreCase)
            || string.Equals(h.DisplayName, key, StringComparison.OrdinalIgnoreCase)).ToList();

        if (exact.Count == 1)
        {
            matchedHost = exact[0];
            resolvedIp = matchedHost.IpAddress;
            return true;
        }

        if (exact.Count > 1)
        {
            string candidates = string.Join("；", exact.Take(8).Select(h => $"ID={h.Id} {h.DisplayName} ({h.IpAddress})"));
            error = Core.LocalizationService.Format(
                "L.Mcp.Err.HostNameAmbiguousExact", key, exact.Count, candidates);
            return false;
        }

        // 2. 模糊匹配别名 / 主机名 / 显示名
        List<HostInfo> fuzzy = allHosts.Where(h =>
            (!string.IsNullOrWhiteSpace(h.Alias) && h.Alias.Contains(key, StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrWhiteSpace(h.Hostname) && h.Hostname.Contains(key, StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrWhiteSpace(h.DisplayName) && h.DisplayName.Contains(key, StringComparison.OrdinalIgnoreCase))).ToList();

        if (fuzzy.Count == 1)
        {
            matchedHost = fuzzy[0];
            resolvedIp = matchedHost.IpAddress;
            return true;
        }

        if (fuzzy.Count > 1)
        {
            string candidates = string.Join("；", fuzzy.Take(8).Select(h => $"ID={h.Id} {h.DisplayName} ({h.IpAddress})"));
            error = Core.LocalizationService.Format(
                "L.Mcp.Err.HostNameAmbiguousFuzzy", key, fuzzy.Count, candidates);
            return false;
        }

        // 3. 主机库中不存在：按用户直接输入的临时 IP / 主机名直连
        resolvedIp = key;
        return true;
    }

    /// <summary>
    /// 解析目标协议：显式传入优先；未传入时依据主机库探测到的开放端口与系统类型自动判断。
    /// </summary>
    internal static bool TryResolveProtocol(
        string? requestedProtocol,
        HostInfo? matchedHost,
        out string protocol,
        out string error)
    {
        error = string.Empty;
        string normalized = requestedProtocol?.Trim().ToUpperInvariant() ?? string.Empty;
        if (normalized.Length > 0)
        {
            if (normalized is "RDP" or "SSH" or "TELNET")
            {
                protocol = normalized;
                return true;
            }

            protocol = string.Empty;
            error = Core.LocalizationService.Format(
                "L.Mcp.Err.UnsupportedProtocol", requestedProtocol);
            return false;
        }

        if (matchedHost is not null)
        {
            bool rdp = matchedHost.IsPort3389Open;
            bool ssh = matchedHost.IsPort22Open;
            bool telnet = matchedHost.IsPort23Open;

            if (rdp && !ssh)
            {
                protocol = "RDP";
                return true;
            }

            if (ssh && !rdp)
            {
                protocol = "SSH";
                return true;
            }

            if (rdp && ssh)
            {
                if (matchedHost.SystemType.Contains("Windows", StringComparison.OrdinalIgnoreCase))
                {
                    protocol = "RDP";
                    return true;
                }

                if (matchedHost.SystemType.Contains("Linux", StringComparison.OrdinalIgnoreCase)
                    || matchedHost.SystemType.Contains("Unix", StringComparison.OrdinalIgnoreCase))
                {
                    protocol = "SSH";
                    return true;
                }
            }

            if (telnet && !rdp && !ssh)
            {
                protocol = "TELNET";
                return true;
            }

            if (matchedHost.SystemType.Contains("Windows", StringComparison.OrdinalIgnoreCase))
            {
                protocol = "RDP";
                return true;
            }

            if (matchedHost.SystemType.Contains("Linux", StringComparison.OrdinalIgnoreCase))
            {
                protocol = "SSH";
                return true;
            }
        }

        protocol = string.Empty;
        error = T("L.Mcp.Err.CannotDetermineProtocol");
        return false;
    }

    private static bool TryResolveCredential(
        int credentialId, string credentialName, out string userName, out string password, out string domain, out string error)
    {
        userName = string.Empty;
        password = string.Empty;
        domain = string.Empty;
        error = string.Empty;

        List<CredentialEntry> all = AppServices.Credentials.GetAll(includePasswords: false);
        CredentialEntry? entry = null;

        if (credentialId > 0)
        {
            entry = all.FirstOrDefault(c => c.Id == credentialId);
            if (entry is null)
            {
                error = Core.LocalizationService.Format(
                    "L.Mcp.Err.CredentialIdNotFound", credentialId);
                return false;
            }
        }
        else if (!string.IsNullOrWhiteSpace(credentialName))
        {
            string key = credentialName.Trim();
            List<CredentialEntry> exact = all
                .Where(c => string.Equals(c.Name, key, StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (exact.Count == 1)
            {
                entry = exact[0];
            }
            else if (exact.Count > 1)
            {
                error = Core.LocalizationService.Format(
                    "L.Mcp.Err.CredentialNameDuplicated", key);
                return false;
            }
            else
            {
                List<CredentialEntry> fuzzy = all
                    .Where(c => c.Name.Contains(key, StringComparison.OrdinalIgnoreCase))
                    .ToList();
                if (fuzzy.Count == 1)
                {
                    entry = fuzzy[0];
                }
                else if (fuzzy.Count > 1)
                {
                    string list = string.Join(
                        Core.LocalizationService.Get("L.Common.ListSeparator"),
                        fuzzy.Take(6).Select(c => $"ID={c.Id} {c.Name}"));
                    error = Core.LocalizationService.Format(
                        "L.Mcp.Err.CredentialNameAmbiguous", key, list);
                    return false;
                }
                else
                {
                    error = Core.LocalizationService.Format(
                        "L.Mcp.Err.CredentialNameNotFound", key);
                    return false;
                }
            }
        }

        if (entry is null)
        {
            error = T("L.Mcp.Err.CredentialRequired");
            return false;
        }

        if (!AppServices.Credentials.EnsurePassword(entry))
        {
            error = Core.LocalizationService.Format(
                "L.Mcp.Err.CredentialPasswordUnavailable", entry.Name);
            return false;
        }

        userName = entry.UserName;
        password = entry.Password;
        domain = entry.Domain;
        return true;
    }

    private static List<SavedReportSnapshot> SelectLatestPerModule(List<SavedReportSnapshot> all)
    {
        HashSet<SnapshotModuleKind> seen = new();
        List<SavedReportSnapshot> result = new();
        foreach (SavedReportSnapshot snap in all.OrderByDescending(s => s.CapturedAt))
        {
            if (seen.Add(snap.Kind))
            {
                result.Add(snap);
            }
        }

        return result;
    }

    private static async Task<(string Host, int Port, bool Open)> ProbePortAsync(
        string host, int port, int timeoutMs, SemaphoreSlim gate, CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using TcpClient client = new();
            using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeoutMs);
            await client.ConnectAsync(host, port, timeoutCts.Token).ConfigureAwait(false);
            return (host, port, true);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return (host, port, false);
        }
        finally
        {
            gate.Release();
        }
    }

    private static List<string> ExpandTargets(string raw, int maxTargets, out string error)
    {
        error = string.Empty;
        List<string> result = new();
        string trimmed = raw.Trim();
        if (trimmed.Contains('/'))
        {
            try
            {
                List<string> expanded = CidrParser.Expand(trimmed);
                if (expanded.Count > maxTargets)
                {
                    error = Core.LocalizationService.Format(
                        "L.Mcp.Err.CidrTooMany", expanded.Count, maxTargets);
                    return result;
                }

                return expanded;
            }
            catch (FormatException exception)
            {
                error = exception.Message;
                return result;
            }
        }

        foreach (string token in trimmed.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
        {
            result.Add(token.Trim());
            if (result.Count > maxTargets)
            {
                error = Core.LocalizationService.Format("L.Mcp.Err.TooManyTargets", maxTargets);
                return new List<string>();
            }
        }

        return result;
    }

    private static List<int> ParsePorts(string raw, out string error)
    {
        error = string.Empty;
        HashSet<int> ports = new();
        foreach (string part in raw.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
        {
            string item = part.Trim();
            int dash = item.IndexOf('-');
            if (dash > 0)
            {
                if (!int.TryParse(item[..dash], NumberStyles.None, CultureInfo.InvariantCulture, out int start)
                    || !int.TryParse(item[(dash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int end)
                    || start < 1 || end > 65535 || start > end)
                {
                    error = Core.LocalizationService.Format("L.Mcp.Err.BadPortRange", item);
                    return new List<int>();
                }

                for (int p = start; p <= end; p++)
                {
                    ports.Add(p);
                    if (ports.Count > 1000)
                    {
                        error = T("L.Mcp.Err.TooManyPorts");
                        return new List<int>();
                    }
                }
            }
            else
            {
                if (!int.TryParse(item, NumberStyles.None, CultureInfo.InvariantCulture, out int port)
                    || port is < 1 or > 65535)
                {
                    error = Core.LocalizationService.Format("L.Mcp.Err.BadPort", item);
                    return new List<int>();
                }

                ports.Add(port);
            }
        }

        if (ports.Count == 0)
        {
            error = T("L.Mcp.Err.NoValidPort");
        }

        return ports.OrderBy(p => p).ToList();
    }

    private static string Truncate(string text, int maxLength) =>
        text.Length <= maxLength ? text : text[..maxLength] + T("L.Mcp.OutputTruncated");

    private static string GetString(JsonObject obj, string key, string fallback = "") =>
        obj[key]?.GetValue<string>()?.Trim() ?? fallback;

    private static int GetInt(JsonObject obj, string key, int fallback)
    {
        JsonNode? node = obj[key];
        if (node is null) return fallback;
        if (node is JsonValue v)
        {
            if (v.TryGetValue(out int iv)) return iv;
            if (v.TryGetValue(out string? sv) && int.TryParse(sv, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
            {
                return parsed;
            }
        }

        return fallback;
    }

    private static bool GetBool(JsonObject obj, string key, bool fallback)
    {
        JsonNode? node = obj[key];
        if (node is null) return fallback;
        if (node is JsonValue v)
        {
            if (v.TryGetValue(out bool bv)) return bv;
            if (v.TryGetValue(out string? sv) && bool.TryParse(sv, out bool parsed))
            {
                return parsed;
            }
        }

        return fallback;
    }

    private static JsonObject Prop(string type, string description) => new()
    {
        ["type"] = type,
        ["description"] = description
    };

    private static JsonObject BuildSchema(Dictionary<string, JsonObject> properties, params string[] required)
    {
        JsonObject propsObj = new();
        foreach ((string key, JsonObject value) in properties)
        {
            propsObj[key] = value;
        }

        JsonObject schema = new()
        {
            ["type"] = "object",
            ["properties"] = propsObj
        };

        if (required.Length > 0)
        {
            JsonArray req = new();
            foreach (string r in required)
            {
                req.Add(r);
            }

            schema["required"] = req;
        }

        return schema;
    }
}
