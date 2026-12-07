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

    /// <summary>返回当前模式下所有可用 MCP 工具定义。</summary>
    public IReadOnlyList<McpToolDefinition> ListTools(bool allowRemoteControl)
    {
        List<McpToolDefinition> tools = new()
        {
            new()
            {
                Name = "innerconnect_list_hosts",
                Description = "查询 InnerConnect 主机库清单，返回主机 IP、名称、操作系统、分组与开放端口（RDP/SSH/Telnet）。支持关键词与分组筛选。",
                ReadOnlyHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["keyword"] = Prop("string", "按 IP、主机名、备注模糊筛选（可选）"),
                        ["group"] = Prop("string", "按分组名称精确筛选（可选）"),
                        ["limit"] = Prop("integer", "最多返回条数，默认 50，最大 500")
                    })
            },
            new()
            {
                Name = "innerconnect_list_groups",
                Description = "列出 InnerConnect 主机分组树（含分组 ID、名称、层级、父子关系与汇总主机数）。",
                ReadOnlyHint = true,
                InputSchema = BuildSchema(new())
            },
            new()
            {
                Name = "innerconnect_list_credentials",
                Description = "列出已保存凭据的元数据（ID、名称、用户名、域、协议、备注）。安全边界：绝不返回密码明文；调用远程连接工具时可直接传 credential_id 引用。",
                ReadOnlyHint = true,
                InputSchema = BuildSchema(new())
            },
            new()
            {
                Name = "innerconnect_scan_ports",
                Description = "对指定目标（IP、主机名或 CIDR，单次最多 256 目标 / 5000 组合）执行并发 TCP 端口扫描，返回开放端口清单。",
                ReadOnlyHint = true,
                OpenWorldHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["target"] = Prop("string", "目标 IP、主机名或 CIDR，如 10.0.0.15 或 10.0.0.0/28"),
                        ["ports"] = Prop("string", "端口列表，支持逗号和范围，如 22,80,443,445,3389 或 8000-8010"),
                        ["timeout_ms"] = Prop("integer", "单端口超时毫秒数，默认 500（范围 100~5000）")
                    },
                    "target", "ports")
            },
            new()
            {
                Name = "innerconnect_network_diagnose",
                Description = "执行只读网络诊断查询：支持 ping、dns（正向解析）、reverse_dns、mx、ns、http_headers。",
                ReadOnlyHint = true,
                OpenWorldHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["action"] = Prop("string", "操作类型：ping | dns | reverse_dns | mx | ns | http_headers"),
                        ["target"] = Prop("string", "目标主机名、IP、域名或 URL")
                    },
                    "action", "target")
            },
            new()
            {
                Name = "innerconnect_run_security_scan",
                Description = "对指定内网目标执行只读安全检测（暴露面 SMB/SNMP/中间件、TLS 证书与协议、资产指纹、本地漏洞库比对），返回结构化发现并自动保存快照。",
                ReadOnlyHint = true,
                OpenWorldHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["targets"] = Prop("string", "目标 IP/主机名（多个用逗号分隔，最多 64 个）"),
                        ["check_exposure"] = Prop("boolean", "是否检查暴露面（SMB/SNMP/中间件），默认 true"),
                        ["check_certificates"] = Prop("boolean", "是否检查 TLS 证书与弱协议，默认 true"),
                        ["check_fingerprint"] = Prop("boolean", "是否采集资产端口指纹，默认 true"),
                        ["check_vulns"] = Prop("boolean", "是否比对本地漏洞库，默认 false")
                    },
                    "targets")
            },
            new()
            {
                Name = "innerconnect_run_ad_audit",
                Description = "对指定域控执行只读 AD 活动目录体检（密码策略、账号/Kerberos/特权、委派、域基础设施、AD CS ESC1 与 CIS/等保基线差距），并自动落盘快照。",
                ReadOnlyHint = true,
                OpenWorldHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["server"] = Prop("string", "域控 FQDN 或 IP，如 dc01.corp.local"),
                        ["port"] = Prop("integer", "LDAP 端口，默认 389（启用 use_ssl 时默认 636）"),
                        ["use_ssl"] = Prop("boolean", "是否启用 LDAPS 加密传输，默认 false"),
                        ["use_current_account"] = Prop("boolean", "是否使用当前 Windows 域账号认证，默认 true"),
                        ["username"] = Prop("string", "显式只读查询账号（use_current_account=false 时必填）"),
                        ["password"] = Prop("string", "显式账号密码（只用于本次绑定，不保存）"),
                        ["domain"] = Prop("string", "域名，如 corp.local 或 CORP（可选）"),
                        ["credential_id"] = Prop("integer", "可选：引用凭据库中的凭据 ID，免传明文密码"),
                        ["stale_days"] = Prop("integer", "闲置未登录判定天数，默认 180")
                    },
                    "server")
            },
            new()
            {
                Name = "innerconnect_list_snapshots",
                Description = "列出本地持久化的历次检查快照（AD 域审计、主机安全检测、漏洞扫描、口令强度审计），可用于后续综合报告汇编。",
                ReadOnlyHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["limit"] = Prop("integer", "最多返回条数，默认 20")
                    })
            },
            new()
            {
                Name = "innerconnect_get_audit_summary",
                Description = "汇总最新各模块检查快照的总体安全态势（综合风险评级、各严重级别统计与待整改项数量）。",
                ReadOnlyHint = true,
                InputSchema = BuildSchema(new())
            },
            new()
            {
                Name = "innerconnect_generate_report",
                Description = "合并指定快照（或默认各模块最新一份）生成正式 8 章 PDF 安全检查评估报告，或导出 P0/P1/P2 整改台账 CSV。",
                ReadOnlyHint = false,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["format"] = Prop("string", "输出格式：pdf（默认）或 csv（整改台账）"),
                        ["output_path"] = Prop("string", "可选：保存路径；留空自动保存到程序 reports 目录"),
                        ["organization_name"] = Prop("string", "受检单位或项目名称（可选）"),
                        ["assessor_name"] = Prop("string", "检查执行人姓名（可选）"),
                        ["snapshot_ids"] = Prop("string", "可选：逗号分隔的快照 ID 列表；留空自动合并各模块最新一份")
                    })
            }
        };

        if (allowRemoteControl)
        {
            tools.Add(new McpToolDefinition
            {
                Name = "innerconnect_open_connection",
                Description = "对接远程协议（RDP / SSH / Telnet），在 InnerConnect 中免弹窗直接打开内嵌远程会话或启动外部客户端。支持直接传服务器名称/别名/IP 或 host_id（自动反查主机库 IP、开放协议与端口），凭据支持直接传用户名密码，或传 credential_id / credential_name 安全引用本机加密凭据库。",
                ReadOnlyHint = false,
                DestructiveHint = false,
                OpenWorldHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["host"] = Prop("string", "目标主机 IP、主机名，或主机库中的服务器名称/别名（如 财务服务器），与 host_id 二选一"),
                        ["host_id"] = Prop("integer", "可选：主机库中的主机 ID（精确指定目标）"),
                        ["protocol"] = Prop("string", "可选：rdp | ssh | telnet；留空时若命中主机库则按开放端口与系统自动识别"),
                        ["port"] = Prop("integer", "可选：目标端口；留空优先使用主机库记录端口，其次全局默认端口"),
                        ["username"] = Prop("string", "登录用户名（与 credential_id / credential_name 二选一）"),
                        ["password"] = Prop("string", "登录密码（仅用于建立本次会话，不落盘不写日志）"),
                        ["domain"] = Prop("string", "RDP 登录域（可选）"),
                        ["credential_id"] = Prop("integer", "可选：引用凭据库中的 ID，免明文传密码"),
                        ["credential_name"] = Prop("string", "可选：按凭据名称引用凭据库（如 域管理员），免明文传密码"),
                        ["mode"] = Prop("string", "打开方式：embedded（默认，内嵌页签，支持 RDP/SSH）或 external（外部客户端）"),
                        ["use_gateway"] = Prop("boolean", "是否启用 RDP 网关（可选）"),
                        ["gateway_host"] = Prop("string", "RDP 网关地址，如 gateway.corp.local:443（可选）")
                    })
            });

            tools.Add(new McpToolDefinition
            {
                Name = "innerconnect_run_ssh_command",
                Description = "通过 SSH 协议在目标主机上执行单条远程命令并返回退出码与输出（自动写入命令审计日志，仅记命令不记输出）。支持直接传服务器名称/IP 或 host_id，支持账号密码或 credential_id / credential_name。",
                ReadOnlyHint = false,
                DestructiveHint = true,
                OpenWorldHint = true,
                InputSchema = BuildSchema(
                    new()
                    {
                        ["host"] = Prop("string", "目标主机 IP、主机名或主机库中的服务器名称/别名（与 host_id 二选一）"),
                        ["host_id"] = Prop("integer", "可选：主机库中的主机 ID"),
                        ["port"] = Prop("integer", "SSH 端口（可选，默认优先使用主机库记录端口，其次全局 SSH 端口）"),
                        ["username"] = Prop("string", "SSH 用户名（传 credential_id / credential_name 时可省略）"),
                        ["password"] = Prop("string", "SSH 密码（传 credential_id / credential_name 时可省略）"),
                        ["credential_id"] = Prop("integer", "可选：引用凭据库 ID，免明文传密码"),
                        ["credential_name"] = Prop("string", "可选：按凭据名称引用凭据库，免明文传密码"),
                        ["command"] = Prop("string", "要执行的单条远程 Shell 命令"),
                        ["timeout_seconds"] = Prop("integer", "命令超时秒数，默认 15（范围 1~60）")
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
                    : McpToolCallResult.Fail("当前设置未允许通过 MCP 发起远程连接。请在「设置 → MCP 服务接口」中勾选允许远程控制。"),
                "innerconnect_run_ssh_command" => allowRemoteControl
                    ? await HandleRunSshCommandAsync(arguments, cancellationToken).ConfigureAwait(false)
                    : McpToolCallResult.Fail("当前设置未允许通过 MCP 执行远程 SSH 命令。请在「设置 → MCP 服务接口」中勾选允许远程控制。"),
                _ => McpToolCallResult.Fail($"未知工具：{toolName}")
            };
        }
        catch (OperationCanceledException)
        {
            return McpToolCallResult.Fail("操作已取消或超时。");
        }
        catch (Exception exception)
        {
            return McpToolCallResult.Fail($"工具执行失败：{exception.Message}");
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
            note = "安全策略：仅返回凭据元数据，不暴露密码明文；远程连接工具可传 credential_id 直接引用。",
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
            return McpToolCallResult.Fail("port 必须是 1~65535 的整数。");
        }

        string mode = GetString(args, "mode", "embedded").ToLowerInvariant();
        bool embedded = mode != "external" && protocol is "RDP" or "SSH";

        RdpGatewaySettings? gateway = null;
        if (GetBool(args, "use_gateway", false))
        {
            string gwHost = GetString(args, "gateway_host");
            if (string.IsNullOrWhiteSpace(gwHost))
            {
                return McpToolCallResult.Fail("启用 RDP 网关（use_gateway=true）时必须填写 gateway_host。");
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
            return McpToolCallResult.Fail("当前无活跃 GUI 主窗口，无法打开交互式远程会话（SSH 自动化可使用 innerconnect_run_ssh_command）。");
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
                ? "主窗口未响应连接请求，请确认远程连接页已加载。"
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
            return McpToolCallResult.Fail("缺少必填参数 command。");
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
            return McpToolCallResult.Fail("port 必须是 1~65535 的整数。");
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
            return McpToolCallResult.Fail("必须提供 SSH 用户名（username）或凭据引用（credential_id / credential_name）。");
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
                AppServices.Database.LogCommand(host, userName, commandText, "MCP 执行失败");
                AppEvents.RaiseCommandLogged();
                return McpToolCallResult.Fail($"SSH 命令执行失败：{exception.Message}");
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
            return McpToolCallResult.Fail("缺少必填参数 target 或 ports。");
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
            return McpToolCallResult.Fail(
                $"扫描组合数（{targets.Count} 目标 × {ports.Count} 端口 = {combinations}）超过 MCP 单次上限 {MaxMcpScanCombinations}，请缩小范围。");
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
            return McpToolCallResult.Fail("缺少必填参数 action 或 target。");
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
            _ => throw new InvalidOperationException($"不支持的诊断类型：{action}（支持 ping/dns/reverse_dns/mx/ns/http_headers）。")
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
            return McpToolCallResult.Fail("请提供至少一个扫描目标（targets）。");
        }

        if (targets.Count > 64)
        {
            return McpToolCallResult.Fail("MCP 单次安全检测最多支持 64 个目标，请分批执行。");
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
            return McpToolCallResult.Fail("缺少必填参数 server（域控 FQDN 或 IP）。");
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
            string prefix = format == "csv" ? "MCP_安全整改台账" : "MCP_综合安全检查评估报告";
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
                error = $"未在主机库找到 ID 为 {hostId} 的主机，请先调用 innerconnect_list_hosts 查询。";
                return false;
            }

            resolvedIp = matchedHost.IpAddress;
            return true;
        }

        string key = rawHost?.Trim() ?? string.Empty;
        if (key.Length == 0)
        {
            error = "请提供目标主机（host：IP、主机名或服务器名称/别名）或 host_id。";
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
            error = $"名称「{key}」精确匹配到 {exact.Count} 台主机，请指定 host_id 或具体 IP：{candidates}";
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
            error = $"名称「{key}」模糊匹配到 {fuzzy.Count} 台主机，请指定 host_id 或具体 IP：{candidates}";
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
            error = $"不支持的协议「{requestedProtocol}」，protocol 必须是 rdp、ssh 或 telnet。";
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
        error = "无法自动确定协议，请明确指定 protocol（rdp / ssh / telnet）。";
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
                error = $"未找到 ID 为 {credentialId} 的凭据，请先调用 innerconnect_list_credentials 查看可用凭据。";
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
                error = $"凭据名称「{key}」命中多条记录，请改用 credential_id 精确指定。";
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
                    string list = string.Join("、", fuzzy.Take(6).Select(c => $"ID={c.Id} {c.Name}"));
                    error = $"凭据名称「{key}」匹配到多条记录，请改用 credential_id：{list}";
                    return false;
                }
                else
                {
                    error = $"未找到名为「{key}」的凭据，请先调用 innerconnect_list_credentials 查看可用凭据。";
                    return false;
                }
            }
        }

        if (entry is null)
        {
            error = "未提供有效的凭据 ID 或名称。";
            return false;
        }

        if (!AppServices.Credentials.EnsurePassword(entry))
        {
            error = $"凭据「{entry.Name}」的密码无法在本机解密，请在程序界面中重新录入。";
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
                    error = $"CIDR 展开得到 {expanded.Count} 个地址，超过 MCP 单次上限 {maxTargets}。";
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
                error = $"目标数量超过 MCP 单次上限 {maxTargets}。";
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
                    error = $"非法端口范围：{item}";
                    return new List<int>();
                }

                for (int p = start; p <= end; p++)
                {
                    ports.Add(p);
                    if (ports.Count > 1000)
                    {
                        error = "单次端口数量不能超过 1000 个。";
                        return new List<int>();
                    }
                }
            }
            else
            {
                if (!int.TryParse(item, NumberStyles.None, CultureInfo.InvariantCulture, out int port)
                    || port is < 1 or > 65535)
                {
                    error = $"非法端口号：{item}";
                    return new List<int>();
                }

                ports.Add(port);
            }
        }

        if (ports.Count == 0)
        {
            error = "请提供至少一个有效端口。";
        }

        return ports.OrderBy(p => p).ToList();
    }

    private static string Truncate(string text, int maxLength) =>
        text.Length <= maxLength ? text : text[..maxLength] + "\n...[输出已截断]";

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
