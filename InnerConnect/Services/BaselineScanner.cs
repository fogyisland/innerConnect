using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Management;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 主机基线核查：通过 WMI / 注册表只读读取补丁、防火墙、远程桌面、共享。
/// 需要目标主机开放 WMI（135/RPC）并提供具备读取权限的账号。
///
/// 设计要点：每一项检查都独立 try/catch，任何一项失败都不能影响其余项。
/// 之前的实现里 <see cref="CheckFirewall"/> 只 catch <c>ManagementException</c>，
/// 一旦抛出别的异常（如 <c>UnauthorizedAccessException</c>），
/// 后面的 RDP 与共享检查就全部不执行，且外层看到的是"整个主机失败"。
/// </summary>
public sealed class BaselineScanner
{
    /// <summary>远程 WMI 连接超时。ConnectionOptions.Timeout 是操作超时，不是连接超时。</summary>
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(10);

    private readonly SecurityScanOptions _options;

    public BaselineScanner(SecurityScanOptions options)
    {
        _options = options;
    }

    public Task<List<SecurityFinding>> ScanAsync(
        IReadOnlyList<string> targets,
        IProgress<SecurityProgress> progress,
        CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            List<SecurityFinding> findings = new();
            int completed = 0;
            foreach (string target in targets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    findings.AddRange(ScanHost(target, cancellationToken));
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception exception)
                {
                    findings.Add(new SecurityFinding
                    {
                        Module = "基线",
                        Target = target,
                        Item = Core.LocalizationService.Get("L.Baseline.WmiFailed.Item"),
                        Severity = SecuritySeverity.Info,
                        Evidence = Describe(exception),
                        Recommendation = Core.LocalizationService.Get(
                            "L.Baseline.WmiFailed.Recommendation"),
                        IsUncertain = false
                    });
                }

                completed++;
                progress.Report(new SecurityProgress
                {
                    Phase = Core.LocalizationService.Get("L.ScanPhase.Baseline"),
                    Completed = completed,
                    Total = targets.Count,
                    Findings = findings.Count,
                    Current = target
                });
            }

            return findings;
        }, cancellationToken);
    }

    private List<SecurityFinding> ScanHost(string target, CancellationToken cancellationToken)
    {
        List<SecurityFinding> findings = new();
        ConnectionOptions options = new()
        {
            Impersonation = ImpersonationLevel.Impersonate,
            EnablePrivileges = true,
            Timeout = TimeSpan.FromSeconds(20)
        };

        if (!string.IsNullOrWhiteSpace(_options.UserName))
        {
            options.Username = string.IsNullOrWhiteSpace(_options.Domain)
                ? _options.UserName
                : $"{_options.Domain}\\{_options.UserName}";
            options.Password = _options.Password;
        }

        ManagementScope scope = new($@"\\{target}\root\cimv2", options);
        scope.Connect();

        cancellationToken.ThrowIfCancellationRequested();

        // 每项检查独立兜底：一项读不到不应吞掉其余项。
        RunGuarded(Core.LocalizationService.Get("L.Baseline.Check.OsAndPatch"), target, findings,
            () => CheckOperatingSystem(scope, target, findings));
        cancellationToken.ThrowIfCancellationRequested();

        RunGuarded(Core.LocalizationService.Get("L.Baseline.Check.Firewall"), target, findings,
            () => CheckFirewall(scope, target, findings));
        cancellationToken.ThrowIfCancellationRequested();

        RunGuarded(Core.LocalizationService.Get("L.Baseline.Check.Rdp"), target, findings,
            () => CheckRdp(scope, target, findings));
        cancellationToken.ThrowIfCancellationRequested();

        RunGuarded(Core.LocalizationService.Get("L.Baseline.Check.Shares"), target, findings,
            () => CheckShares(scope, target, findings));

        return findings;
    }

    /// <summary>
    /// 执行单项检查。失败时产出一条 Info 级「未能读取」，而不是静默跳过 ——
    /// 「读不到」与「没问题」必须严格区分。
    /// </summary>
    private static void RunGuarded(string item, string target, List<SecurityFinding> findings, Action action)
    {
        try
        {
            action();
        }
        catch (ManagementException exception)
        {
            Debug.WriteLine($"{item}读取失败 {target}: {exception.Message}");
            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = Core.LocalizationService.Format("L.Baseline.Guarded.Incomplete.Item", item),
                Severity = SecuritySeverity.Info,
                Evidence = Describe(exception),
                Recommendation = Core.LocalizationService.Format(
                    "L.Baseline.Guarded.Incomplete.Recommendation", item),
                IsUncertain = false
            });
        }
        catch (UnauthorizedAccessException exception)
        {
            Debug.WriteLine($"{item}权限不足 {target}: {exception.Message}");
            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = Core.LocalizationService.Format("L.Baseline.Guarded.Denied.Item", item),
                Severity = SecuritySeverity.Info,
                Evidence = Describe(exception),
                Recommendation = Core.LocalizationService.Get(
                    "L.Baseline.Guarded.Denied.Recommendation"),
                IsUncertain = false
            });
        }
        catch (Exception exception)
        {
            Debug.WriteLine($"{item}异常 {target}: {exception}");
            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = Core.LocalizationService.Format("L.Baseline.Guarded.Incomplete.Item", item),
                Severity = SecuritySeverity.Info,
                Evidence = Describe(exception),
                Recommendation = Core.LocalizationService.Format(
                    "L.Baseline.Guarded.Incomplete.Recommendation", item),
                IsUncertain = false
            });
        }
    }

    private static string Describe(Exception exception) =>
        $"{exception.GetType().Name}: {exception.Message.Trim()}";

    private static void CheckOperatingSystem(ManagementScope scope, string target, List<SecurityFinding> findings)
    {
        int productType = 0;
        string buildNumber = string.Empty;

        using (ManagementObjectSearcher searcher = new(scope, new ObjectQuery(
            "SELECT Caption, Version, BuildNumber, ProductType, LastBootUpTime FROM Win32_OperatingSystem")))
        {
            foreach (ManagementObject item in searcher.Get().Cast<ManagementObject>())
            {
                string caption = Convert.ToString(item["Caption"], CultureInfo.InvariantCulture) ?? string.Empty;
                string version = Convert.ToString(item["Version"], CultureInfo.InvariantCulture) ?? string.Empty;
                buildNumber = Convert.ToString(item["BuildNumber"], CultureInfo.InvariantCulture) ?? string.Empty;
                productType = ToInt(item["ProductType"]);

                WindowsSupportVerdict verdict = WindowsSupportPolicy.Evaluate(
                    version, buildNumber, productType, DateTime.Now);

                if (!verdict.Recognized)
                {
                    findings.Add(new SecurityFinding
                    {
                        Module = "基线",
                        Target = target,
                        Item = Core.LocalizationService.Get("L.Baseline.Support.Unknown.Item"),
                        Severity = SecuritySeverity.Info,
                        Evidence = $"{caption} ({version})，{verdict.Evidence}",
                        Recommendation = Core.LocalizationService.Get(
                            "L.Baseline.Support.Unknown.Recommendation"),
                        IsUncertain = false
                    });
                }
                else if (verdict.IsExpired)
                {
                    findings.Add(new SecurityFinding
                    {
                        Module = "基线",
                        Target = target,
                        Item = Core.LocalizationService.Format(
                            "L.Baseline.Support.Expired.Item", verdict.ProductName),
                        Severity = verdict.Severity,
                        Evidence = $"{caption} ({version}.{buildNumber})，{verdict.Evidence}",
                        Recommendation = Core.LocalizationService.Get(
                            "L.Baseline.Support.Expired.Recommendation"),
                        IsUncertain = false
                    });
                }
                else if (verdict.IsAmbiguous)
                {
                    findings.Add(new SecurityFinding
                    {
                        Module = "基线",
                        Target = target,
                        Item = Core.LocalizationService.Format(
                            "L.Baseline.Support.Ambiguous.Item", verdict.ProductName),
                        Severity = SecurityFindingSeverityFloor(verdict.Severity),
                        Evidence = $"{caption} ({version}.{buildNumber})，{verdict.Evidence}",
                        Recommendation = Core.LocalizationService.Get(
                            "L.Baseline.Support.Ambiguous.Recommendation"),

                        // 版本内停支日期差异导致无法判定——必须让报告知道这条要人工确认。
                        IsUncertain = true
                    });
                }
            }
        }

        CheckHotfixes(scope, target, findings);
    }

    /// <summary>版本口径不确定时降一级，避免把仍受支持的企业版误报为高危。</summary>
    private static SecuritySeverity SecurityFindingSeverityFloor(SecuritySeverity severity) =>
        severity > SecuritySeverity.Medium ? SecuritySeverity.Medium : severity;

    private static void CheckHotfixes(ManagementScope scope, string target, List<SecurityFinding> findings)
    {
        using ManagementObjectSearcher hotfixSearcher = new(scope, new ObjectQuery(
            "SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering"));

        DateTime? latest = null;
        int count = 0;
        int unparsable = 0;
        foreach (ManagementObject item in hotfixSearcher.Get().Cast<ManagementObject>())
        {
            count++;
            string installedOn = Convert.ToString(item["InstalledOn"], CultureInfo.InvariantCulture) ?? string.Empty;
            if (string.IsNullOrWhiteSpace(installedOn))
            {
                unparsable++;
                continue;
            }

            if (TryParseWmiDate(installedOn, out DateTime date))
            {
                if (latest is null || date > latest)
                {
                    latest = date;
                }
            }
            else
            {
                unparsable++;
            }
        }

        if (count == 0)
        {
            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = Core.LocalizationService.Get("L.Baseline.Patch.NoRecords.Item"),
                Severity = SecuritySeverity.Medium,
                Evidence = Core.LocalizationService.Get("L.Baseline.Patch.NoRecords.Evidence"),
                Recommendation = Core.LocalizationService.Get(
                    "L.Baseline.Patch.NoRecords.Recommendation"),
                IsUncertain = false
            });
            return;
        }

        if (latest is null)
        {
            // 有记录但一条日期都解析不出来：以前这里静默通过，等于把「没查出来」当「没问题」。
            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = Core.LocalizationService.Get("L.Baseline.Patch.Unparsable.Item"),
                Severity = SecuritySeverity.Info,
                Evidence = Core.LocalizationService.Format(
                    "L.Baseline.Patch.Unparsable.Evidence", count, unparsable),
                Recommendation = Core.LocalizationService.Get(
                    "L.Baseline.Patch.Unparsable.Recommendation"),
                IsUncertain = false
            });
            return;
        }

        double days = (DateTime.Now.Date - latest.Value.Date).TotalDays;
        if (days > 90)
        {
            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = Core.LocalizationService.Format("L.Baseline.Patch.Stale.Item", latest.Value),
                Severity = SecuritySeverity.Medium,
                Evidence = Core.LocalizationService.Format(
                        "L.Baseline.Patch.Stale.Evidence", count, latest.Value, days)
                    + (unparsable > 0
                        ? Core.LocalizationService.Format(
                            "L.Baseline.Patch.Stale.EvidenceUnparsable", unparsable)
                        : string.Empty),
                Recommendation = Core.LocalizationService.Get(
                    "L.Baseline.Patch.Stale.Recommendation"),
                IsUncertain = false
            });
        }
    }

    /// <summary>
    /// WMI 的 <c>InstalledOn</c> 是 en-US 风格的 <c>M/d/yyyy</c> 字符串（实测返回
    /// <c>10/28/2026</c>，与目标机区域设置无关）。这里两种格式都试：
    /// 先按 <c>M/d/yyyy</c> 精确解析，失败再退回通用解析，避免因区域差异整条丢失。
    /// </summary>
    internal static bool TryParseWmiDate(string value, out DateTime result)
    {
        string trimmed = value.Trim();
        return DateTime.TryParseExact(trimmed, "M/d/yyyy", CultureInfo.InvariantCulture,
                   DateTimeStyles.None, out result)
            || DateTime.TryParse(trimmed, CultureInfo.InvariantCulture, DateTimeStyles.None, out result);
    }

    private static void CheckFirewall(ManagementScope scope, string target, List<SecurityFinding> findings)
    {
        ManagementScope firewallScope = new(
            $@"\\{scope.Path.Server}\root\StandardCimv2", scope.Options);
        firewallScope.Connect();

        using ManagementObjectSearcher searcher = new(firewallScope, new ObjectQuery(
            "SELECT Name, Enabled FROM MSFT_NetFirewallProfile"));

        int profiles = 0;
        foreach (ManagementObject item in searcher.Get().Cast<ManagementObject>())
        {
            profiles++;
            string name = Convert.ToString(item["Name"], CultureInfo.InvariantCulture) ?? string.Empty;

            // Enabled 实测为 UInt16（0/1）。读不到时不能默认成"已启用"，
            // 也不能默认成"未启用" —— 单独报一条无法读取。
            bool? enabled = ToNullableBool(item["Enabled"]);
            if (enabled is null)
            {
                findings.Add(new SecurityFinding
                {
                    Module = "基线",
                    Target = target,
                    Item = Core.LocalizationService.Format(
                        "L.Baseline.Firewall.Unreadable.Item", name),
                    Severity = SecuritySeverity.Info,
                    Evidence = Core.LocalizationService.Format(
                        "L.Baseline.Firewall.Unreadable.Evidence", name),
                    Recommendation = Core.LocalizationService.Get(
                        "L.Baseline.Firewall.Unreadable.Recommendation"),
                    IsUncertain = false
                });
                continue;
            }

            if (enabled == false)
            {
                findings.Add(new SecurityFinding
                {
                    Module = "基线",
                    Target = target,
                    Item = Core.LocalizationService.Format(
                        "L.Baseline.Firewall.Disabled.Item", name),
                    Severity = SecuritySeverity.Medium,
                    Evidence = $"MSFT_NetFirewallProfile.Enabled = False（{name}）。",
                    Recommendation = Core.LocalizationService.Get(
                        "L.Baseline.Firewall.Disabled.Recommendation"),
                    IsUncertain = false
                });
            }
        }

        if (profiles == 0)
        {
            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = Core.LocalizationService.Get("L.Baseline.Firewall.NoProfile.Item"),
                Severity = SecuritySeverity.Info,
                Evidence = Core.LocalizationService.Get("L.Baseline.Firewall.NoProfile.Evidence"),
                Recommendation = Core.LocalizationService.Get(
                    "L.Baseline.Firewall.NoProfile.Recommendation"),
                IsUncertain = false
            });
        }
    }

    /// <summary>
    /// 远程桌面检查。
    ///
    /// 原实现查询 <c>Win32_TSGeneralSetting.fDenyTSConnections</c>，但该属性
    /// <b>不属于</b>这个类（实测直接抛 <c>ManagementException: 无效查询</c>），
    /// 异常被吞掉后整条发现从未产生过 —— 远程桌面要么开着要么关着，报告里永远没有记录。
    ///
    /// 正确来源有两个，互相印证：
    /// <list type="bullet">
    /// <item><c>Win32_TerminalServiceSetting.TerminalServerMode</c>（0=关闭，1=启用）</item>
    /// <item>注册表 <c>HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections</c>
    ///       （1=关闭），用 <c>StdRegProv</c> 可远程读取</item>
    /// </list>
    /// NLA 状态在 <c>Win32_TSGeneralSetting.UserAuthenticationRequired</c>（1=已启用）。
    /// </summary>
    private static void CheckRdp(ManagementScope scope, string target, List<SecurityFinding> findings)
    {
        bool? rdpEnabled = TryReadRdpEnabled(scope);
        bool? nlaRequired = TryReadNla(scope);

        findings.AddRange(EvaluateRdp(target, rdpEnabled, nlaRequired));
    }

    /// <summary>
    /// 由已读到的两个状态推导发现项。
    ///
    /// 抽成纯函数是为了能确定性地验证「RDP 开着」这条路径 ——
    /// 本机 RDP 是关闭的，端到端跑只会返回空，测不到真正要测的分支
    /// （SMB 那次就是被"看起来验证过了"骗过一次）。
    /// </summary>
    internal static List<SecurityFinding> EvaluateRdp(string target, bool? rdpEnabled, bool? nlaRequired)
    {
        List<SecurityFinding> findings = new();

        if (rdpEnabled is null)
        {
            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = Core.LocalizationService.Get("L.Baseline.Rdp.Unreadable.Item"),
                Severity = SecuritySeverity.Info,
                Evidence = Core.LocalizationService.Get("L.Baseline.Rdp.Unreadable.Evidence"),
                Recommendation = Core.LocalizationService.Get(
                    "L.Baseline.Rdp.Unreadable.Recommendation"),
                IsUncertain = false
            });
            return findings;
        }

        if (rdpEnabled == false)
        {
            // RDP 已关闭，无需再谈 NLA。
            return findings;
        }

        if (nlaRequired is null)
        {
            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = Core.LocalizationService.Get("L.Baseline.Rdp.EnabledNlaUnknown.Item"),
                Severity = SecuritySeverity.Low,
                Evidence = Core.LocalizationService.Get(
                    "L.Baseline.Rdp.EnabledNlaUnknown.Evidence"),
                Recommendation = Core.LocalizationService.Get(
                    "L.Baseline.Rdp.EnabledNlaUnknown.Recommendation"),
                IsUncertain = false
            });
            return findings;
        }

        findings.Add(nlaRequired == true
            ? new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = Core.LocalizationService.Get("L.Baseline.Rdp.EnabledNlaOn.Item"),
                Severity = SecuritySeverity.Info,
                Evidence = "TerminalServerMode = 1，UserAuthenticationRequired = 1。",
                Recommendation = Core.LocalizationService.Get(
                    "L.Baseline.Rdp.EnabledNlaOn.Recommendation"),
                IsUncertain = false
            }
            : new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = Core.LocalizationService.Get("L.Baseline.Rdp.EnabledNlaOff.Item"),
                Severity = SecuritySeverity.Medium,
                Evidence = "TerminalServerMode = 1，UserAuthenticationRequired = 0。",
                Recommendation = Core.LocalizationService.Get(
                    "L.Baseline.Rdp.EnabledNlaOff.Recommendation"),
                IsUncertain = false
            });

        return findings;
    }

    /// <summary>读 RDP 开关。主源 TerminalServerMode，失败时回退注册表交叉验证。</summary>
    private static bool? TryReadRdpEnabled(ManagementScope scope)
    {
        try
        {
            ManagementScope tsScope = new($@"\\{scope.Path.Server}\root\cimv2\TerminalServices", scope.Options);
            using ManagementObjectSearcher searcher = new(tsScope, new ObjectQuery(
                "SELECT TerminalServerMode FROM Win32_TerminalServiceSetting"));
            foreach (ManagementObject item in searcher.Get().Cast<ManagementObject>())
            {
                int mode = ToInt(item["TerminalServerMode"], -1);
                if (mode is 0 or 1)
                {
                    return mode == 1;
                }
            }
        }
        catch (Exception exception)
        {
            Debug.WriteLine($"TerminalServerMode 读取失败: {exception.Message}");
        }

        return TryReadRdpEnabledFromRegistry(scope.Path.Server);
    }

    /// <summary>
    /// 注册表口径：fDenyTSConnections 为 1 表示禁止 RDP。
    /// 用 StdRegProv 走 WMI，可以复用同一套远程凭据。
    /// </summary>
    private static bool? TryReadRdpEnabledFromRegistry(string server)
    {
        try
        {
            using ManagementClass reg = new(new ManagementPath($@"\\{server}\root\default:StdRegProv"));
            using ManagementBaseObject inParams = reg.GetMethodParameters("GetDWORDValue");
            inParams["hDefKey"] = 0x80000002; // HKEY_LOCAL_MACHINE
            inParams["sSubKeyName"] = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
            inParams["sValueName"] = "fDenyTSConnections";

            using ManagementBaseObject outParams = reg.InvokeMethod("GetDWORDValue", inParams, null);
            int returnValue = ToInt(outParams["ReturnValue"], -1);
            if (returnValue != 0)
            {
                return null;
            }

            int deny = ToInt(outParams["uValue"], -1);
            return deny switch
            {
                0 => true,
                1 => false,
                _ => null
            };
        }
        catch (Exception exception)
        {
            Debug.WriteLine($"注册表 fDenyTSConnections 读取失败: {exception.Message}");
            return null;
        }
    }

    private static bool? TryReadNla(ManagementScope scope)
    {
        try
        {
            ManagementScope tsScope = new($@"\\{scope.Path.Server}\root\cimv2\TerminalServices", scope.Options);
            using ManagementObjectSearcher searcher = new(tsScope, new ObjectQuery(
                "SELECT UserAuthenticationRequired FROM Win32_TSGeneralSetting"));
            foreach (ManagementObject item in searcher.Get().Cast<ManagementObject>())
            {
                int value = ToInt(item["UserAuthenticationRequired"], -1);
                if (value is 0 or 1)
                {
                    return value == 1;
                }
            }
        }
        catch (Exception exception)
        {
            Debug.WriteLine($"UserAuthenticationRequired 读取失败: {exception.Message}");
        }

        return null;
    }

    private static void CheckShares(ManagementScope scope, string target, List<SecurityFinding> findings)
    {
        // Type = 0 只取磁盘共享，管理共享（C$ / ADMIN$ 等，0x80000000）不计入 ——
        // 它们每台 Windows 都存在，报出来只会淹没真正的风险。
        using ManagementObjectSearcher searcher = new(scope, new ObjectQuery(
            "SELECT Name, Path, Type FROM Win32_Share WHERE Type = 0"));
        foreach (ManagementObject item in searcher.Get().Cast<ManagementObject>())
        {
            string name = Convert.ToString(item["Name"], CultureInfo.InvariantCulture) ?? string.Empty;
            string path = Convert.ToString(item["Path"], CultureInfo.InvariantCulture) ?? string.Empty;
            bool isSensitive = IsSensitiveSharePath(path);

            findings.Add(new SecurityFinding
            {
                Module = "基线",
                Target = target,
                Item = Core.LocalizationService.Format("L.Baseline.Share.Present.Item", name),
                Severity = isSensitive ? SecuritySeverity.Medium : SecuritySeverity.Low,
                Evidence = $"Path={path}",
                Recommendation = Core.LocalizationService.Get(isSensitive
                    ? "L.Baseline.Share.Sensitive.Recommendation"
                    : "L.Baseline.Share.Normal.Recommendation"),
                IsUncertain = false
            });
        }
    }

    /// <summary>共享路径是否指向整个磁盘或系统目录。</summary>
    internal static bool IsSensitiveSharePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string trimmed = path.TrimEnd('\\');

        // C: / D: 这种盘符根目录。
        if (trimmed.Length == 2 && char.IsLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return true;
        }

        return trimmed.Contains(@"\Users", StringComparison.OrdinalIgnoreCase)
            || trimmed.Contains(@"\Windows", StringComparison.OrdinalIgnoreCase);
    }

    private static bool? ToNullableBool(object? value)
    {
        try
        {
            return value is null ? null : Convert.ToBoolean(value, CultureInfo.InvariantCulture);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static int ToInt(object? value, int fallback = 0)
    {
        try
        {
            return value is null ? fallback : Convert.ToInt32(value, CultureInfo.InvariantCulture);
        }
        catch (Exception)
        {
            return fallback;
        }
    }
}
