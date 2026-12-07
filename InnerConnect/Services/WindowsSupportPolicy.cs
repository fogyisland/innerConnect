using System;
using System.Globalization;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// Windows 产品生命周期判定（纯逻辑，可单元测试）。
///
/// 为什么需要单独一个策略类：原来的判断是两条 <c>version.StartsWith("6.1")</c> /
/// <c>"6.3"</c>，只覆盖 Win7 与 Win8.1。Windows 10 已于 2025-10-14 全系停止支持，
/// 但 Version 仍是 <c>10.0.x</c>，与 Windows 11 前两段完全相同 —— 只能靠
/// <c>BuildNumber</c> 加 <c>ProductType</c>（1=工作站 / 3=服务器）区分。
///
/// 不能只按 build 判断：<c>17763</c> 同时是 Windows 10 LTSC 2019 与 Server 2019，
/// <c>26100</c> 同时是 Windows 11 24H2 与 Server 2025。
///
/// 版本差异也不能忽略：Windows 11 的 23H2 / 24H2 家庭版·专业版与企业版停支时间不同
/// （专业版 24H2 于 2026-10-14 停支，企业版到 2027-10-13）。落在两者之间时
/// 无法仅凭 WMI 断定，<see cref="WindowsSupportVerdict.IsAmbiguous"/> 为 true，
/// 调用方应报「无法判定」并给出两个日期，而不是武断地报已停支。
/// </summary>
public static class WindowsSupportPolicy
{
    /// <summary>单条产品线的停支信息。</summary>
    private sealed record Entry(
        int Build,
        bool IsServer,
        string ProductName,
        DateTime EndOfSupport,
        SecuritySeverity Severity,
        DateTime? OtherEditionEndOfSupport = null);

    /// <summary>
    /// 内置生命周期表。日期取微软 Lifecycle 页面的「End Date」（太平洋时间），
    /// 这里统一折算为当地日期当日，不做时区细化 —— 停支判断的粒度是天，不是小时。
    /// </summary>
    private static readonly Entry[] Entries =
    {
        // ---- 客户端 / 早期服务器共用的 build ----
        new(7600, false, "Windows 7", new DateTime(2020, 1, 14), SecuritySeverity.Critical),
        new(7601, false, "Windows 7 SP1", new DateTime(2020, 1, 14), SecuritySeverity.Critical),
        new(7601, true, "Windows Server 2008 R2", new DateTime(2020, 1, 14), SecuritySeverity.Critical),
        new(9200, false, "Windows 8", new DateTime(2016, 1, 12), SecuritySeverity.Critical),
        new(9200, true, "Windows Server 2012", new DateTime(2023, 10, 10), SecuritySeverity.Critical),
        new(9600, false, "Windows 8.1", new DateTime(2023, 1, 10), SecuritySeverity.High),
        new(9600, true, "Windows Server 2012 R2", new DateTime(2023, 10, 10), SecuritySeverity.High),

        // ---- 服务器 ----
        new(14393, true, "Windows Server 2016", new DateTime(2027, 1, 12), SecuritySeverity.High),
        new(17763, true, "Windows Server 2019", new DateTime(2029, 1, 9), SecuritySeverity.Medium),
        new(20348, true, "Windows Server 2022", new DateTime(2031, 10, 14), SecuritySeverity.Medium),
        new(26100, true, "Windows Server 2025", new DateTime(2034, 10, 10), SecuritySeverity.Low),

        // ---- Windows 11：家庭版/专业版 vs 企业版/教育版日期不同 ----
        new(22000, false, "Windows 11 21H2", new DateTime(2023, 10, 10), SecuritySeverity.High,
            new DateTime(2024, 10, 8)),
        new(22621, false, "Windows 11 22H2", new DateTime(2024, 10, 8), SecuritySeverity.High,
            new DateTime(2025, 10, 14)),
        new(22631, false, "Windows 11 23H2", new DateTime(2025, 11, 12), SecuritySeverity.High,
            new DateTime(2026, 11, 11)),
        new(26100, false, "Windows 11 24H2", new DateTime(2026, 10, 14), SecuritySeverity.High,
            new DateTime(2027, 10, 13)),
        new(26200, false, "Windows 11 25H2", new DateTime(2027, 10, 13), SecuritySeverity.Medium,
            new DateTime(2028, 10, 11)),
        new(26300, false, "Windows 11 26H2", new DateTime(2028, 10, 10), SecuritySeverity.Medium,
            new DateTime(2029, 10, 9)),
    };

    /// <summary>Windows 10 全系（含 2015 LTSB 到 22H2）统一的停支日。</summary>
    private static readonly DateTime Windows10EndOfSupport = new(2025, 10, 14);

    /// <summary>10.0 主版本下，build 小于此值即为 Windows 10 家族（Win11 从 22000 起）。</summary>
    private const int FirstWindows11Build = 22000;

    /// <summary>
    /// 判定指定 Windows 产品的支持状态。
    /// </summary>
    /// <param name="version">Win32_OperatingSystem.Version，如 <c>10.0.19045</c>。</param>
    /// <param name="buildNumber">Win32_OperatingSystem.BuildNumber，缺失时从 version 末段取。</param>
    /// <param name="productType">Win32_OperatingSystem.ProductType：1=工作站，2=域控，3=服务器。</param>
    /// <param name="now">当前时间，传入以便测试。</param>
    public static WindowsSupportVerdict Evaluate(
        string? version, string? buildNumber, int productType, DateTime now)
    {
        int build = ParseBuild(buildNumber, version);
        if (build <= 0)
        {
            return WindowsSupportVerdict.Unrecognized(
                Core.LocalizationService.Format(
                    "L.WindowsSupport.CannotParseBuild", buildNumber, version));
        }

        // 域控（2）与服务器（3）都按服务器产品线处理。
        bool isServer = productType is 2 or 3;

        Entry? entry = FindEntry(build, isServer);
        if (entry is not null)
        {
            return FromEntry(entry, now);
        }

        // 未逐条收录，但能确定属于 Windows 10 家族：10.0.x 且 build < 22000。
        if (!isServer && IsWindows10Family(build))
        {
            return new WindowsSupportVerdict
            {
                Recognized = true,
                ProductName = "Windows 10",
                EndOfSupport = Windows10EndOfSupport,
                Severity = SecuritySeverity.High,
                IsExpired = now.Date >= Windows10EndOfSupport,
                Evidence = Core.LocalizationService.Format(
                    "L.WindowsSupport.Win10Family", build, Windows10EndOfSupport)
            };
        }

        return WindowsSupportVerdict.Unrecognized(
            Core.LocalizationService.Format(
                "L.WindowsSupport.NotInTable",
                build,
                Core.LocalizationService.Get(isServer
                    ? "L.WindowsSupport.ProductType.Server"
                    : "L.WindowsSupport.ProductType.Workstation"),
                productType));
    }

    private static WindowsSupportVerdict FromEntry(Entry entry, DateTime now)
    {
        bool expired = now.Date >= entry.EndOfSupport;

        // 两个版本的停支日期把「今天」夹在中间 → 无法仅凭 WMI 断定。
        bool ambiguous = entry.OtherEditionEndOfSupport is DateTime other
            && expired
            && now.Date < other;

        string evidence;
        if (ambiguous)
        {
            evidence = Core.LocalizationService.Format(
                "L.WindowsSupport.Ambiguous",
                entry.ProductName,
                entry.EndOfSupport,
                entry.OtherEditionEndOfSupport!.Value);
        }
        else if (expired)
        {
            evidence = entry.OtherEditionEndOfSupport is DateTime later
                ? Core.LocalizationService.Format(
                    "L.WindowsSupport.ExpiredAll",
                    entry.ProductName, later, entry.EndOfSupport)
                : Core.LocalizationService.Format(
                    "L.WindowsSupport.Expired", entry.ProductName, entry.EndOfSupport);
        }
        else
        {
            evidence = Core.LocalizationService.Format(
                "L.WindowsSupport.Supported", entry.ProductName, entry.EndOfSupport);
        }

        return new WindowsSupportVerdict
        {
            Recognized = true,
            ProductName = entry.ProductName,
            EndOfSupport = entry.EndOfSupport,
            LaterEndOfSupport = entry.OtherEditionEndOfSupport,
            HasEditionVariance = entry.OtherEditionEndOfSupport is not null,
            IsExpired = expired && !ambiguous,
            IsAmbiguous = ambiguous,
            Severity = entry.Severity,
            Evidence = evidence,
        };
    }

    private static Entry? FindEntry(int build, bool isServer)
    {
        foreach (Entry entry in Entries)
        {
            if (entry.Build == build && entry.IsServer == isServer)
            {
                return entry;
            }
        }

        return null;
    }

    private static bool IsWindows10Family(int build) =>
        build >= 10240 && build < FirstWindows11Build;

    private static int ParseBuild(string? buildNumber, string? version)
    {
        if (int.TryParse(buildNumber?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int fromBuild)
            && fromBuild > 0)
        {
            return fromBuild;
        }

        if (string.IsNullOrWhiteSpace(version))
        {
            return 0;
        }

        string[] parts = version.Split('.');
        if (parts.Length >= 3
            && int.TryParse(parts[2].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int fromVersion))
        {
            return fromVersion;
        }

        return 0;
    }
}

/// <summary>生命周期判定结果。</summary>
public sealed class WindowsSupportVerdict
{
    /// <summary>是否识别出具体产品线。false 表示不在内置表内，调用方应提示人工核实。</summary>
    public bool Recognized { get; init; }

    public string ProductName { get; init; } = string.Empty;

    /// <summary>该版本（较严格的那个版本口径）的停支日期。</summary>
    public DateTime? EndOfSupport { get; init; }

    /// <summary>另一版本口径的停支日期（如企业版晚于专业版）。</summary>
    public DateTime? LaterEndOfSupport { get; init; }

    public bool HasEditionVariance { get; init; }

    /// <summary>已确定停止支持（所有版本口径都已过期）。</summary>
    public bool IsExpired { get; init; }

    /// <summary>部分版本已停支、部分仍受支持，无法仅凭 WMI 断定。</summary>
    public bool IsAmbiguous { get; init; }

    public SecuritySeverity Severity { get; init; } = SecuritySeverity.Info;

    public string Evidence { get; init; } = string.Empty;

    internal static WindowsSupportVerdict Unrecognized(string evidence) => new()
    {
        Recognized = false,
        Severity = SecuritySeverity.Info,
        Evidence = evidence,
    };
}
