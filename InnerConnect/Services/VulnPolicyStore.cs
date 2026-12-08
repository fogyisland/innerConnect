using System;
using System.Collections.Generic;
using System.Globalization;
using InnerConnect.Core;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 漏洞库更新策略的配置存取。
///
/// 策略是**配置**（这台机器要不要自动同步、同步几年、过滤哪个厂商），
/// 不是查出来的数据，所以放在配置文件里，不进数据库。
/// </summary>
public sealed class VulnPolicyStore
{
    /// <summary>配置文件里的节名。</summary>
    public const string Section = "Vulnerability";

    private readonly IniSettingsStore _config;

    public VulnPolicyStore(IniSettingsStore config)
    {
        _config = config;
    }

    public VulnUpdatePolicy Get()
    {
        VulnUpdatePolicy policy = new();

        policy.AutoUpdateEnabled = _config.GetBool(Section, "AutoUpdateEnabled") ?? false;
        policy.IntervalDays = _config.GetInt(Section, "IntervalDays") ?? 7;
        policy.YearSpan = _config.GetInt(Section, "YearSpan") ?? 3;

        string? url = _config.Get(Section, "FeedBaseUrl");
        policy.FeedBaseUrl = string.IsNullOrWhiteSpace(url) ? VulnFeedSources.NvdDefault : url;

        policy.VendorFilter = _config.Get(Section, "VendorFilter") ?? string.Empty;

        string? lastUpdateAt = _config.Get(Section, "LastUpdateAt");
        policy.LastUpdateAt = DateTime.TryParse(
            lastUpdateAt,
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind,
            out DateTime parsed)
                ? parsed
                : null;

        policy.LastUpdateStatus = _config.Get(Section, "LastUpdateStatus")
            ?? Core.LocalizationService.Get("L.VulnEntry.NeverSynced");

        policy.LastImportedCount = _config.GetInt(Section, "LastImportedCount") ?? 0;

        return policy;
    }

    public void Save(VulnUpdatePolicy policy)
    {
        _config.SetSection(Section, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["AutoUpdateEnabled"] = policy.AutoUpdateEnabled ? "true" : "false",
            ["IntervalDays"] = Math.Clamp(policy.IntervalDays, 1, 90).ToString(CultureInfo.InvariantCulture),
            ["YearSpan"] = Math.Clamp(policy.YearSpan, 1, 10).ToString(CultureInfo.InvariantCulture),
            ["FeedBaseUrl"] = policy.FeedBaseUrl ?? VulnFeedSources.NvdDefault,
            ["VendorFilter"] = policy.VendorFilter ?? string.Empty,
            ["LastUpdateAt"] = policy.LastUpdateAt?.ToString("o", CultureInfo.InvariantCulture) ?? string.Empty,
            ["LastUpdateStatus"] = policy.LastUpdateStatus ?? string.Empty,
            ["LastImportedCount"] = policy.LastImportedCount.ToString(CultureInfo.InvariantCulture)
        });
    }
}
