using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using InnerConnect.Core;
using InnerConnect.Data;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 把旧版本存在数据库里的设置一次性导入配置文件。
///
/// ## 为什么需要
///
/// 早期版本把配置以 JSON 存在数据库的 AppSettings 表里。现在配置改放
/// 程序目录的 config\settings.ini，不迁移的话老用户的设置会「凭空消失」。
///
/// ## 迁完就删
///
/// 导入成功后把数据库里的旧记录清掉。留着的后果是有两个数据源：
/// 用户改了 ini、程序又读了旧记录（或反过来），「改了设置没生效」这类问题
/// 极难排查。
/// </summary>
public static class ConfigMigration
{
    /// <summary>旧版键名 → 新配置节/键 的映射。</summary>
    private static readonly (string LegacyKey, string Section, string NewKey)[] SimpleKeys =
    {
        ("AppLanguage", "App", "Language"),
        ("McpAuthProtected", "Mcp", "AuthKey")
    };

    /// <summary>漏洞库策略的旧键前缀 → 新节名。</summary>
    private const string LegacyPolicyPrefix = "VulnPolicy.";

    /// <summary>
    /// 执行迁移。已经迁移过（配置文件里有 [General] 节）就直接返回。
    /// </summary>
    public static void Run(IniSettingsStore config, DatabaseService database)
    {
        if (config.HasSection(SettingsService.GeneralSection))
        {
            return;
        }

        try
        {
            bool imported = false;

            // 通用设置与自定义工具（JSON 整体）。
            AppSettings? general = TryDeserialize<AppSettings>(database.GetSetting("General"));
            if (general is not null)
            {
                new SettingsService(config).Apply(general, Array.Empty<CustomTool>());
                imported = true;
            }

            List<CustomTool>? tools = TryDeserialize<List<CustomTool>>(database.GetSetting("CustomTools"));
            if (tools is not null)
            {
                new SettingsService(config).Apply(general ?? new AppSettings(), tools);
                imported = true;
            }

            // 程序锁（JSON 整体）。
            LockConfiguration? lockConfiguration = TryDeserialize<LockConfiguration>(database.GetSetting("AppLock"));
            if (lockConfiguration is not null)
            {
                config.SetSection(AppLockService.Section, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["Enabled"] = lockConfiguration.Enabled ? "true" : "false",
                    ["Salt"] = lockConfiguration.Salt ?? string.Empty,
                    ["PasswordHash"] = lockConfiguration.PasswordHash ?? string.Empty,
                    ["Iterations"] = lockConfiguration.Iterations.ToString(CultureInfo.InvariantCulture),
                    ["MachineTag"] = lockConfiguration.MachineTag ?? string.Empty
                });

                imported = true;
            }

            // 单值键。
            foreach ((string legacyKey, string section, string newKey) in SimpleKeys)
            {
                string? value = database.GetSetting(legacyKey);
                if (!string.IsNullOrWhiteSpace(value))
                {
                    config.Set(section, newKey, value);
                    imported = true;
                }
            }

            // 漏洞库策略（逐键）。GetSettingsByPrefix 返回的键**已经去掉了前缀**。
            Dictionary<string, string> policyValues = database.GetSettingsByPrefix(LegacyPolicyPrefix);
            if (policyValues.Count > 0)
            {
                config.SetSection(VulnPolicyStore.Section, policyValues);
                imported = true;
            }

            if (!imported)
            {
                return;
            }

            // 清掉旧记录：只留一个数据源。
            ClearLegacyKeys(database, policyValues.Keys);

            System.Diagnostics.Debug.WriteLine("旧版数据库里的设置已导入配置文件。");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // 迁移失败不该阻断启动：继续用默认值即可，用户重新设置一次就好。
            System.Diagnostics.Debug.WriteLine("迁移旧设置失败：" + exception.Message);
        }
    }

    private static void ClearLegacyKeys(DatabaseService database, IEnumerable<string> policyKeys)
    {
        database.SetSetting("General", string.Empty);
        database.SetSetting("CustomTools", string.Empty);
        database.SetSetting("AppLock", string.Empty);
        database.SetSetting("AppLanguage", string.Empty);
        database.SetSetting("McpAuthProtected", string.Empty);

        // GetSettingsByPrefix 返回的是去掉前缀的键，这里要拼回去才能删掉原记录。
        foreach (string key in policyKeys)
        {
            database.SetSetting(LegacyPolicyPrefix + key, string.Empty);
        }
    }

    private static T? TryDeserialize<T>(string? json) where T : class
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<T>(json);
        }
        catch (JsonException exception)
        {
            System.Diagnostics.Debug.WriteLine(
                $"旧设置反序列化失败（{typeof(T).Name}）：{exception.Message}");
            return null;
        }
    }
}
