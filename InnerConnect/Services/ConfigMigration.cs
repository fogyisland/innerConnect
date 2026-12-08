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

    /// <summary>旧版 ini 里的网关节名（现在网关由网关库管，这个节要被清掉）。</summary>
    private const string LegacyGatewaySection = "Gateway";

    /// <summary>
    /// 执行迁移。已经迁移过（配置文件里有 [General] 节）就直接返回。
    /// </summary>
    public static void Run(IniSettingsStore config, DatabaseService database)
    {
        // 网关的迁移与其它设置分开：旧设置里那个全局网关要搬进**网关库**，
        // 而且每次启动都要看一眼（用户可能是在 ini 版本里配的）。
        ExtractLegacyGateway(config, database);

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

    /// <summary>
    /// 把旧设置里的那个全局网关搬进**网关库**。
    ///
    /// 网关现在是可复用的命名条目（多个主机可能走同一台网关），
    /// 设置里的全局项已经取消。所以旧配置里的地址不能丢——
    /// 搬成网关库里的一个条目，之后连接时能选它。
    ///
    /// 两个来源都看：ini 的 [Gateway] 节（旧版 ini 设置）与数据库 General JSON（更早的版本）。
    /// </summary>
    private static void ExtractLegacyGateway(IniSettingsStore config, DatabaseService database)
    {
        try
        {
            // 来源一：ini 的 [Gateway] 节。
            IReadOnlyDictionary<string, string> section = config.GetSection(LegacyGatewaySection);
            string hostname = section.TryGetValue("RdpGatewayHostname", out string? fromIni) ? fromIni : string.Empty;

            RdpGatewayMode mode = RdpGatewayMode.Always;
            if (section.TryGetValue("RdpGatewayMode", out string? modeText))
            {
                mode = RdpGatewayModeText.Parse(modeText);
            }

            bool sameCredential = !section.TryGetValue("RdpGatewayUseSameCredential", out string? sameText)
                || sameText.Equals("true", StringComparison.OrdinalIgnoreCase);

            string user = section.TryGetValue("RdpGatewayUserName", out string? userName) ? userName : string.Empty;
            string domain = section.TryGetValue("RdpGatewayDomain", out string? domainName) ? domainName : string.Empty;

            // 来源二：数据库里的 General JSON（更早的版本）。
            if (hostname.Length == 0)
            {
                // 注意要读**原始 JSON**：旧版的 AppSettings 里还有网关字段，
                // 而现在的模型已经没有它们了——反序列化会把这些字段直接丢掉。
                string? legacyJson = database.GetSetting("General");
                if (!string.IsNullOrWhiteSpace(legacyJson))
                {
                    hostname = ReadJsonString(legacyJson, "RdpGatewayHostname");
                    user = ReadJsonString(legacyJson, "RdpGatewayUserName");
                    domain = ReadJsonString(legacyJson, "RdpGatewayDomain");
                    sameCredential = !ReadJsonString(legacyJson, "RdpGatewayUseSameCredential")
                        .Equals("false", StringComparison.OrdinalIgnoreCase);
                    mode = RdpGatewayModeText.Parse(ReadJsonString(legacyJson, "RdpGatewayMode"));
                }
            }

            if (hostname.Length > 0)
            {
                // 网关库里的条目一定是要用的：旧设置里「无（直连）」的网关搬进来后
                // 按「始终使用」处理（它只是进了库，连接时不会自动启用）。
                RdpGatewayMode storedMode = mode == RdpGatewayMode.None
                    ? RdpGatewayMode.Always
                    : mode;

                // 已经搬过就别重复建（每次启动都会走这里）。
                bool exists = database.GetRdpGateways()
                    .Any(gateway => string.Equals(gateway.Hostname, hostname, StringComparison.OrdinalIgnoreCase));

                if (!exists)
                {
                    database.InsertGateway(new Models.RdpGatewayProfile
                    {
                        Name = Core.LocalizationService.Get("L.Gateway.ImportedName"),
                        Mode = storedMode,
                        Hostname = hostname,
                        UseSameCredential = sameCredential,
                        UserName = user,
                        Domain = domain
                    });
                }
            }

            // 旧节清掉：网关不再由设置页管，留着会让人以为它还生效。
            config.RemoveSection(LegacyGatewaySection);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // 迁移失败不该阻断启动：用户手动建一个网关即可。
            System.Diagnostics.Debug.WriteLine("迁移旧网关设置失败：" + exception.Message);
        }
    }

    /// <summary>从旧版 JSON 里读一个可能已经不存在的字段（读不到返回空串）。</summary>
    private static string ReadJsonString(string json, string propertyName)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(json);

            if (!document.RootElement.TryGetProperty(propertyName, out JsonElement element))
            {
                return string.Empty;
            }

            return element.ValueKind switch
            {
                JsonValueKind.String => element.GetString() ?? string.Empty,
                JsonValueKind.True => "true",
                JsonValueKind.False => "false",
                JsonValueKind.Number => element.GetRawText(),
                _ => string.Empty
            };
        }
        catch (JsonException)
        {
            return string.Empty;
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
