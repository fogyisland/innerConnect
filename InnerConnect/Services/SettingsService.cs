using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Linq;
using InnerConnect.Core;
using InnerConnect.Data;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 设置读写服务：常规设置与自定义工具存在**程序目录的 config\settings.ini**。
///
/// ## 为什么不再存进数据库
///
/// 配置是「这台机器上的偏好」：量小、要能手工改、要能 diff。
/// 存成 INI 文本后，用户可以直接打开看看程序到底用了什么设置，
/// 改错了也能立刻看出来。业务数据（资产库、审计记录、漏洞库）仍然在 SQLite 里。
///
/// ## 旧数据怎么办
///
/// 早期版本把设置以 JSON 存在数据库的 AppSettings 表里。首次运行时
/// 会把旧记录导入 ini 并从数据库里删掉，避免出现两个数据源。
/// </summary>
public sealed class SettingsService
{
    /// <summary>ini 里的节名：常规设置。</summary>
    public const string GeneralSection = "General";

    /// <summary>ini 里的节名：RDP 网关。</summary>
    public const string GatewaySection = "Gateway";

    /// <summary>ini 里的节名前缀：自定义工具（<c>[Tool.1]</c>）。</summary>
    public const string ToolSectionPrefix = "Tool.";

    /// <summary>旧版存在数据库里的键名（迁移用）。</summary>
    private const string LegacyGeneralKey = "General";

    private const string LegacyToolsKey = "CustomTools";

    private readonly IniSettingsStore _store;

    private readonly DatabaseService? _legacyDatabase;

    public SettingsService(IniSettingsStore store, DatabaseService? legacyDatabase = null)
    {
        _store = store;
        _legacyDatabase = legacyDatabase;
    }

    public AppSettings Current { get; private set; } = new();

    public ObservableCollection<CustomTool> Tools { get; } = new();

    public void Load()
    {
        bool fileExisted = File.Exists(_store.Path);

        if (!_store.HasSection(GeneralSection))
        {
            TryImportLegacy();
        }

        Current = ReadGeneral();

        Tools.Clear();
        foreach (CustomTool tool in ReadTools())
        {
            Tools.Add(tool);
        }

        // 配置可能被手工改坏。异常值直接进运行环境会让超时/并发/分页全部失控
        // （例如并发 0 导致扫描永久挂起），因此读取后先夹紧到合法区间，
        // 并把修正结果写回，避免每次启动都要重新纠正。
        if (Clamp(Current))
        {
            System.Diagnostics.Debug.WriteLine("设置值超出合法范围，已自动修正为默认值。");
            WriteGeneral(Current);
        }
        else if (!fileExisted && !_store.HasSection(GeneralSection))
        {
            // 全新安装：把当前生效的默认值写成配置文件。
            // 这样「配置在 config\settings.ini」是**看得见**的——用户打开就能看到
            // 程序到底用了什么设置，也能直接改。配置文件里没有的东西按默认值走。
            WriteGeneral(Current);
            WriteTools(Tools);
        }
    }

    /// <summary>
    /// 把旧版本存在数据库里的设置导入 ini，然后从数据库删除。
    ///
    /// 删掉旧记录是必要的：两个数据源迟早会不一致，
    /// 到时候「改了设置没生效」这类问题极难排查。
    /// </summary>
    private void TryImportLegacy()
    {
        if (_legacyDatabase is null)
        {
            return;
        }

        string? generalJson = _legacyDatabase.GetSetting(LegacyGeneralKey);
        string? toolsJson = _legacyDatabase.GetSetting(LegacyToolsKey);

        if (string.IsNullOrWhiteSpace(generalJson) && string.IsNullOrWhiteSpace(toolsJson))
        {
            return;
        }

        System.Diagnostics.Debug.WriteLine("正在把旧版数据库里的设置导入配置文件…");

        AppSettings? legacy = TryDeserialize<AppSettings>(generalJson);
        if (legacy is not null)
        {
            WriteGeneral(legacy);
        }

        List<CustomTool>? legacyTools = TryDeserialize<List<CustomTool>>(toolsJson);
        if (legacyTools is not null)
        {
            WriteTools(legacyTools);
        }

        _legacyDatabase.SetSetting(LegacyGeneralKey, string.Empty);
        _legacyDatabase.SetSetting(LegacyToolsKey, string.Empty);
    }

    private static T? TryDeserialize<T>(string? json) where T : class
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return System.Text.Json.JsonSerializer.Deserialize<T>(json);
        }
        catch (System.Text.Json.JsonException exception)
        {
            System.Diagnostics.Debug.WriteLine(
                $"设置反序列化失败（{typeof(T).Name}），将使用默认值：{exception.Message}");
            return null;
        }
    }

    /// <summary>
    /// 应用编辑后的设置并立即持久化。
    /// </summary>
    public void Apply(AppSettings settings, IEnumerable<CustomTool> tools)
    {
        Current = settings.Clone();
        Tools.Clear();
        foreach (CustomTool tool in tools)
        {
            Tools.Add(tool.Clone());
        }

        Save();
    }

    public void Save()
    {
        Validate(Current);

        // 前置拦截：设置区不允许存放任何疑似凭据字段，避免敏感信息明文落盘。
        string? sensitiveKey = FindSensitiveKey(Current);
        if (sensitiveKey is not null)
        {
            throw new InvalidOperationException(Core.LocalizationService.Format(
                "L.Settings.Validate.SensitiveField", sensitiveKey));
        }

        WriteGeneral(Current);
        WriteTools(Tools);
    }

    // ===== 读取 =====

    private AppSettings ReadGeneral()
    {
        AppSettings defaults = new();

        AppSettings settings = new()
        {
            MsMscPath = GetString(GeneralSection, nameof(AppSettings.MsMscPath), defaults.MsMscPath),
            TelnetPath = GetString(GeneralSection, nameof(AppSettings.TelnetPath), defaults.TelnetPath),
            SshPath = GetString(GeneralSection, nameof(AppSettings.SshPath), defaults.SshPath),
            CmdPath = GetString(GeneralSection, nameof(AppSettings.CmdPath), defaults.CmdPath),
            HashcatPath = GetString(GeneralSection, nameof(AppSettings.HashcatPath), defaults.HashcatPath),
            DictionaryFolder = GetString(GeneralSection, nameof(AppSettings.DictionaryFolder), defaults.DictionaryFolder),
            McpHost = GetString(GeneralSection, nameof(AppSettings.McpHost), defaults.McpHost),
            RdpPort = GetInt(GeneralSection, nameof(AppSettings.RdpPort), defaults.RdpPort),
            SshPort = GetInt(GeneralSection, nameof(AppSettings.SshPort), defaults.SshPort),
            TelnetPort = GetInt(GeneralSection, nameof(AppSettings.TelnetPort), defaults.TelnetPort),
            PingTimeoutMs = GetInt(GeneralSection, nameof(AppSettings.PingTimeoutMs), defaults.PingTimeoutMs),
            PortTimeoutMs = GetInt(GeneralSection, nameof(AppSettings.PortTimeoutMs), defaults.PortTimeoutMs),
            DnsTimeoutMs = GetInt(GeneralSection, nameof(AppSettings.DnsTimeoutMs), defaults.DnsTimeoutMs),
            MaxConcurrency = GetInt(GeneralSection, nameof(AppSettings.MaxConcurrency), defaults.MaxConcurrency),
            PageSize = GetInt(GeneralSection, nameof(AppSettings.PageSize), defaults.PageSize),
            AutoLockMinutes = GetInt(GeneralSection, nameof(AppSettings.AutoLockMinutes), defaults.AutoLockMinutes),
            McpPort = GetInt(GeneralSection, nameof(AppSettings.McpPort), defaults.McpPort),
            McpEnabled = GetBool(GeneralSection, nameof(AppSettings.McpEnabled), defaults.McpEnabled),
            McpAllowRemoteControl = GetBool(GeneralSection, nameof(AppSettings.McpAllowRemoteControl), defaults.McpAllowRemoteControl)
        };

        settings.RdpGatewayMode = RdpGatewayModeText.Parse(
            GetString(GatewaySection, nameof(AppSettings.RdpGatewayMode), RdpGatewayModeText.ToStorageText(settings.RdpGatewayMode)));

        settings.RdpGatewayHostname = GetString(GatewaySection, nameof(AppSettings.RdpGatewayHostname), string.Empty);
        settings.RdpGatewayUserName = GetString(GatewaySection, nameof(AppSettings.RdpGatewayUserName), string.Empty);
        settings.RdpGatewayDomain = GetString(GatewaySection, nameof(AppSettings.RdpGatewayDomain), string.Empty);
        settings.RdpGatewayUseSameCredential = GetBool(
            GatewaySection,
            nameof(AppSettings.RdpGatewayUseSameCredential),
            settings.RdpGatewayUseSameCredential);

        return settings;
    }

    private List<CustomTool> ReadTools()
    {
        List<CustomTool> tools = new();

        for (int index = 1; ; index++)
        {
            string section = ToolSectionPrefix + index;
            if (!_store.HasSection(section))
            {
                break;
            }

            tools.Add(new CustomTool
            {
                Name = GetString(section, nameof(CustomTool.Name), string.Empty),
                Command = GetString(section, nameof(CustomTool.Command), string.Empty),
                Arguments = GetString(section, nameof(CustomTool.Arguments), string.Empty),
                IsEnabled = GetBool(section, nameof(CustomTool.IsEnabled), false)
            });
        }

        return tools;
    }

    // ===== 写入 =====

    private void WriteGeneral(AppSettings settings)
    {
        _store.SetSection(GeneralSection, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [nameof(AppSettings.MsMscPath)] = settings.MsMscPath ?? string.Empty,
            [nameof(AppSettings.TelnetPath)] = settings.TelnetPath ?? string.Empty,
            [nameof(AppSettings.SshPath)] = settings.SshPath ?? string.Empty,
            [nameof(AppSettings.CmdPath)] = settings.CmdPath ?? string.Empty,
            [nameof(AppSettings.HashcatPath)] = settings.HashcatPath ?? string.Empty,
            [nameof(AppSettings.DictionaryFolder)] = settings.DictionaryFolder ?? string.Empty,
            [nameof(AppSettings.RdpPort)] = settings.RdpPort.ToString(CultureInfo.InvariantCulture),
            [nameof(AppSettings.SshPort)] = settings.SshPort.ToString(CultureInfo.InvariantCulture),
            [nameof(AppSettings.TelnetPort)] = settings.TelnetPort.ToString(CultureInfo.InvariantCulture),
            [nameof(AppSettings.PingTimeoutMs)] = settings.PingTimeoutMs.ToString(CultureInfo.InvariantCulture),
            [nameof(AppSettings.PortTimeoutMs)] = settings.PortTimeoutMs.ToString(CultureInfo.InvariantCulture),
            [nameof(AppSettings.DnsTimeoutMs)] = settings.DnsTimeoutMs.ToString(CultureInfo.InvariantCulture),
            [nameof(AppSettings.MaxConcurrency)] = settings.MaxConcurrency.ToString(CultureInfo.InvariantCulture),
            [nameof(AppSettings.PageSize)] = settings.PageSize.ToString(CultureInfo.InvariantCulture),
            [nameof(AppSettings.AutoLockMinutes)] = settings.AutoLockMinutes.ToString(CultureInfo.InvariantCulture),
            [nameof(AppSettings.McpEnabled)] = settings.McpEnabled ? "true" : "false",
            [nameof(AppSettings.McpHost)] = settings.McpHost ?? string.Empty,
            [nameof(AppSettings.McpPort)] = settings.McpPort.ToString(CultureInfo.InvariantCulture),
            [nameof(AppSettings.McpAllowRemoteControl)] = settings.McpAllowRemoteControl ? "true" : "false"
        });

        _store.SetSection(GatewaySection, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [nameof(AppSettings.RdpGatewayMode)] = RdpGatewayModeText.ToStorageText(settings.RdpGatewayMode),
            [nameof(AppSettings.RdpGatewayHostname)] = settings.RdpGatewayHostname ?? string.Empty,
            [nameof(AppSettings.RdpGatewayUseSameCredential)] = settings.RdpGatewayUseSameCredential ? "true" : "false",
            [nameof(AppSettings.RdpGatewayUserName)] = settings.RdpGatewayUserName ?? string.Empty,
            [nameof(AppSettings.RdpGatewayDomain)] = settings.RdpGatewayDomain ?? string.Empty
        });
    }

    private void WriteTools(IEnumerable<CustomTool> tools)
    {
        int index = 1;

        foreach (CustomTool tool in tools)
        {
            _store.SetSection(ToolSectionPrefix + index, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [nameof(CustomTool.Name)] = tool.Name ?? string.Empty,
                [nameof(CustomTool.Command)] = tool.Command ?? string.Empty,
                [nameof(CustomTool.Arguments)] = tool.Arguments ?? string.Empty,
                [nameof(CustomTool.IsEnabled)] = tool.IsEnabled ? "true" : "false"
            });

            index++;
        }

        // 多余的旧节要清掉，否则删掉一个工具后配置里还留着它的残影。
        for (int stale = index; ; stale++)
        {
            string section = ToolSectionPrefix + stale;
            if (!_store.HasSection(section))
            {
                break;
            }

            _store.RemoveSection(section);
        }
    }

    // ===== 便捷读取 =====

    private string GetString(string section, string key, string fallback)
    {
        string? value = _store.Get(section, key);
        return value is null ? fallback : value;
    }

    private int GetInt(string section, string key, int fallback)
    {
        int? value = _store.GetInt(section, key);
        return value ?? fallback;
    }

    private bool GetBool(string section, string key, bool fallback)
    {
        bool? value = _store.GetBool(section, key);
        return value ?? fallback;
    }

    /// <summary>
    /// 敏感字段关键词。命中即拒绝，防止凭据被误写进明文设置。
    /// </summary>
    private static readonly string[] SensitiveKeywords =
    {
        "password", "passwd", "pwd", "secret", "token",
        "apikey", "api_key", "credential", "cleartext", "privatekey", "private_key"
    };

    /// <summary>
    /// 检查设置对象里有没有疑似凭据的字段名。
    ///
    /// 只检查键名，不检查值：路径或备注里带 "pwd" 这类片段不该被误伤。
    /// </summary>
    private static string? FindSensitiveKey(AppSettings settings)
    {
        foreach (System.Reflection.PropertyInfo property in typeof(AppSettings).GetProperties())
        {
            // 明确只存布尔开关（不含任何凭据内容）的安全键名白名单。
            if (AllowedBooleanKeys.Contains(property.Name)
                && property.PropertyType == typeof(bool))
            {
                continue;
            }

            if (SensitiveKeywords.Any(keyword =>
                property.Name.Contains(keyword, StringComparison.OrdinalIgnoreCase)))
            {
                return property.Name;
            }
        }

        return null;
    }

    /// <summary>只存布尔开关、不含任何凭据内容的安全键名白名单。</summary>
    private static readonly HashSet<string> AllowedBooleanKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        nameof(AppSettings.RdpGatewayUseSameCredential)
    };

    /// <summary>
    /// 把越界值夹紧到合法区间（越界则回落到默认值）。
    /// 与 <see cref="Validate"/> 的区别：Validate 用于「用户提交」，要明确报错；
    /// 这里用于「加载历史数据」，目标是不阻断启动。
    /// </summary>
    /// <returns>是否发生了修正。</returns>
    private static bool Clamp(AppSettings settings)
    {
        AppSettings defaults = new();
        bool changed = false;

        changed |= ClampInt(settings.PingTimeoutMs, 50, 10000, defaults.PingTimeoutMs, value => settings.PingTimeoutMs = value);
        changed |= ClampInt(settings.PortTimeoutMs, 50, 10000, defaults.PortTimeoutMs, value => settings.PortTimeoutMs = value);
        changed |= ClampInt(settings.DnsTimeoutMs, 100, 30000, defaults.DnsTimeoutMs, value => settings.DnsTimeoutMs = value);
        changed |= ClampInt(settings.MaxConcurrency, 1, 512, defaults.MaxConcurrency, value => settings.MaxConcurrency = value);
        changed |= ClampInt(settings.PageSize, 5, 500, defaults.PageSize, value => settings.PageSize = value);
        changed |= ClampInt(settings.RdpPort, 1, 65535, defaults.RdpPort, value => settings.RdpPort = value);
        changed |= ClampInt(settings.SshPort, 1, 65535, defaults.SshPort, value => settings.SshPort = value);
        changed |= ClampInt(settings.TelnetPort, 1, 65535, defaults.TelnetPort, value => settings.TelnetPort = value);
        changed |= ClampInt(settings.AutoLockMinutes, 0, 1440, defaults.AutoLockMinutes, value => settings.AutoLockMinutes = value);
        changed |= ClampInt(settings.McpPort, 1024, 65535, defaults.McpPort, value => settings.McpPort = value);
        if (string.IsNullOrWhiteSpace(settings.McpHost))
        {
            settings.McpHost = defaults.McpHost;
            changed = true;
        }

        return changed;
    }

    private static bool ClampInt(int value, int min, int max, int fallback, Action<int> assign)
    {
        if (value >= min && value <= max)
        {
            return false;
        }

        assign(fallback);
        return true;
    }

    private static void Validate(AppSettings settings)
    {
        if (settings.PingTimeoutMs is < 50 or > 10000)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.PingTimeoutMs),
                Core.LocalizationService.Get("L.Settings.Validate.PingTimeout"));
        }

        if (settings.PortTimeoutMs is < 50 or > 10000)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.PortTimeoutMs),
                Core.LocalizationService.Get("L.Settings.Validate.PortTimeout"));
        }

        if (settings.DnsTimeoutMs is < 100 or > 30000)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.DnsTimeoutMs),
                Core.LocalizationService.Get("L.Settings.Validate.DnsTimeout"));
        }

        if (settings.MaxConcurrency is < 1 or > 512)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.MaxConcurrency),
                Core.LocalizationService.Get("L.Settings.Validate.MaxConcurrency"));
        }

        if (settings.PageSize is < 5 or > 500)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.PageSize),
                Core.LocalizationService.Get("L.Settings.Validate.PageSize"));
        }

        ValidatePort(settings.RdpPort, "RdpPort");
        ValidatePort(settings.SshPort, "SshPort");
        ValidatePort(settings.TelnetPort, "TelnetPort");

        if (settings.McpPort is < 1024 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(settings.McpPort),
                Core.LocalizationService.Get("L.Settings.Validate.McpPort"));
        }

        if (settings.AutoLockMinutes is < 0 or > 1440)
        {
            throw new ArgumentOutOfRangeException(
                nameof(settings.AutoLockMinutes),
                Core.LocalizationService.Get("L.Settings.Validate.AutoLockMinutes"));
        }
    }

    private static void ValidatePort(int port, string name)
    {
        if (port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(name,
                Core.LocalizationService.Get("L.Settings.Validate.Port"));
        }
    }
}
