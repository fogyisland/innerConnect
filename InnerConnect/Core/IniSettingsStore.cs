using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace InnerConnect.Core;

/// <summary>
/// 配置文件（INI）的读写。
///
/// ## 为什么配置与数据要分开
///
/// - **配置**（程序路径、端口、超时、网关、语言、漏洞库策略、程序锁…）是
///   「这台机器上的偏好」，量小、需要手改、需要能 diff，存成文本最合适。
/// - **数据**（资产库、凭据、审计记录、漏洞库条目）是「查出来的事实」，
///   量大、要索引、要事务，交给数据库。
///
/// 配置文件放在**程序目录的 config\settings.ini**：整个程序文件夹拷走就是
/// 完整备份，配置与数据自然在一起；要单独换配置，只拷这一个文件即可。
///
/// ## 写入方式
///
/// 写临时文件再替换目标文件（同一目录、同卷，替换是原子的）。
/// 直接往目标文件写的话，中途断电/崩溃会留下半截文件——
/// 配置全丢，程序只能回落默认值，用户会以为自己的设置被清空了。
/// </summary>
public sealed class IniSettingsStore
{
    /// <summary>配置文件所在目录名（程序目录下）。</summary>
    public const string FolderName = "config";

    /// <summary>配置文件名。</summary>
    public const string FileName = "settings.ini";

    private readonly object _gate = new();

    private readonly Dictionary<string, Dictionary<string, string>> _sections =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly string _path;

    public IniSettingsStore(string path)
    {
        _path = path;
        Load();
    }

    /// <summary>程序目录下的默认配置文件路径。</summary>
    public static string DefaultPath() => System.IO.Path.Combine(
        AppDomain.CurrentDomain.BaseDirectory,
        FolderName,
        FileName);

    /// <summary>配置文件完整路径。</summary>
    public string Path => _path;

    /// <summary>读一个值。节或键不存在时返回 null（调用方按默认值回落）。</summary>
    public string? Get(string section, string key)
    {
        lock (_gate)
        {
            return _sections.TryGetValue(section, out Dictionary<string, string>? values)
                && values.TryGetValue(key, out string? value)
                    ? value
                    : null;
        }
    }

    /// <summary>写一个值（value 为 null 等同删除）。</summary>
    public void Set(string section, string key, string? value)
    {
        bool changed = false;
        lock (_gate)
        {
            if (!_sections.TryGetValue(section, out Dictionary<string, string>? values))
            {
                values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                _sections[section] = values;
            }

            if (value is null)
            {
                changed = values.Remove(key);
                if (values.Count == 0 && _sections.Remove(section))
                {
                    changed = true;
                }
            }
            else
            {
                changed = !values.TryGetValue(key, out string? existing)
                    || !string.Equals(existing, value, StringComparison.Ordinal);
                values[key] = value;
            }
        }

        if (changed)
        {
            Save();
        }
    }

    /// <summary>删除整个节。</summary>
    public void RemoveSection(string section)
    {
        lock (_gate)
        {
            if (!_sections.Remove(section))
            {
                return;
            }
        }

        Save();
    }

    /// <summary>读整节。返回的字典是副本，改它不会影响存储。</summary>
    public IReadOnlyDictionary<string, string> GetSection(string section)
    {
        lock (_gate)
        {
            if (!_sections.TryGetValue(section, out Dictionary<string, string>? values))
            {
                return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            }

            return new Dictionary<string, string>(values, StringComparer.OrdinalIgnoreCase);
        }
    }

    /// <summary>写整节（覆盖）。</summary>
    public void SetSection(string section, IEnumerable<KeyValuePair<string, string>> values)
    {
        lock (_gate)
        {
            _sections[section] = new Dictionary<string, string>(
                values.ToDictionary(pair => pair.Key, pair => pair.Value ?? string.Empty, StringComparer.OrdinalIgnoreCase));
        }

        Save();
    }

    /// <summary>节是否存在。</summary>
    public bool HasSection(string section)
    {
        lock (_gate)
        {
            return _sections.ContainsKey(section);
        }
    }

    /// <summary>
    /// 读一个整数值。读不到或不是数字时返回 null（调用方回落默认值）。
    /// </summary>
    public int? GetInt(string section, string key)
    {
        string? raw = Get(section, key);

        return int.TryParse(raw, System.Globalization.NumberStyles.Integer,
            System.Globalization.CultureInfo.InvariantCulture, out int value) ? value : null;
    }

    /// <summary>读一个布尔值。认得 1/0、true/false、yes/no（大小写不敏感）。</summary>
    public bool? GetBool(string section, string key)
    {
        string? raw = Get(section, key)?.Trim();

        if (raw is null)
        {
            return null;
        }

        return raw.ToLowerInvariant() switch
        {
            "1" or "true" or "yes" or "on" => true,
            "0" or "false" or "no" or "off" => false,
            _ => null
        };
    }

    /// <summary>
    /// 把内存里的内容落盘。
    ///
    /// 写临时文件再替换：直接写目标文件，中途崩溃会留下半截文件，
    /// 配置全丢而用户毫无察觉。
    ///
    /// ## 为什么要有重试
    ///
    /// 杀毒软件与索引服务会**短暂**占住刚写过的文件，
    /// 这时 <see cref="File.Replace"/> / <see cref="File.ReadAllLines"/> 会抛
    /// IOException 或 UnauthorizedAccessException。
    /// 不重试的话，用户改一次设置可能弹异常，重启后设置还"自己变回去"——
    /// 读的时候同样可能读不到，读到空配置比写失败更糟。
    /// </summary>
    public void Save()
    {
        string content;
        string? directory;

        lock (_gate)
        {
            content = BuildContent();
            directory = System.IO.Path.GetDirectoryName(_path);
        }

        if (string.IsNullOrEmpty(directory))
        {
            return;
        }

        Directory.CreateDirectory(directory);

        string temp = _path + ".tmp";

        for (int attempt = 1; ; attempt++)
        {
            try
            {
                File.WriteAllText(temp, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

                if (File.Exists(_path))
                {
                    File.Replace(temp, _path, destinationBackupFileName: null, ignoreMetadataErrors: true);
                }
                else
                {
                    File.Move(temp, _path);
                }

                return;
            }
            catch (Exception exception) when (IsTransient(exception) && attempt < MaxAttempts)
            {
                // 文件被临时占用：等一下再试。
                System.Threading.Thread.Sleep(RetryDelayMs);
            }
        }
    }

    /// <summary>文件被临时占用时可以重试的情况。</summary>
    private static bool IsTransient(Exception exception) =>
        exception is IOException or UnauthorizedAccessException;

    /// <summary>读写重试次数（每次等 100 毫秒，最多等 3 秒）。</summary>
    private const int MaxAttempts = 30;

    /// <summary>每次重试之间的等待毫秒数。</summary>
    private const int RetryDelayMs = 100;

    /// <summary>
    /// 从文件读取内容。文件不存在或读不了时保持空配置（调用方回落默认值）。
    /// </summary>
    private void Load()
    {
        if (!File.Exists(_path))
        {
            return;
        }

        string[] lines;

        for (int attempt = 1; ; attempt++)
        {
            try
            {
                lines = File.ReadAllLines(_path, Encoding.UTF8);
                break;
            }
            catch (Exception exception) when (IsTransient(exception) && attempt < MaxAttempts)
            {
                // 文件正被扫描或占用：等一下再读。
                System.Threading.Thread.Sleep(RetryDelayMs);
            }
            catch (IOException)
            {
                return;
            }
            catch (UnauthorizedAccessException)
            {
                return;
            }
        }

        lock (_gate)
        {
            string currentSection = string.Empty;

            foreach (string raw in lines)
            {
                string line = raw.Trim();

                if (line.Length == 0 || line.StartsWith(";", StringComparison.Ordinal) || line.StartsWith("#", StringComparison.Ordinal))
                {
                    continue;
                }

                if (line.StartsWith("[", StringComparison.Ordinal) && line.EndsWith("]", StringComparison.Ordinal))
                {
                    currentSection = line[1..^1].Trim();
                    if (!_sections.ContainsKey(currentSection))
                    {
                        _sections[currentSection] = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    }

                    continue;
                }

                int separator = line.IndexOf('=');
                if (separator <= 0)
                {
                    continue;
                }

                string key = line[..separator].Trim();
                string value = line[(separator + 1)..].Trim();

                if (key.Length == 0)
                {
                    continue;
                }

                if (!_sections.TryGetValue(currentSection, out Dictionary<string, string>? values))
                {
                    values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    _sections[currentSection] = values;
                }

                values[key] = value;
            }
        }
    }

    /// <summary>把内存内容序列化成 INI 文本。节与键都按名称排序，保证 diff 稳定。</summary>
    private string BuildContent()
    {
        StringBuilder builder = new();

        builder.AppendLine("# InnerConnect 配置文件");
        builder.AppendLine("# 文本格式，可手工修改；程序保存时会覆盖本文件。");
        builder.AppendLine("# 资产库、审计记录等业务数据不在这里，在 data\\innerconnect.db。");
        builder.AppendLine();

        foreach (string section in _sections.Keys.OrderBy(name => name, StringComparer.OrdinalIgnoreCase))
        {
            Dictionary<string, string> values = _sections[section];

            if (values.Count == 0)
            {
                continue;
            }

            builder.Append('[').Append(section).AppendLine("]");

            foreach (string key in values.Keys.OrderBy(name => name, StringComparer.OrdinalIgnoreCase))
            {
                builder.Append(key).Append('=').AppendLine(values[key]);
            }

            builder.AppendLine();
        }

        return builder.ToString();
    }
}
