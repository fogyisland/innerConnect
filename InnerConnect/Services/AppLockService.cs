using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using InnerConnect.Data;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 程序锁服务：用 PBKDF2 + 随机盐派生密钥校验启动密码。
///
/// 安全边界（必须如实告知用户）：
/// 1. 这是界面门禁，不是数据库加密。数据库文件被拷走后仍可被读取。
/// 2. 只能阻止他人在本机直接启动程序。
/// 3. 无法阻止以同一 Windows 账户登录后篡改配置。
/// </summary>
public sealed class AppLockService
{
    private const string SettingsKey = "AppLock";
    private const int SaltSize = 16;
    private const int KeySize = 32;
    private const int DefaultIterations = 210_000;

    private readonly DatabaseService _database;

    public AppLockService(DatabaseService database)
    {
        _database = database;
    }

    public LockConfiguration Load()
    {
        string? json = _database.GetSetting(SettingsKey);
        if (string.IsNullOrWhiteSpace(json))
        {
            return new LockConfiguration();
        }

        try
        {
            return JsonSerializer.Deserialize<LockConfiguration>(json)
                ?? new LockConfiguration();
        }
        catch (JsonException)
        {
            return new LockConfiguration();
        }
    }

    public bool IsEnabled => Load().Enabled;

    /// <summary>设置或修改启动密码。密码长度不足时返回 false。</summary>
    public bool SetPassword(string password, out string error)
    {
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(password) || password.Length < 6)
        {
            error = "启动密码至少 6 位。";
            return false;
        }

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] hash = DeriveKey(password, salt, DefaultIterations);

        LockConfiguration config = new()
        {
            Enabled = true,
            Salt = Convert.ToBase64String(salt),
            PasswordHash = Convert.ToBase64String(hash),
            Iterations = DefaultIterations,
            MachineTag = CurrentMachineTag()
        };

        _database.SetSetting(SettingsKey, JsonSerializer.Serialize(config));
        return true;
    }

    /// <summary>校验启动密码。未启用锁时直接返回 true。</summary>
    public bool Verify(string password)
    {
        LockConfiguration config = Load();
        if (!config.Enabled)
        {
            return true;
        }

        // 配置绑定了机器指纹时，换了机器就视为无法解锁，防止拷库绕过。
        if (!string.IsNullOrEmpty(config.MachineTag)
            && !string.Equals(config.MachineTag, CurrentMachineTag(), StringComparison.Ordinal))
        {
            return false;
        }

        if (string.IsNullOrEmpty(password)
            || string.IsNullOrEmpty(config.Salt)
            || string.IsNullOrEmpty(config.PasswordHash))
        {
            return false;
        }

        try
        {
            byte[] salt = Convert.FromBase64String(config.Salt);
            byte[] expected = Convert.FromBase64String(config.PasswordHash);
            byte[] actual = DeriveKey(password, salt, config.Iterations <= 0 ? DefaultIterations : config.Iterations);

            // 固定时间比较，避免通过响应时间推断密码
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>关闭程序锁，需要提供当前密码确认。</summary>
    public bool Disable(string currentPassword, out string error)
    {
        error = string.Empty;
        if (!Verify(currentPassword))
        {
            error = "当前密码不正确。";
            return false;
        }

        LockConfiguration config = Load();
        config.Enabled = false;
        config.Salt = string.Empty;
        config.PasswordHash = string.Empty;
        _database.SetSetting(SettingsKey, JsonSerializer.Serialize(config));
        return true;
    }

    /// <summary>机器标识：对硬件 UUID 与主板序列号做哈希，避免直接暴露硬件信息。</summary>
    private static string CurrentMachineTag()
    {
        List<string> parts = new();

        // 注意：Win32_ComputerSystemProduct 的 SerialNumber 在部分 WMI 版本上
        // 会返回“无效查询”，因此只取 BaseBoard 与 BIOS 这类稳定可用的属性。
        TryCollect("SELECT SerialNumber FROM Win32_BaseBoard", "SerialNumber", parts);
        TryCollect("SELECT SerialNumber FROM Win32_BIOS", "SerialNumber", parts);
        TryCollect("SELECT UUID FROM Win32_ComputerSystemProduct", "UUID", parts);

        string combined = string.Join("|", parts.Where(value => !string.IsNullOrWhiteSpace(value)));
        if (combined.Length == 0)
        {
            return string.Empty;
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(combined));
        return Convert.ToHexString(hash).Substring(0, 16);
    }

    /// <summary>执行单条 WMI 查询并收集指定属性；失败时只记录日志，不影响其他来源。</summary>
    private static void TryCollect(string query, string property, List<string> parts)
    {
        try
        {
            using ManagementObjectSearcher searcher = new(query);
            foreach (ManagementObject item in searcher.Get().Cast<ManagementObject>())
            {
                string value = Convert.ToString(item[property]) ?? string.Empty;
                if (!string.IsNullOrWhiteSpace(value))
                {
                    parts.Add(value);
                }
            }
        }
        catch (ManagementException exception)
        {
            System.Diagnostics.Debug.WriteLine($"WMI 查询失败（{query}）：{exception.Message}");
        }
    }

    private static byte[] DeriveKey(string password, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA256, KeySize);
}