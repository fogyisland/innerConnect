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
    /// <summary>配置文件里的节名。</summary>
    public const string Section = "AppLock";

    private const int SaltSize = 16;
    private const int KeySize = 32;
    private const int DefaultIterations = 210_000;

    private readonly Core.IniSettingsStore _config;

    public AppLockService(Core.IniSettingsStore config)
    {
        _config = config;
    }

    public LockConfiguration Load()
    {
        // 配置是 ini 文本：读不到就是没设过锁，按未启用处理。
        return new LockConfiguration
        {
            Enabled = _config.GetBool(Section, "Enabled") ?? false,
            Salt = _config.Get(Section, "Salt") ?? string.Empty,
            PasswordHash = _config.Get(Section, "PasswordHash") ?? string.Empty,
            Iterations = _config.GetInt(Section, "Iterations") ?? DefaultIterations,
            MachineTag = _config.Get(Section, "MachineTag") ?? string.Empty
        };
    }

    public bool IsEnabled => Load().Enabled;

    /// <summary>
    /// 设置或修改启动密码。密码长度不足时返回 false。
    ///
    /// 已启用锁时**必须**提供旧密码：否则程序运行期间任何能碰到这台机器的人
    /// （用户离开工位没锁屏就是最常见的情形）都能把启动密码改成自己的，
    /// 而「关闭程序锁」反而要求验证旧密码，两处不对称会让锁形同虚设。
    /// </summary>
    public bool SetPassword(string password, string? currentPassword, out string error)
    {
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(password) || password.Length < 6)
        {
            error = Core.LocalizationService.Get("L.AppLock.TooShort");
            return false;
        }

        LockConfiguration existing = Load();
        if (existing.Enabled && !Verify(currentPassword ?? string.Empty))
        {
            error = Core.LocalizationService.Get("L.AppLock.WrongCurrentForChange");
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

        Save(config);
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
        //
        // 但必须先确认"当前机器能不能读出手指纹"：WMI 服务被禁用、权限受限、
        // 组件损坏时 CurrentMachineTag() 返回空串。若这里只比较相等性，
        // 空串必然不等于已存的标签，合法用户会被永久锁在门外——而且输对密码也没用，
        // 因为判定根本走不到密码校验那一步。
        //
        // 取舍：读不到指纹时不阻挠（视为"无法判断是否换机"），
        // 否则一次 WMI 故障就等于把用户的数据锁死；此时仍完整校验密码。
        if (!IsMachineTagCompatible(config.MachineTag, CurrentMachineTag()))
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
            error = Core.LocalizationService.Get("L.AppLock.WrongCurrent");
            return false;
        }

        LockConfiguration config = Load();
        config.Enabled = false;
        config.Salt = string.Empty;
        config.PasswordHash = string.Empty;
        Save(config);
        return true;
    }

    /// <summary>
    /// 强制清除程序锁，**不验证旧密码**。
    ///
    /// 这是**恢复路径**：用户忘记密码时用 <c>InnerConnect.exe --reset-lock</c> 走这里。
    /// 它只清掉锁本身，资产库、审计日志、报告等数据一概不动。
    ///
    /// 安全性：能执行这个命令行，就意味着能读写程序目录——
    /// 而程序锁本来就不保护数据库文件（README 的安全边界里写明了这一点），
    /// 所以这条恢复路径不会降低实际防护水平。
    /// </summary>
    public void Reset()
    {
        LockConfiguration config = Load();
        config.Enabled = false;
        config.Salt = string.Empty;
        config.PasswordHash = string.Empty;
        config.MachineTag = string.Empty;
        Save(config);
    }

    /// <summary>把锁配置写进配置文件。</summary>
    private void Save(LockConfiguration config)
    {
        _config.SetSection(Section, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Enabled"] = config.Enabled ? "true" : "false",
            ["Salt"] = config.Salt ?? string.Empty,
            ["PasswordHash"] = config.PasswordHash ?? string.Empty,
            ["Iterations"] = config.Iterations.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["MachineTag"] = config.MachineTag ?? string.Empty
        });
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
        catch (Exception exception) when (exception is ManagementException
            or UnauthorizedAccessException
            or System.Runtime.InteropServices.COMException
            or PlatformNotSupportedException)
        {
            System.Diagnostics.Debug.WriteLine($"WMI 查询失败（{query}）：{exception.Message}");
        }
    }

    /// <summary>
    /// 机器指纹是否允许解锁。抽成纯函数便于测试，且把"读不到"与"不是同一台机器"分开。
    ///
    /// - 配置里没绑机器（历史数据/首次）：放行；
    /// - 当前读不到指纹：放行（无法判断，不能因此锁死合法用户）；
    /// - 两边都有值：必须一致。
    /// </summary>
    public static bool IsMachineTagCompatible(string? storedTag, string? currentTag)
    {
        if (string.IsNullOrEmpty(storedTag) || string.IsNullOrEmpty(currentTag))
        {
            return true;
        }

        return string.Equals(storedTag, currentTag, StringComparison.Ordinal);
    }

    private static byte[] DeriveKey(string password, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA256, KeySize);
}