using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// A：离线审计结果解析。
///
/// 边界说明：本服务不执行任何破解动作，只解析已由授权人员在隔离环境
/// （如 hashcat / DSInternals / NTDSDumpEx）产出的结果文件，并汇总为风险报告。
/// 不读取、不保存任何口令明文；若结果文件含明文，仅取长度与模式特征，
/// 落盘时自动丢弃明文。
/// </summary>
public sealed class OfflineAuditService
{
    private static readonly Regex HashcatPotLine = new(
        @"^(?<hash>[0-9a-fA-F]{16,64}):(?<clear>.+)$",
        RegexOptions.Compiled);

    private static readonly Regex NtdsCsvLine = new(
        @"^(?<account>[^,]+),(?<hash>[0-9a-fA-F]{16,64})(?:,(?<clear>.*))?$",
        RegexOptions.Compiled);

    /// <summary>解析 hashcat --potfile 或“账号,哈希[,明文]”形式的 CSV。</summary>
    public List<OfflineAuditEntry> Parse(string filePath)
    {
        if (!File.Exists(filePath))
        {
            throw new FileNotFoundException("找不到结果文件。", filePath);
        }

        // 结果文件可能是 UTF-8，也可能是本地代码页（Windows 上的 hashcat 输出常见）。
        string[] lines = TargetListParser.ReadAllLines(filePath);
        List<OfflineAuditEntry> entries = new();

        // 按完整哈希去重。不能用 8 位前缀：前缀空间只有 32 bit，多账号场景很容易碰撞，
        // 会把不同记录误判为同一条，导致统计偏小。
        HashSet<string> seenHashes = new(StringComparer.OrdinalIgnoreCase);

        foreach (string raw in lines)
        {
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            Match ntds = NtdsCsvLine.Match(line);
            if (ntds.Success)
            {
                string account = ntds.Groups["account"].Value.Trim();
                string hash = ntds.Groups["hash"].Value;
                if (!seenHashes.Add(hash))
                {
                    continue;
                }

                string? clear = ntds.Groups["clear"].Success ? ntds.Groups["clear"].Value : null;
                entries.Add(BuildEntry(account, hash, clear));
                continue;
            }

            Match pot = HashcatPotLine.Match(line);
            if (pot.Success && seenHashes.Add(pot.Groups["hash"].Value))
            {
                entries.Add(BuildEntry(
                    account: "未知账号",
                    hash: pot.Groups["hash"].Value,
                    clearText: pot.Groups["clear"].Value));
            }
        }

        return entries
            .OrderBy(entry => entry.Strength)
            .ThenBy(entry => entry.Account)
            .ToList();
    }

    private static OfflineAuditEntry BuildEntry(string account, string hash, string? clearText)
    {
        OfflineAuditEntry entry = new()
        {
            Account = account,
            HashPrefix = hash.Length <= 8 ? hash : hash.Substring(0, 8),
            IsCracked = !string.IsNullOrEmpty(clearText)
        };

        if (string.IsNullOrEmpty(clearText))
        {
            entry.Strength = PasswordStrength.Unknown;
            return entry;
        }

        // 只提取特征，明文不进入模型。
        entry.PasswordLength = clearText.Length;
        entry.Pattern = DescribePattern(clearText);
        entry.Strength = EvaluateStrength(clearText, account).Strength;
        return entry;
    }

    private static string DescribePattern(string password)
    {
        if (password.All(char.IsDigit))
        {
            return "纯数字";
        }

        if (password.All(char.IsLetter))
        {
            return password.All(char.IsLower) ? "纯小写字母" : "纯字母";
        }

        bool hasDigit = password.Any(char.IsDigit);
        bool hasUpper = password.Any(char.IsUpper);
        bool hasLower = password.Any(char.IsLower);
        bool hasSymbol = password.Any(ch => !char.IsLetterOrDigit(ch));

        if (hasDigit && hasUpper && hasLower && hasSymbol)
        {
            return "四类字符组合";
        }

        if (hasDigit && (hasUpper || hasLower))
        {
            return "字母+数字";
        }

        return "其他";
    }

    /// <summary>
    /// 本地强度规则。用于离线结果分级，也用于 B 模块的在线校验，保证同一套标准。
    /// </summary>
    public static (PasswordStrength Strength, List<string> Reasons) EvaluateStrength(
        string password, string? account = null)
    {
        List<string> reasons = new();
        if (string.IsNullOrEmpty(password))
        {
            reasons.Add("密码为空。");
            return (PasswordStrength.Critical, reasons);
        }

        int score = 0;
        int length = password.Length;

        if (length < 8)
        {
            score += 0;
            reasons.Add($"长度仅 {length} 位，低于 8 位最低要求。");
        }
        else if (length < 12)
        {
            score += 1;
            reasons.Add($"长度 {length} 位，建议不少于 12 位。");
        }
        else if (length < 16)
        {
            // 12~15 位已经是常见基线要求，配合四类字符应直接判为“强”，
            // 否则 14 位随机口令会被误报成“中”，在报告里成为无谓的风险项。
            score += 3;
        }
        else
        {
            score += 4;
        }

        bool hasUpper = password.Any(char.IsUpper);
        bool hasLower = password.Any(char.IsLower);
        bool hasDigit = password.Any(char.IsDigit);
        bool hasSymbol = password.Any(ch => !char.IsLetterOrDigit(ch));
        int classes = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);

        score += classes switch
        {
            >= 4 => 3,
            3 => 2,
            2 => 1,
            _ => 0
        };

        if (classes <= 1)
        {
            reasons.Add("仅使用一类字符。");
        }

        if (password.All(char.IsDigit))
        {
            score = Math.Min(score, 1);
            reasons.Add("纯数字口令可被极快穷举。");
        }

        // 命中常见弱口令：降为「弱」。纯数字等极端情况仍保留「极弱」。
        if (IsCommonWeak(password) && !password.All(char.IsDigit))
        {
            score = Math.Max(score - 2, 2);
            reasons.Add("命中常见弱口令。");
        }
        else if (IsCommonWeak(password))
        {
            reasons.Add("命中常见弱口令（纯数字，判定为极弱）。");
        }

        if (HasKeyboardRun(password))
        {
            score = Math.Max(0, score - 1);
            reasons.Add("包含连续键盘序列（如 qwerty / 123456）。");
        }

        if (HasRepeatedChar(password))
        {
            score = Math.Max(0, score - 1);
            reasons.Add("包含重复字符（如 aaa / 111）。");
        }

        if (!string.IsNullOrEmpty(account))
        {
            string normalizedAccount = account.Split('\\', '@')[0].ToLowerInvariant();
            if (normalizedAccount.Length >= 3
                && password.ToLowerInvariant().Contains(normalizedAccount, StringComparison.Ordinal))
            {
                score = Math.Max(0, score - 2);
                reasons.Add("包含账号名。");
            }
        }

        if (LooksLikeDate(password))
        {
            score = Math.Max(0, score - 1);
            reasons.Add("疑似日期格式。");
        }

        PasswordStrength strength = score switch
        {
            <= 1 => PasswordStrength.Critical,
            <= 3 => PasswordStrength.Weak,
            <= 5 => PasswordStrength.Medium,
            _ => PasswordStrength.Strong
        };

        if (reasons.Count == 0)
        {
            reasons.Add("未发现明显弱点。");
        }

        return (strength, reasons);
    }

    /// <summary>
    /// 按 AD 实际策略评估强度。与通用基线不同：最小长度与复杂性要求取自域策略，
    /// 避免出现"域策略允许 6 位无复杂性，工具却按 12 位评判"的错位。
    /// </summary>
    public static (PasswordStrength Strength, List<string> Reasons) EvaluateAgainstPolicy(
        string password,
        string? account,
        int policyMinLength,
        bool policyComplexityEnabled)
    {
        (PasswordStrength baseStrength, List<string> reasons) = EvaluateStrength(password, account);
        List<string> adjusted = new(reasons);

        int requiredLength = Math.Max(8, policyMinLength);
        if (password.Length < requiredLength)
        {
            adjusted.Add($"低于域策略要求的最小长度 {policyMinLength} 位。");
            return (PasswordStrength.Critical, adjusted);
        }

        if (policyComplexityEnabled && !MeetsComplexity(password))
        {
            adjusted.Add("不满足域策略的复杂性要求（需包含多类字符）。");
            return ((PasswordStrength)Math.Min((int)baseStrength, (int)PasswordStrength.Weak), adjusted);
        }

        if (!policyComplexityEnabled && baseStrength == PasswordStrength.Strong)
        {
            adjusted.Add("提示：域策略未启用复杂性要求，即使口令本身较强，整体基线仍偏弱。");
        }

        return (baseStrength, adjusted);
    }

    private static bool MeetsComplexity(string password)
    {
        int classes = 0;
        if (password.Any(char.IsUpper))
        {
            classes++;
        }

        if (password.Any(char.IsLower))
        {
            classes++;
        }

        if (password.Any(char.IsDigit))
        {
            classes++;
        }

        if (password.Any(ch => !char.IsLetterOrDigit(ch)))
        {
            classes++;
        }

        return classes >= 3;
    }

    private static readonly HashSet<string> CommonWeak = new(StringComparer.OrdinalIgnoreCase)
    {
        "password", "passw0rd", "p@ssw0rd", "123456", "12345678", "123456789", "1234567890",
        "qwerty", "qwerty123", "abc123", "111111", "000000", "admin", "administrator",
        "root", "letmein", "welcome", "monkey", "dragon", "iloveyou", "sunshine",
        "princess", "football", "charlie", "aa123456", "password1", "admin123",
        "qazwsx", "1qaz2wsx", "zaq12wsx", "passw0rd!", "P@ssw0rd", "P@ssw0rd!",
        "woaini", "5201314", "a123456", "123qwe", "qwe123", "1q2w3e4r"
    };

    private static bool IsCommonWeak(string password) =>
        CommonWeak.Contains(password)
        || CommonWeak.Contains(password.TrimEnd('0', '1', '!', '@', '#', '.', '?'));

    /// <summary>
    /// 是否命中常见弱模式（字典词、键盘序列、重复字符）。离线分级与在线合规校验共用此判定，
    /// 避免两处各写一套、标准不一致。
    /// </summary>
    public static bool HasCommonWeakPattern(string password) =>
        IsCommonWeak(password) || HasKeyboardRun(password) || HasRepeatedChar(password);

    private static bool HasKeyboardRun(string password)
    {
        string lower = password.ToLowerInvariant();
        // "abcd" 覆盖 abcdef，四个字母的序列是字典口令最常见的残留形式
        string[] runs = { "qwerty", "asdf", "zxcv", "1234", "4321", "abcd", "abcdef", "qazwsx", "1qaz2wsx" };
        return runs.Any(run => lower.Contains(run, StringComparison.Ordinal));
    }

    private static bool HasRepeatedChar(string password)
    {
        int run = 1;
        for (int index = 1; index < password.Length; index++)
        {
            run = password[index] == password[index - 1] ? run + 1 : 1;
            if (run >= 3)
            {
                return true;
            }
        }

        return false;
    }

    private static bool LooksLikeDate(string password)
    {
        return Regex.IsMatch(password, @"(19|20)\d{2}")
            || Regex.IsMatch(password, @"^(0?[1-9]|1[0-2])(0?[1-9]|[12]\d|3[01])$");
    }
}