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

    // 账号部分必须是「贪婪」的：NTDSDumpEx 一类工具对含逗号的 CN 会直接输出
    // `Doe, John,<hash>,<clear>`。用 [^,]+ 单段匹配会让整行匹配失败，
    // 账号与明文一起静默丢失。这里让 account 一直吞到「后面紧跟 16~64 位十六进制」为止，
    // 由 (?=,...) 前瞻保证不会把哈希本身吞进账号。
    private static readonly Regex NtdsCsvLine = new(
        @"^(?<account>(?:""[^""]*""|[^""])*?),(?<hash>[0-9a-fA-F]{16,64})(?:,(?<clear>.*))?$",
        RegexOptions.Compiled);

    /// <summary>解析 hashcat --potfile 或“账号,哈希[,明文]”形式的 CSV。</summary>
    public List<OfflineAuditEntry> Parse(string filePath)
    {
        if (!File.Exists(filePath))
        {
            throw new FileNotFoundException(
                Core.LocalizationService.Get("L.OfflineAudit.FileNotFound"), filePath);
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
                string account = NormalizeAccount(ntds.Groups["account"].Value);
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
                    account: Core.LocalizationService.Get("L.OfflineAudit.UnknownAccount"),
                    hash: pot.Groups["hash"].Value,
                    clearText: pot.Groups["clear"].Value));
            }
        }

        // 排序必须按「风险从高到低」，不能直接 OrderBy(Strength)：
        // 枚举值是 Unknown=0 < Critical=1，升序会把「未破解」排在「极弱」前面，
        // 表格首屏全是未破解的账号，最需要处理的极弱口令被推到几十行之后。
        return entries
            .OrderBy(SeverityRank)
            .ThenBy(entry => entry.Account, StringComparer.CurrentCulture)
            .ToList();
    }

    /// <summary>
    /// 风险排序权重：已破解的按强度从弱到强，未破解的永远排最后。
    /// </summary>
    private static int SeverityRank(OfflineAuditEntry entry) => entry.Strength switch
    {
        PasswordStrength.Critical => 0,
        PasswordStrength.Weak => 1,
        PasswordStrength.Medium => 2,
        PasswordStrength.Strong => 3,
        _ => 4   // Unknown / 未破解
    };

    /// <summary>
    /// 规整账号名：去掉 CSV 包裹用的外层双引号。CSV 规范里 <c>"Doe, John"</c> 的引号
    /// 是语法符号，不属于账号本身；不去掉的话表格里会显示带引号的怪异账号名。
    /// </summary>
    private static string NormalizeAccount(string raw)
    {
        string value = raw.Trim();
        if (value.Length >= 2 && value[0] == '"' && value[^1] == '"')
        {
            value = value[1..^1].Replace("\"\"", "\"", StringComparison.Ordinal);
        }

        return value.Trim();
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
            return Core.LocalizationService.Get("L.OfflineAudit.Pattern.Digits");
        }

        if (password.All(char.IsLetter))
        {
            return Core.LocalizationService.Get(password.All(char.IsLower)
                ? "L.OfflineAudit.Pattern.Lower"
                : "L.OfflineAudit.Pattern.Letters");
        }

        bool hasDigit = password.Any(char.IsDigit);
        bool hasUpper = password.Any(char.IsUpper);
        bool hasLower = password.Any(char.IsLower);
        bool hasSymbol = password.Any(ch => !char.IsLetterOrDigit(ch));

        if (hasDigit && hasUpper && hasLower && hasSymbol)
        {
            return Core.LocalizationService.Get("L.OfflineAudit.Pattern.AllFour");
        }

        if (hasDigit && (hasUpper || hasLower))
        {
            return Core.LocalizationService.Get("L.OfflineAudit.Pattern.LettersAndDigits");
        }

        return Core.LocalizationService.Get("L.OfflineAudit.Pattern.Other");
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
            reasons.Add(Core.LocalizationService.Get("L.OfflineAudit.Reason.Empty"));
            return (PasswordStrength.Critical, reasons);
        }

        int score = 0;
        int length = password.Length;

        if (length < 8)
        {
            score += 0;
            reasons.Add(Core.LocalizationService.Format("L.OfflineAudit.Reason.TooShort", length));
        }
        else if (length < 12)
        {
            score += 1;
            reasons.Add(Core.LocalizationService.Format("L.OfflineAudit.Reason.Shortish", length));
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
            reasons.Add(Core.LocalizationService.Get("L.OfflineAudit.Reason.SingleClass"));
        }

        if (password.All(char.IsDigit))
        {
            score = Math.Min(score, 1);
            reasons.Add(Core.LocalizationService.Get("L.OfflineAudit.Reason.DigitsOnly"));
        }

        // 命中常见弱口令：降为「弱」。纯数字等极端情况仍保留「极弱」。
        if (IsCommonWeak(password) && !password.All(char.IsDigit))
        {
            score = Math.Max(score - 2, 2);
            reasons.Add(Core.LocalizationService.Get("L.OfflineAudit.Reason.Common"));
        }
        else if (IsCommonWeak(password))
        {
            reasons.Add(Core.LocalizationService.Get("L.OfflineAudit.Reason.CommonDigits"));
        }

        if (HasKeyboardRun(password))
        {
            score = Math.Max(0, score - 1);
            reasons.Add(Core.LocalizationService.Get("L.OfflineAudit.Reason.KeyboardRun"));
        }

        if (HasRepeatedChar(password))
        {
            score = Math.Max(0, score - 1);
            reasons.Add(Core.LocalizationService.Get("L.OfflineAudit.Reason.Repeated"));
        }

        if (!string.IsNullOrEmpty(account))
        {
            // 必须用 ExtractAccountName，不能 account.Split('\\','@')[0]：
            // 后者对 DOMAIN\user 取到的是域名（分隔符在中间，第一段是域名），
            // 于是「口令包含账号名」这条检测在最常见的 Windows 登录名格式下直接失效，
            // 更糟的是它会把 LOCATION\user 中口令含公司名误报成含账号名。
            string? normalizedAccount = ExtractAccountName(account);
            if (normalizedAccount is not null
                && password.Contains(normalizedAccount, StringComparison.OrdinalIgnoreCase))
            {
                score = Math.Max(0, score - 2);
                reasons.Add(Core.LocalizationService.Get("L.OfflineAudit.Reason.ContainsAccount"));
            }
        }

        if (LooksLikeDate(password))
        {
            score = Math.Max(0, score - 1);
            reasons.Add(Core.LocalizationService.Get("L.OfflineAudit.Reason.DateLike"));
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
            reasons.Add(Core.LocalizationService.Get("L.OfflineAudit.Reason.NoWeakness"));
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
            adjusted.Add(Core.LocalizationService.Format(
                "L.OfflineAudit.Policy.BelowMinLength", policyMinLength));
            return (PasswordStrength.Critical, adjusted);
        }

        if (policyComplexityEnabled && !MeetsComplexity(password))
        {
            adjusted.Add(Core.LocalizationService.Get("L.OfflineAudit.Policy.ComplexityNotMet"));
            return ((PasswordStrength)Math.Min((int)baseStrength, (int)PasswordStrength.Weak), adjusted);
        }

        if (!policyComplexityEnabled && baseStrength == PasswordStrength.Strong)
        {
            adjusted.Add(Core.LocalizationService.Get("L.OfflineAudit.Policy.ComplexityOff"));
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

    /// <summary>
    /// 从三种常见账号写法中剥出纯账号名，取不到时返回 null。
    ///
    /// 不能用 <c>account.Split('\\','@')[0]</c>：对 <c>DOMAIN\user</c> 第一段是**域名**，
    /// 于是「口令包含账号名」在最常见的 Windows 登录名格式下完全失效，同时会把
    /// <c>LOCATION\user</c> 里口令含公司名的情况误报成「含账号名」。
    ///
    /// 离线分级与在线合规校验必须共用本方法——两处各写一份时，就出现过只修了一侧的情况。
    /// 短于 3 个字符的账号返回 null，避免 1~2 字符账号把大量正常口令误判为含账号名。
    /// </summary>
    internal static string? ExtractAccountName(string? account)
    {
        if (string.IsNullOrWhiteSpace(account))
        {
            return null;
        }

        string value = account.Trim();

        // DOMAIN\user：账号名在后
        int separator = value.LastIndexOf('\\');
        if (separator >= 0)
        {
            value = value[(separator + 1)..];
        }

        // user@domain：账号名在前
        int at = value.IndexOf('@');
        if (at > 0)
        {
            value = value[..at];
        }

        value = value.Trim();
        return value.Length >= 3 ? value : null;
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