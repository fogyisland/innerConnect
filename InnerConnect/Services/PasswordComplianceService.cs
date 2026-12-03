using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// B：弱口令合规检查（用于改密/建号时的密码强度校验）。
///
/// 隐私设计：若启用 HIBP 校验，仅上传 SHA-1 哈希的前 5 位（k-Anonymity），
/// 口令明文永远不出本机，且上传的是哈希前缀，无法反推口令。
/// </summary>
public sealed class PasswordComplianceService
{
    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(8)
    };

    /// <summary>校验口令强度，可选叠加本地字典与 HIBP 泄露校验。</summary>
    public async Task<PasswordCheckResult> CheckAsync(
        string password,
        string? account,
        bool checkHibp,
        IReadOnlyCollection<string>? localDictionary,
        CancellationToken cancellationToken = default)
    {
        PasswordCheckResult result = new();
        result.Length = password?.Length ?? 0;

        (PasswordStrength strength, List<string> reasons) = OfflineAuditService.EvaluateStrength(password ?? string.Empty, account);
        result.Strength = strength;
        result.Reasons.AddRange(reasons);

        if (string.IsNullOrEmpty(password))
        {
            return result;
        }

        result.OnlyDigits = password.All(char.IsDigit);

        if (localDictionary is not null
            && localDictionary.Any(item => string.Equals(item, password, StringComparison.OrdinalIgnoreCase)))
        {
            result.InLocalDictionary = true;
            result.Strength = PasswordStrength.Weak;
            result.Reasons.Add("命中本地弱口令字典。");
        }

        string? accountName = ExtractAccountName(account);
        if (accountName is not null
            && password.Contains(accountName, StringComparison.OrdinalIgnoreCase))
        {
            result.MatchesUserName = true;
            result.Strength = (PasswordStrength)Math.Min((int)result.Strength, (int)PasswordStrength.Weak);
            result.Reasons.Add("口令包含账号名。");
        }

        // 弱模式判定统一由 OfflineAuditService 提供，避免两套标准给出矛盾结论。
        // 这里只负责在结果上打标记，强度等级仍以 EvaluateStrength 的评分为准（同一套标准）。
        if (OfflineAuditService.HasCommonWeakPattern(password))
        {
            result.IsCommonPattern = true;
        }

        if (checkHibp)
        {
            (int? count, string note) = await QueryHibpAsync(password, cancellationToken).ConfigureAwait(false);
            result.HibpCount = count;
            result.HibpNote = note;
            if (count is > 0)
            {
                result.Strength = PasswordStrength.Critical;
                result.Reasons.Add($"该口令在已知泄露库中出现 {count} 次。");
            }
        }

        return result;
    }

    /// <summary>
    /// 从三种常见账号写法中剥出纯账号名，取不到时返回 null。
    ///
    /// 原先用 account.Split('\\', '@')[0] 取第一段，对 DOMAIN\user 会拿到域名，
    /// 导致「口令包含账号名」这条检测在最常见的 Windows 登录名格式下完全失效。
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

        return value.Length >= 3 ? value : null;
    }

    /// <summary>
    /// HIBP Pwned Passwords k-Anonymity 查询。
    /// 只发送 SHA-1 前 5 位十六进制字符，响应中的后缀在本机比对。
    /// </summary>
    private static async Task<(int? Count, string Note)> QueryHibpAsync(
        string password, CancellationToken cancellationToken)
    {
        try
        {
            byte[] hash = SHA1.HashData(Encoding.UTF8.GetBytes(password));
            string hex = Convert.ToHexString(hash).ToUpperInvariant();
            string prefix = hex.Substring(0, 5);
            string suffix = hex.Substring(5);

            string body = await Http.GetStringAsync(
                $"https://api.pwnedpasswords.com/range/{prefix}", cancellationToken).ConfigureAwait(false);

            foreach (string line in body.Split('\n'))
            {
                string[] parts = line.Trim().Split(':');
                if (parts.Length == 2
                    && parts[0].Equals(suffix, StringComparison.OrdinalIgnoreCase)
                    && int.TryParse(parts[1], out int count))
                {
                    return (count, "已比对 HIBP 泄露库。");
                }
            }

            return (0, "HIBP 未命中。");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (TaskCanceledException)
        {
            return (null, "HIBP 查询超时。");
        }
        catch (HttpRequestException exception)
        {
            return (null, "HIBP 查询失败（网络不可用）：" + exception.Message);
        }
    }
}