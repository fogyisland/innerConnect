using System.Threading.Tasks;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// PasswordComplianceService 是改密/建号时的在线强度校验入口。
/// 这里只覆盖不依赖网络的判定路径（HIBP 开关恒为 false）。
/// </summary>
public sealed class PasswordComplianceServiceTests
{
    private static Task<PasswordCheckResult> CheckAsync(
        string password, string? account = null, string[]? dictionary = null)
        => new PasswordComplianceService().CheckAsync(
            password, account, checkHibp: false, dictionary);

    [Fact]
    public async Task 空口令_直接判极弱且不再往下判定()
    {
        PasswordCheckResult result = await CheckAsync(string.Empty);

        Assert.Equal(PasswordStrength.Critical, result.Strength);
        Assert.Equal(0, result.Length);
        Assert.False(result.OnlyDigits);
        Assert.False(result.IsCommonPattern);
    }

    [Fact]
    public async Task 纯数字_标记OnlyDigits()
    {
        PasswordCheckResult result = await CheckAsync("94720518");

        Assert.True(result.OnlyDigits);
        Assert.Equal(PasswordStrength.Critical, result.Strength);
    }

    [Fact]
    public async Task 命中本地字典_强制判弱()
    {
        PasswordCheckResult result = await CheckAsync(
            "Passw0rd!2024", dictionary: new[] { "passw0rd!2024" });

        Assert.True(result.InLocalDictionary);
        Assert.Equal(PasswordStrength.Weak, result.Strength);
        Assert.Contains(result.Reasons, reason => reason.Contains("本地弱口令字典"));
    }

    [Fact]
    public async Task 本地字典比对_不区分大小写()
    {
        PasswordCheckResult result = await CheckAsync(
            "Summer2024!", dictionary: new[] { "SUMMER2024!" });

        Assert.True(result.InLocalDictionary);
    }

    [Fact]
    public async Task 口令包含账号名_降级并给出原因()
    {
        PasswordCheckResult result = await CheckAsync("Contoso#2024", account: "contoso");

        Assert.True(result.MatchesUserName);
        Assert.True(
            (int)result.Strength <= (int)PasswordStrength.Weak,
            $"含账号名的口令不该被评为 {result.StrengthText}");
        Assert.Contains(result.Reasons, reason => reason.Contains("账号名"));
    }

    [Fact]
    public async Task 账号名从域名前缀中正确剥离()
    {
        // CORP\zhangsan 与 zhangsan@corp.local 都应剥出 zhangsan
        PasswordCheckResult byDownLevel = await CheckAsync("zhangsan@2024", account: @"CORP\zhangsan");
        PasswordCheckResult byUpn = await CheckAsync("zhangsan@2024", account: "zhangsan@corp.local");

        Assert.True(byDownLevel.MatchesUserName);
        Assert.True(byUpn.MatchesUserName);
    }

    [Fact]
    public async Task 账号名短于三位时不参与比对()
    {
        // 避免 2 字符账号把大量正常口令误判成"包含账号名"
        PasswordCheckResult result = await CheckAsync("ab12345678", account: "ab");

        Assert.False(result.MatchesUserName);
    }

    [Fact]
    public async Task 强口令_四类字符且足够长_判强()
    {
        PasswordCheckResult result = await CheckAsync("Tr0ub4dor&3xyzQ");

        Assert.Equal(PasswordStrength.Strong, result.Strength);
        Assert.False(result.IsCommonPattern);
        Assert.False(result.MatchesUserName);
    }

    [Fact]
    public async Task 关闭HIBP时_不产生泄露库结论()
    {
        PasswordCheckResult result = await CheckAsync("Tr0ub4dor&3xyzQ");

        Assert.Null(result.HibpCount);
        Assert.Equal(string.Empty, result.HibpNote);
    }

    [Fact]
    public async Task 常见弱模式_必须标记IsCommonPattern()
    {
        // abcd 是字母序，四条字符长度够、也含数字，靠长度评分压不到低档，
        // 用它才能确认标记来自弱模式判定本身而非其它扣分项。
        PasswordCheckResult result = await CheckAsync("abcd2024XY");

        Assert.True(result.IsCommonPattern);
    }

    [Fact]
    public async Task 弱模式标记与离线审计的判定保持一致()
    {
        // 两个模块共用同一套弱模式标准：凡是离线审计认定的弱模式，
        // 在线校验也必须标记，否则同一口令在报告和改密框里结论不一致。
        string[] weakPatterns =
        {
            "abcd2024XY", "qwertyQ!2580", "asdfgh12345", "aaa111BBB", "P@ssw0rd"
        };

        foreach (string password in weakPatterns)
        {
            PasswordCheckResult result = await CheckAsync(password);

            Assert.True(
                OfflineAuditService.HasCommonWeakPattern(password),
                $"{password} 应被离线审计判定为弱模式");
            Assert.True(result.IsCommonPattern, $"{password} 未被在线校验标记为弱模式");
        }
    }

    [Fact]
    public async Task 重复原因文案_不应同时出现两条同义提示()
    {
        // 弱模式只由 OfflineAuditService 给出一次原因，服务层不再叠加同义文案。
        PasswordCheckResult result = await CheckAsync("qwertyQ!2580");

        int keyboardLike = result.Reasons.Count(reason =>
            reason.Contains("键盘序列") || reason.Contains("常见弱模式"));
        Assert.True(keyboardLike <= 1, "同一弱点被重复列出：" + string.Join(" | ", result.Reasons));
    }
}
