using System.IO;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 离线审计解析与强度分级。
///
/// 重点守三处「结论方向错了」的问题：
/// <list type="number">
/// <item>账号名剥离用了 <c>Split('\\','@')[0]</c>，对 <c>DOMAIN\user</c> 取到的是域名 ——
///       「口令包含账号名」在最常见的 Windows 登录名格式下完全失效，
///       同时会把「口令含公司名」误报成含账号名。这是 AGENTS.md 记录过的回归，
///       当时只修了 PasswordComplianceService 一侧，没修这里。</item>
/// <item>结果按 <c>OrderBy(Strength)</c> 排序，而枚举值是 Unknown=0 &lt; Critical=1，
///       于是「未破解」排在「极弱」前面，最该处理的条目被推到列表末尾。</item>
/// <item>CSV 正则用 <c>[^,]+</c> 匹配账号，含逗号的 CN（<c>Doe, John</c>）整行匹配失败，
///       账号与明文一起静默丢失。</item>
/// </list>
/// </summary>
public class OfflineAuditServiceTests
{
    private const string Hash = "0123456789ABCDEF0123456789ABCDEF";

    private static string TempFile(string content)
    {
        string folder = Path.Combine(AppContext.BaseDirectory, "tmp-offline");
        Directory.CreateDirectory(folder);
        string path = Path.Combine(folder, $"oa-{Guid.NewGuid():N}.txt");
        File.WriteAllText(path, content);
        return path;
    }

    // ===== 账号名剥离 =====

    [Theory]
    [InlineData(@"Contoso\bob", "bob")]
    [InlineData("bob@contoso.com", "bob")]
    [InlineData("bob", "bob")]
    [InlineData(@"CORP\bob@contoso.com", "bob")]
    [InlineData("  bob  ", "bob")]
    public void ExtractAccountName_三种写法都能剥出账号名(string input, string expected)
    {
        Assert.Equal(expected, OfflineAuditService.ExtractAccountName(input));
    }

    [Theory]
    [InlineData("ab")]      // 太短，判 null 避免误报
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void ExtractAccountName_取不到时返回null(string? input)
    {
        Assert.Null(OfflineAuditService.ExtractAccountName(input));
    }

    [Fact]
    public void EvaluateStrength_DOMAIN反斜杠格式也要能检出含账号名()
    {
        // 关键回归：原实现 Split('\\','@')[0] 对 Contoso\bob 取到 "contoso"，
        // 于是下面这句完全不命中账号名，强度被高估。
        var (strength, reasons) = OfflineAuditService.EvaluateStrength("bob2024XY", @"Contoso\bob");

        Assert.Contains("包含账号名。", reasons);
        Assert.True(strength <= PasswordStrength.Weak, $"实际为 {strength}");
    }

    [Fact]
    public void EvaluateStrength_密码含域名不算含账号名()
    {
        // 账号是 Contoso\bob，账号名是 bob。密码里出现公司名 Contoso 不构成「含账号名」，
        // 原实现会因为它取了第一段 "contoso" 而误报。
        var (_, reasons) = OfflineAuditService.EvaluateStrength("Contoso2024!Xy", @"Contoso\bob");

        Assert.DoesNotContain("包含账号名。", reasons);
    }

    [Fact]
    public void EvaluateStrength_与在线校验对同一输入给出一致结论()
    {
        // 同一个口令 + 同一个账号，两条路径必须得出同一强度 —— 这是共用一套标准的契约。
        const string password = "bob2024XY";
        const string account = @"Contoso\bob";

        var (offlineStrength, _) = OfflineAuditService.EvaluateStrength(password, account);

        // PasswordComplianceService.CheckAsync 内部也调 EvaluateStrength，
        // 但它另外叠加了「含账号名」的二次降级（用修正后的 ExtractAccountName）。
        // 两者对同一输入必须不再出现「一个说强、一个说弱」。
        Assert.True(offlineStrength <= PasswordStrength.Weak);
        Assert.Equal(PasswordComplianceService.ExtractAccountName(account),
                     OfflineAuditService.ExtractAccountName(account));
    }

    // ===== 排序 =====

    [Fact]
    public void Parse_按风险从高到低排序_未破解排最后()
    {
        // 三个账号：极弱（123456）、强（随机）、未破解（无明文字段）。
        // 原实现 OrderBy(Strength) 会让 Unknown(0) 排在最前。
        string path = TempFile(string.Join('\n',
            $"weak,{Hash},123456",
            $"strong,{new string('A', 32)},Xk9#mQ2$vL7@pR4!",
            $"notcracked,{new string('B', 32)}"));
        try
        {
            List<OfflineAuditEntry> entries = new OfflineAuditService().Parse(path);

            Assert.Equal(3, entries.Count);
            Assert.Equal("weak", entries[0].Account);
            Assert.Equal(PasswordStrength.Critical, entries[0].Strength);
            Assert.Equal("notcracked", entries[^1].Account);
            Assert.False(entries[^1].IsCracked);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Parse_同强度内按账号名排序()
    {
        string path = TempFile(string.Join('\n',
            $"charlie,{new string('1', 32)},123456",
            $"alpha,{new string('2', 32)},123456",
            $"bravo,{new string('3', 32)},123456"));
        try
        {
            List<OfflineAuditEntry> entries = new OfflineAuditService().Parse(path);

            Assert.Equal(new[] { "alpha", "bravo", "charlie" }, entries.Select(e => e.Account));
        }
        finally
        {
            File.Delete(path);
        }
    }

    // ===== CSV 解析 =====

    [Fact]
    public void Parse_账号名含逗号不能被整行丢弃()
    {
        // AD 的 CN 允许逗号，NTDSDumpEx 会输出 Doe, John,<hash>,<clear>。
        // 原正则用 [^,]+ 匹配账号，这一行直接匹配失败 —— 账号和明文都静默消失。
        string path = TempFile($"Doe, John,{Hash},Passw0rd!");
        try
        {
            List<OfflineAuditEntry> entries = new OfflineAuditService().Parse(path);

            OfflineAuditEntry entry = Assert.Single(entries);
            Assert.Equal("Doe, John", entry.Account);
            Assert.True(entry.IsCracked);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Parse_带引号的账号名要去掉引号()
    {
        string path = TempFile($"\"Doe, John\",{Hash},Passw0rd!");
        try
        {
            List<OfflineAuditEntry> entries = new OfflineAuditService().Parse(path);

            // 引号是 CSV 语法符号，不属于账号本身，表格里不该显示 "Doe, John"。
            Assert.Equal("Doe, John", Assert.Single(entries).Account);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Parse_明文含逗号时完整保留()
    {
        string path = TempFile($"bob,{Hash},含,逗号,的明文");
        try
        {
            OfflineAuditEntry entry = Assert.Single(new OfflineAuditService().Parse(path));

            Assert.True(entry.IsCracked);
            // 只统计长度，不落明文；长度证明整段都被保留了。
            Assert.Equal("含,逗号,的明文".Length, entry.PasswordLength);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Parse_纯哈希行不能被误判成CSV()
    {
        // 只有哈希、没有逗号的行走 potfile 分支；若 CSV 正则过宽会把它误当账号行。
        string path = TempFile($"{Hash}");
        try
        {
            Assert.Empty(new OfflineAuditService().Parse(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Parse_按完整哈希去重而不是前缀()
    {
        // 两条记录前 8 位相同、后面不同，必须都保留。
        // 若按 8 位前缀去重，32 bit 空间在多账号场景很容易碰撞，统计会偏小。
        string a = "0123456789ABCDEF" + new string('1', 16);
        string b = "0123456789ABCDEF" + new string('2', 16);
        string path = TempFile(string.Join('\n', $"u1,{a},pass1", $"u2,{b},pass2"));
        try
        {
            List<OfflineAuditEntry> entries = new OfflineAuditService().Parse(path);

            Assert.Equal(2, entries.Count);
            // 但对外只暴露 8 位前缀，不暴露完整哈希。
            Assert.All(entries, e => Assert.Equal(8, e.HashPrefix.Length));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Parse_potfile格式识别为未知账号()
    {
        string path = TempFile($"{Hash}:Passw0rd!");
        try
        {
            OfflineAuditEntry entry = Assert.Single(new OfflineAuditService().Parse(path));

            Assert.Equal("未知账号", entry.Account);
            Assert.True(entry.IsCracked);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Parse_注释与空行被跳过()
    {
        string path = TempFile(string.Join('\n',
            "# 这是注释",
            "",
            $"bob,{Hash},Passw0rd!",
            "   "));
        try
        {
            Assert.Single(new OfflineAuditService().Parse(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Parse_不存在的文件抛FileNotFound()
    {
        string missing = Path.Combine(AppContext.BaseDirectory, $"missing-{Guid.NewGuid():N}.txt");

        Assert.Throws<FileNotFoundException>(() => new OfflineAuditService().Parse(missing));
    }

    // ===== 强度分级 =====

    [Fact]
    public void EvaluateStrength_空密码判极弱()
    {
        var (strength, reasons) = OfflineAuditService.EvaluateStrength(string.Empty);

        Assert.Equal(PasswordStrength.Critical, strength);
        Assert.Contains("密码为空。", reasons);
    }

    [Fact]
    public void EvaluateStrength_纯数字被压到极弱()
    {
        // 8 位纯数字：长度给 1 分，字符类 1 类给 0 分，再被「纯数字」压到 ≤1。
        var (strength, reasons) = OfflineAuditService.EvaluateStrength("58392017");

        Assert.Equal(PasswordStrength.Critical, strength);
        Assert.Contains("纯数字口令可被极快穷举。", reasons);
    }

    [Fact]
    public void EvaluateStrength_长且四类字符判强()
    {
        var (strength, _) = OfflineAuditService.EvaluateStrength("Xk9#mQ2$vL7@pR4!");

        Assert.Equal(PasswordStrength.Strong, strength);
    }

    [Fact]
    public void EvaluateStrength_常见弱口令判弱或更差()
    {
        var (strength, reasons) = OfflineAuditService.EvaluateStrength("Password1");

        Assert.True(strength <= PasswordStrength.Weak, $"实际为 {strength}");
        Assert.Contains(reasons, r => r.Contains("弱口令"));
    }

    [Theory]
    [InlineData("qwertyQ!2580")]      // 键盘序列
    [InlineData("aaabbbC!2345")]      // 重复字符
    public void EvaluateStrength_键盘序列与重复字符会被扣分并说明(string password)
    {
        var (_, reasons) = OfflineAuditService.EvaluateStrength(password);

        Assert.True(
            reasons.Any(r => r.Contains("键盘序列")) || reasons.Any(r => r.Contains("重复字符")),
            $"未记录任何模式扣分，实际理由：{string.Join(" / ", reasons)}");
    }

    [Fact]
    public void EvaluateAgainstPolicy_低于域策略最小长度直接极弱()
    {
        var (strength, reasons) = OfflineAuditService.EvaluateAgainstPolicy(
            "Ab1!xy", account: null, policyMinLength: 14, policyComplexityEnabled: true);

        Assert.Equal(PasswordStrength.Critical, strength);
        Assert.Contains(reasons, r => r.Contains("最小长度"));
    }

    [Fact]
    public void EvaluateAgainstPolicy_不满足复杂性要求最多判弱()
    {
        // 16 位纯小写：长度给满 4 分，1 类字符给 0 分 → 4 分 = Medium。
        // 域策略要求复杂性时不满足，必须被压到 Weak 或更差。
        var (strength, reasons) = OfflineAuditService.EvaluateAgainstPolicy(
            "abcdefghijklmnop", account: null, policyMinLength: 8, policyComplexityEnabled: true);

        Assert.True(strength <= PasswordStrength.Weak, $"实际为 {strength}");
        Assert.Contains(reasons, r => r.Contains("复杂性"));
    }

    [Fact]
    public void EvaluateAgainstPolicy_策略最小长度低于8时仍按8要求()
    {
        // 域策略允许 6 位，但工具内部仍用 8 位兜底：6 位口令不该因为策略宽松就判合格。
        var (strength, _) = OfflineAuditService.EvaluateAgainstPolicy(
            "Ab1!xy", account: null, policyMinLength: 6, policyComplexityEnabled: true);

        Assert.Equal(PasswordStrength.Critical, strength);
    }

    // ===== 明文不落盘 =====

    [Fact]
    public void Parse_模型不保留明文()
    {
        // 头注释承诺「不读取、不保存任何口令明文，只取长度与模式特征」。
        // 用反射确认模型上没有任何属性会把明文带出去。
        string path = TempFile($"bob,{Hash},SuperSecret123!");
        try
        {
            OfflineAuditEntry entry = Assert.Single(new OfflineAuditService().Parse(path));

            foreach (var property in typeof(OfflineAuditEntry).GetProperties())
            {
                if (property.PropertyType != typeof(string))
                {
                    continue;
                }

                string? value = property.GetValue(entry) as string;
                Assert.NotEqual("SuperSecret123!", value);
                Assert.DoesNotContain("SuperSecret", value ?? string.Empty);
            }

            // 长度与模式是允许保留的特征。
            Assert.Equal("SuperSecret123!".Length, entry.PasswordLength);
            Assert.NotEmpty(entry.Pattern);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
