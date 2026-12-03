using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 主机基线模块的纯逻辑测试。
///
/// 这里只测能确定因果的部分：日期解析、敏感共享判定、指纹的并发探测行为。
/// WMI 远程调用本身依赖真实主机与权限，不适合放进单元测试 ——
/// 相关修复（RDP 属性名错误、异常捕获范围）靠端到端实测验证，见 AGENTS.md 13.7。
/// </summary>
public class BaselineScannerTests
{
    // ---------- 补丁日期解析 ----------

    [Theory]
    [InlineData("10/28/2026", "2026-10-28")]   // WMI 实测返回的格式
    [InlineData("1/2/2026", "2026-01-02")]     // 单位数月/日
    [InlineData("12/24/2025", "2025-12-24")]
    [InlineData(" 10/28/2026 ", "2026-10-28")] // 带空白
    public void 补丁日期_按WMI的M_d_yyyy解析(string input, string expected)
    {
        Assert.True(BaselineScanner.TryParseWmiDate(input, out DateTime actual));
        Assert.Equal(expected, actual.ToString("yyyy-MM-dd"));
    }

    [Fact]
    public void 补丁日期_兼容少量历史库返回的ISO形态()
    {
        // 早期系统的 InstalledOn 偶有 DateTime 直接 ToString 的情况，不能因此整条丢掉。
        Assert.True(BaselineScanner.TryParseWmiDate("2026-10-28", out DateTime actual));
        Assert.Equal(new DateTime(2026, 10, 28), actual.Date);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not a date")]
    [InlineData("<null>")]
    public void 补丁日期_无法解析时返回false而不是抛异常(string input)
    {
        Assert.False(BaselineScanner.TryParseWmiDate(input, out _));
    }

    // ---------- 敏感共享判定 ----------

    [Theory]
    [InlineData(@"C:\", true)]           // 整个磁盘
    [InlineData(@"D:\", true)]
    [InlineData(@"D:", true)]            // 无结尾反斜杠
    [InlineData(@"C:\Users", true)]      // 系统目录
    [InlineData(@"C:\Windows", true)]
    [InlineData(@"C:\WINDOWS\Temp", true)]
    [InlineData(@"C:\Users\Public", true)]
    public void 敏感共享路径_判为敏感(string path, bool expected)
    {
        Assert.Equal(expected, BaselineScanner.IsSensitiveSharePath(path));
    }

    [Theory]
    [InlineData(@"D:\Data\Share")]
    [InlineData(@"E:\项目\图纸")]
    [InlineData(@"")]
    [InlineData(@"   ")]
    public void 普通共享路径_不判为敏感(string path)
    {
        Assert.False(BaselineScanner.IsSensitiveSharePath(path));
    }

    [Fact]
    public void 路径含Users子串时不应误判()
    {
        // 只有目录分隔的部分才算系统目录，避免 "D:\Backup\OldUsers" 之类误报。
        Assert.False(BaselineScanner.IsSensitiveSharePath(@"D:\Backup\SuperUsers2"));
    }

    // ---------- 远程桌面判定 ----------
    //
    // 这一组是本次修复的核心。原实现查 Win32_TSGeneralSetting.fDenyTSConnections，
    // 该属性不属于该类（实测抛「无效查询」），异常被吞掉 → 整条发现从未产生。
    // 本机 RDP 是关闭的，端到端跑只会返回空，测不到「RDP 开着」的分支，
    // 所以判定逻辑抽成纯函数单独测。

    [Fact]
    public void 远程桌面_RDP关闭时不产出任何发现()
    {
        List<SecurityFinding> findings = BaselineScanner.EvaluateRdp("10.0.0.1", rdpEnabled: false, nlaRequired: true);
        Assert.Empty(findings);
    }

    [Fact]
    public void 远程桌面_开启且启用NLA时只报提示级()
    {
        List<SecurityFinding> findings = BaselineScanner.EvaluateRdp("10.0.0.1", rdpEnabled: true, nlaRequired: true);

        SecurityFinding finding = Assert.Single(findings);
        Assert.Equal("远程桌面已启用（已启用 NLA）", finding.Item);
        Assert.Equal(SecuritySeverity.Info, finding.Severity);
        // 关键回归点：修复前这条永远不会出现
        Assert.Equal("基线", finding.Module);
    }

    [Fact]
    public void 远程桌面_开启但未启用NLA时报中级()
    {
        List<SecurityFinding> findings = BaselineScanner.EvaluateRdp("10.0.0.1", rdpEnabled: true, nlaRequired: false);

        SecurityFinding finding = Assert.Single(findings);
        Assert.Equal("远程桌面已启用且未启用 NLA", finding.Item);
        Assert.Equal(SecuritySeverity.Medium, finding.Severity);
        Assert.Contains("NLA", finding.Recommendation);
    }

    [Fact]
    public void 远程桌面_开启但NLA读不到时不能当作安全()
    {
        List<SecurityFinding> findings = BaselineScanner.EvaluateRdp("10.0.0.1", rdpEnabled: true, nlaRequired: null);

        SecurityFinding finding = Assert.Single(findings);
        Assert.Equal("远程桌面已启用（NLA 状态未知）", finding.Item);
        // 未知不能降级成 Info「没问题」，但也不必报 Medium
        Assert.Equal(SecuritySeverity.Low, finding.Severity);
        Assert.Contains("未知", finding.Item);
    }

    [Fact]
    public void 远程桌面_状态读不到时要明确说未得出结论()
    {
        List<SecurityFinding> findings = BaselineScanner.EvaluateRdp("10.0.0.1", rdpEnabled: null, nlaRequired: null);

        SecurityFinding finding = Assert.Single(findings);
        Assert.Contains("无法读取", finding.Item);
        Assert.Contains("不应视为远程桌面已关闭", finding.Recommendation);
    }

    // ---------- 资产指纹的并发探测 ----------
    //
    // 这里用注入的桩替代真实 TCP。原因见实现里的注释：连不通的地址并不保证连不通，
    // 实测访问 192.0.2.1 时部分端口会被网络侧的 TCP 拦截设备接受连接，
    // 用真实网络写单元测试会得到与环境强相关的不稳定结果。

    [Fact]
    public async Task 资产指纹_端口探测并发执行_单主机耗时接近一个超时周期()
    {
        // 桩让每个探测都耗时 100ms。12 个端口串行 = 1.2s，并发应接近 100ms。
        FingerprintScanner scanner = new(
            new SecurityScanOptions { Concurrency = 16 },
            async (_, _, _, ct) =>
            {
                await Task.Delay(100, ct);
                return false;
            });

        Stopwatch sw = Stopwatch.StartNew();
        await scanner.ScanAsync(new[] { "10.0.0.1" }, new Progress<SecurityProgress>(), CancellationToken.None);
        sw.Stop();

        Assert.True(sw.ElapsedMilliseconds < 600,
            $"并发探测应显著快于串行的 1.2s，实际 {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    public async Task 资产指纹_并发受Concurrency上限约束()
    {
        // 同一时刻最多允许 3 个探测在跑，用计数器观察峰值。
        int current = 0;
        int peak = 0;
        object gate = new();
        FingerprintScanner scanner = new(
            new SecurityScanOptions { Concurrency = 3 },
            async (_, _, _, ct) =>
            {
                lock (gate)
                {
                    current++;
                    peak = Math.Max(peak, current);
                }

                try
                {
                    await Task.Delay(80, ct);
                    return false;
                }
                finally
                {
                    lock (gate)
                    {
                        current--;
                    }
                }
            });

        await scanner.ScanAsync(new[] { "10.0.0.1" }, new Progress<SecurityProgress>(), CancellationToken.None);

        Assert.True(peak <= 3, $"并发峰值不应超过上限 3，实际 {peak}");
        Assert.True(peak >= 2, $"应真正并发执行，实际峰值仅 {peak}");
    }

    [Fact]
    public async Task 资产指纹_端口全不通时仍产出一条记录()
    {
        // 「查过了、确实没有服务」与「模块没跑」必须能区分，不能直接省略。
        FingerprintScanner scanner = new(
            new SecurityScanOptions { Concurrency = 16 },
            (_, _, _, _) => Task.FromResult(false));

        List<SecurityFinding> findings = await scanner.ScanAsync(
            new[] { "10.0.0.1" }, new Progress<SecurityProgress>(), CancellationToken.None);

        SecurityFinding finding = Assert.Single(findings);
        Assert.Equal("资产指纹", finding.Module);
        Assert.Contains("未知", finding.Item);
        Assert.Contains("均不可达", finding.Evidence);
    }

    [Fact]
    public async Task 资产指纹_按开放端口推断系统与角色()
    {
        // 只开 135/445/3389 → Windows + 文件共享 + 可远程桌面
        HashSet<int> open = new() { 135, 445, 3389 };
        FingerprintScanner scanner = new(
            new SecurityScanOptions { Concurrency = 16 },
            (_, port, _, _) => Task.FromResult(open.Contains(port)));

        List<SecurityFinding> findings = await scanner.ScanAsync(
            new[] { "10.0.0.1" }, new Progress<SecurityProgress>(), CancellationToken.None);

        SecurityFinding finding = Assert.Single(findings);
        Assert.Contains("系统推断：Windows", finding.Item);
        Assert.Contains("文件共享", finding.Item);
        Assert.Contains("可远程桌面", finding.Item);
        // 开放端口按原始顺序输出，不因并发而乱序
        Assert.Contains("135(RPC), 445(SMB), 3389(RDP)", finding.Evidence);
    }

    [Fact]
    public async Task 资产指纹_取消时向上抛取消异常()
    {
        FingerprintScanner scanner = new(
            new SecurityScanOptions { Concurrency = 16, TimeoutMs = 500 },
            async (_, _, _, ct) =>
            {
                await Task.Delay(50, ct);
                return false;
            });
        using CancellationTokenSource cts = new();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            scanner.ScanAsync(new[] { "10.0.0.1" }, new Progress<SecurityProgress>(), cts.Token));
    }
}
