using System;
using InnerConnect.Models;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 安全历史记录的模型与汇总逻辑。
///
/// 这里的关键是**计数口径**：漏洞的「需人工确认」条目不计入高危，
/// 混进去会把「可能有问题」说成「确认有问题」，夸大风险。
/// </summary>
public sealed class ScanHistoryEntryTests
{
    [Fact]
    public void 总数等于各级别之和()
    {
        ScanHistoryEntry entry = new()
        {
            CriticalCount = 2,
            HighCount = 5,
            MediumCount = 10,
            LowCount = 3,
            InfoCount = 1
        };

        Assert.Equal(21, entry.TotalCount);
    }

    [Fact]
    public void 需人工确认不计入总数()
    {
        // 「需人工确认」是可靠性标记，不是严重级别。
        // 计入总数会与「各级别之和」对不上，界面上两个数字自相矛盾。
        ScanHistoryEntry entry = new()
        {
            HighCount = 3,
            UncertainCount = 7
        };

        Assert.Equal(3, entry.TotalCount);
        Assert.Equal(7, entry.UncertainCount);
    }

    [Fact]
    public void 汇总只列非零级别()
    {
        // 一行里全是「严重 0 · 高 0 · 中 0」没有意义。
        ScanHistoryEntry entry = new() { HighCount = 2, LowCount = 1 };

        string summary = entry.SeveritySummary;

        Assert.Contains("高 2", summary);
        Assert.Contains("低 1", summary);
        Assert.DoesNotContain("严重", summary);
        Assert.DoesNotContain("中 0", summary);
    }

    [Fact]
    public void 无发现时汇总显示明确文案()
    {
        Assert.Equal("无发现", new ScanHistoryEntry().SeveritySummary);
    }

    [Fact]
    public void 有报告时状态为已生成()
    {
        ScanHistoryEntry entry = new() { ReportPath = @"C:\reports\a.pdf" };

        Assert.True(entry.HasReport);
        Assert.Equal("已生成", entry.ReportStateText);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void 报告路径为空时状态为未生成(string? path)
    {
        ScanHistoryEntry entry = new() { ReportPath = path! };

        Assert.False(entry.HasReport);
        Assert.Equal("未生成", entry.ReportStateText);
    }

    [Fact]
    public void 扫描时间格式化到秒()
    {
        ScanHistoryEntry entry = new() { ScannedAt = new DateTime(2026, 12, 6, 14, 30, 5) };

        Assert.Equal("2026-12-06 14:30:05", entry.ScannedAtText);
    }

    [Fact]
    public void 修改级别计数会刷新汇总()
    {
        // 界面绑定的是 SeveritySummary，计数变了必须通知，否则显示旧值。
        ScanHistoryEntry entry = new();
        System.Collections.Generic.List<string> changed = new();
        entry.PropertyChanged += (_, e) => changed.Add(e.PropertyName ?? string.Empty);

        entry.HighCount = 5;

        Assert.Contains(nameof(ScanHistoryEntry.SeveritySummary), changed);
        Assert.Contains(nameof(ScanHistoryEntry.TotalCount), changed);
    }

    [Fact]
    public void 修改报告路径会刷新状态()
    {
        ScanHistoryEntry entry = new();
        System.Collections.Generic.List<string> changed = new();
        entry.PropertyChanged += (_, e) => changed.Add(e.PropertyName ?? string.Empty);

        entry.ReportPath = "a.pdf";

        Assert.Contains(nameof(ScanHistoryEntry.HasReport), changed);
        Assert.Contains(nameof(ScanHistoryEntry.ReportStateText), changed);
    }
}