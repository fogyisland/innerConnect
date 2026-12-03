using System;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 登录审计的事件日志查询构造。
///
/// 这里的错误不会抛异常，只会让统计窗口悄悄变窄：
/// 原实现把时间条件放在读取之后逐条跳过，而 EventLogReader 从新到旧返回，
/// 固定条数上限一到就停，实际覆盖的可能只有最近几小时——
/// 报告却仍写着"最近 7 天"。审计结论的覆盖面直接决定它可不可信。
/// </summary>
public sealed class LogonAuditQueryTests
{
    [Fact]
    public void 查询必须包含三个事件ID()
    {
        string query = LogonAuditScanner.BuildQuery(7);

        Assert.Contains("EventID=4624", query);
        Assert.Contains("EventID=4625", query);
        Assert.Contains("EventID=4740", query);
    }

    [Fact]
    public void 查询必须包含时间条件()
    {
        string query = LogonAuditScanner.BuildQuery(7);

        // 缺了这条，服务端会把整本安全日志吐出来，客户端再截断
        Assert.Contains("TimeCreated[@SystemTime>=", query);
    }

    [Fact]
    public void 时间条件用UTC且带Z后缀()
    {
        // 写成本地时间会被当作 UTC，窗口整体偏移一个时区，
        // 在 UTC+8 就会少统计 8 小时的数据。
        string query = LogonAuditScanner.BuildQuery(7);

        Match match = Regex.Match(query, @"SystemTime>='([^']+)'");
        Assert.True(match.Success, "未能从查询中解析出时间条件：" + query);

        string value = match.Groups[1].Value;
        Assert.EndsWith("Z", value);
        Assert.True(
            DateTime.TryParse(value, CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out DateTime parsed),
            "时间不是合法的 ISO8601：" + value);

        // 与当前 UTC 时间的差值应接近 7 天（留 2 分钟余量给执行耗时）
        double days = (DateTime.UtcNow - parsed).TotalDays;
        Assert.InRange(days, 7 - 0.001, 7 + 0.001);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-3)]
    public void 非法的天数被夹紧到1天(int days)
    {
        Match match = Regex.Match(LogonAuditScanner.BuildQuery(days), @"SystemTime>='([^']+)'");
        Assert.True(match.Success);

        DateTime parsed = DateTime.Parse(
            match.Groups[1].Value, CultureInfo.InvariantCulture,
            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);
        double actual = (DateTime.UtcNow - parsed).TotalDays;

        Assert.InRange(actual, 1 - 0.001, 1 + 0.001);
    }

    [Fact]
    public void 查询是合法的XPath结构()
    {
        string query = LogonAuditScanner.BuildQuery(30);

        Assert.StartsWith("*[System[", query);
        Assert.EndsWith("]]", query);

        // 括号必须配平，否则事件日志服务会直接抛查询语法错误
        Assert.Equal(
            query.Count(c => c == '['),
            query.Count(c => c == ']'));
        Assert.Equal(
            query.Count(c => c == '('),
            query.Count(c => c == ')'));
    }
}
