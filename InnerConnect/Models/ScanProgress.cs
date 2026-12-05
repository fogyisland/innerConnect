namespace InnerConnect.Models;

/// <summary>
/// 扫描进度。同时承载"进度条数值"与"刚刚发现的主机"，让界面能在扫描过程中
/// 逐条显示结果，而不是等到全部结束才一次性刷新。
/// </summary>
public sealed class ScanProgress
{
    public int Total { get; set; }

    public int Scanned { get; set; }

    public int Found { get; set; }

    public string Current { get; set; } = string.Empty;

    public string Message { get; set; } = string.Empty;

    /// <summary>
    /// 本批次新发现的主机。端口扫描没有这个概念，保持为空。
    ///
    /// 进度是按时间节流上报的，因此一个回调里可能带着多台新主机；
    /// 界面按批次追加而不是逐台，避免频繁触发集合变更导致列表卡顿。
    /// </summary>
    public IReadOnlyList<HostInfo> NewHosts { get; set; } = System.Array.Empty<HostInfo>();

    public double Percent => Total == 0 ? 0 : (double)Scanned / Total * 100;
}
