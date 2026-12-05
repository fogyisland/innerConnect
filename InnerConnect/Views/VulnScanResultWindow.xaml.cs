using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using InnerConnect.Models;
using InnerConnect.Services;
using Microsoft.Win32;

namespace InnerConnect.Views;

/// <summary>
/// 漏洞扫描结果窗口。
///
/// ## 为什么要单独做这个窗口
///
/// 漏洞比对的命中数可能极大：一台 Windows Server 2019 就能命中 3000 条，
/// 100 台就是 30 万条。所以这里只显示前 <see cref="DisplayLimit"/> 条并明确说明，
/// 导出 CSV 才能拿到完整结果。
///
/// ## 必须如实呈现的边界
///
/// 命中不等于漏洞存在。窗口顶部固定显示准确性说明，
/// 「结论」列区分「已确认」与「需人工确认」，不可靠的命中用警示色标出。
/// </summary>
public partial class VulnScanResultWindow : Window
{
    /// <summary>
    /// 表格最多显示多少条。
    ///
    /// 超过这个数继续往 DataGrid 塞会让界面卡死（30 万行 WPF 虚拟化也吃力），
    /// 因此界面只给概览，完整结果走导出。
    /// </summary>
    private const int DisplayLimit = 2000;

    private readonly IReadOnlyList<VulnMatch> _all;
    private readonly string _scopeDescription;
    private readonly Dictionary<string, HostInfo> _hosts;

    public VulnScanResultWindow(
        IReadOnlyList<VulnMatch> matches,
        string scopeDescription,
        IReadOnlyDictionary<string, HostInfo>? hosts = null)
    {
        InitializeComponent();

        _all = matches;
        _scopeDescription = scopeDescription;
        _hosts = hosts is null
            ? new Dictionary<string, HostInfo>(StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, HostInfo>(hosts, StringComparer.OrdinalIgnoreCase);

        CmbSeverity.ItemsSource = new[] { "全部", "严重", "高危", "中危", "低危", "信息" };
        CmbSeverity.SelectedIndex = 0;

        FillHeader();
        ApplyFilter();
    }

    /// <summary>表格绑定的行。</summary>
    public ObservableCollection<ResultRow> Results { get; } = new();

    private void FillHeader()
    {
        int total = _all.Count;
        int uncertain = _all.Count(match => !match.IsReliable);
        int hosts = _all.Select(match => match.Identity.Evidence).Distinct().Count();

        Title = $"漏洞扫描结果 - {total} 项";

        TbTitle.Text = $"漏洞扫描结果：{total} 项命中";

        TbSubtitle.Text = _scopeDescription
            + (total > 0 ? $"　涉及 {hosts} 个指纹来源" : string.Empty);

        TbBoundary.Text = total == 0
            ? "本次扫描未命中任何条目。注意：未命中不等于没有漏洞——"
                + "漏洞库的覆盖范围有限（取决于已同步的年份与厂商筛选），"
                + "且指纹识别不出的服务不会被比对。"
            : $"其中 {uncertain} 项标注「需人工确认」。"
                + "版本号命中不等于漏洞存在：发行版可能已 backport 修复，"
                + "且扫描拿不到 Windows 的补丁修订号。处置前请在主机上核实实际版本与补丁状态。";

        if (total == 0)
        {
            TbEmpty.Text = "没有命中任何漏洞条目";
        }
    }

    private void ApplyFilter()
    {
        string keyword = TbKeyword.Text?.Trim() ?? string.Empty;
        string severity = CmbSeverity.SelectedItem as string ?? "全部";
        bool onlyUncertain = ChkOnlyUncertain.IsChecked == true;

        IEnumerable<VulnMatch> query = _all;

        if (severity != "全部")
        {
            query = query.Where(match => VulnSeverity.ToDisplay(match.Severity) == severity);
        }

        if (onlyUncertain)
        {
            query = query.Where(match => !match.IsReliable);
        }

        if (keyword.Length > 0)
        {
            query = query.Where(match =>
                match.CveId.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                || match.Identity.Product.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                || match.Identity.Vendor.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                || match.Identity.Evidence.Contains(keyword, StringComparison.OrdinalIgnoreCase));
        }

        List<VulnMatch> filtered = query.ToList();
        int shown = Math.Min(filtered.Count, DisplayLimit);

        Results.Clear();
        foreach (VulnMatch match in filtered.Take(DisplayLimit))
        {
            Results.Add(new ResultRow(match, ResolveHostName(match)));
        }

        TbCount.Text = filtered.Count == 0
            ? "无匹配结果"
            : filtered.Count > DisplayLimit
                ? $"显示前 {shown} / {filtered.Count} 条"
                : $"共 {filtered.Count} 条";

        TbTruncated.Text = filtered.Count > DisplayLimit
            ? $"结果较多，表格只显示前 {DisplayLimit} 条；点「导出 CSV」可获取全部 {filtered.Count} 条。"
            : string.Empty;

        EmptyPanel.Visibility = filtered.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        DgResults.Visibility = filtered.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    /// <summary>
    /// 从指纹来源反查主机名。
    ///
    /// 命中项本身只带软件标识（vendor/product/version），
    /// 主机名要靠扫描时传入的映射表补上，否则用户看不出是哪台机器。
    /// </summary>
    private string ResolveHostName(VulnMatch match)
    {
        // 优先按 IP 精确匹配；指纹里没有 IP 时回退到证据文本。
        foreach ((string address, HostInfo host) in _hosts)
        {
            if (match.Identity.Evidence.Contains(address, StringComparison.OrdinalIgnoreCase))
            {
                return host.DisplayName;
            }
        }

        return string.IsNullOrWhiteSpace(match.Identity.Evidence)
            ? "未知主机"
            : match.Identity.Evidence;
    }

    private void OnFilterChanged(object sender, RoutedEventArgs e)
    {
        if (IsLoaded)
        {
            ApplyFilter();
        }
    }

    private void BtnExport_Click(object sender, RoutedEventArgs e)
    {
        SaveFileDialog dialog = new()
        {
            Title = "导出漏洞扫描结果",
            Filter = "CSV 文件 (*.csv)|*.csv",
            FileName = $"漏洞扫描_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            StringBuilder builder = new();
            builder.AppendLine("主机,CVE 编号,级别,CVSS,厂商,产品,版本,受影响版本范围,结论,说明");

            foreach (VulnMatch match in _all)
            {
                builder.AppendLine(string.Join(",",
                    Escape(ResolveHostName(match)),
                    Escape(match.CveId),
                    Escape(VulnSeverity.ToDisplay(match.Severity)),
                    match.Entry.CvssScore.ToString("F1", CultureInfo.InvariantCulture),
                    Escape(match.Identity.Vendor),
                    Escape(match.Identity.Product),
                    Escape(match.Identity.Version),
                    Escape(match.Entry.VersionRangeText),
                    match.IsReliable ? "已确认" : "需人工确认",
                    Escape(match.IsReliable ? match.Entry.Description : match.UncertaintyReason)));
            }

            // 写 BOM：Excel 靠它识别中文，否则乱码。
            System.IO.File.WriteAllText(dialog.FileName, builder.ToString(), new UTF8Encoding(true));
            MessageBox.Show(this, $"已导出 {_all.Count} 条到：\r\n{dialog.FileName}", "导出完成",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception exception)
        {
            MessageBox.Show(this, exception.Message, "导出失败",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void BtnClose_Click(object sender, RoutedEventArgs e) => Close();

    private static string Escape(string? value) =>
        $"\"{(value ?? string.Empty).Replace("\"", "\"\"")}\"";

    /// <summary>表格的一行。</summary>
    public sealed class ResultRow
    {
        public ResultRow(VulnMatch match, string host)
        {
            Host = host;
            CveId = match.CveId;
            SeverityText = VulnSeverity.ToDisplay(match.Severity);
            SeverityKey = VulnSeverity.ToBrushKey(match.Severity);
            CvssText = match.Entry.CvssScore <= 0
                ? "—"
                : match.Entry.CvssScore.ToString("F1", CultureInfo.InvariantCulture);
            SoftwareText = string.IsNullOrWhiteSpace(match.Identity.Version)
                ? $"{match.Identity.Vendor}/{match.Identity.Product}"
                : $"{match.Identity.Vendor}/{match.Identity.Product} {match.Identity.Version}";
            RangeText = match.Entry.VersionRangeText;
            IsReliable = match.IsReliable;
            ReliabilityText = match.IsReliable ? "已确认" : "需人工确认";
            Note = match.IsReliable
                ? Truncate(match.Entry.Description, 200)
                : match.UncertaintyReason;
        }

        public string Host { get; }

        public string CveId { get; }

        public string SeverityText { get; }

        public string SeverityKey { get; }

        public string CvssText { get; }

        public string SoftwareText { get; }

        public string RangeText { get; }

        public bool IsReliable { get; }

        public string ReliabilityText { get; }

        public string Note { get; }

        private static string Truncate(string value, int max) =>
            string.IsNullOrEmpty(value) || value.Length <= max
                ? value
                : value[..max] + "…";
    }
}