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

    /// <summary>
    /// 级别下拉的选项：稳定标识 + 显示文本。
    ///
    /// 筛选按 <c>Key</c>（<see cref="VulnSeverity"/> 的英文常量）比对，
    /// 显示文本只用于下拉框与表格。原先两者都用中文显示文本，
    /// 一旦本地化，「选 High 却比中文高危」会让筛选静默失效。
    /// </summary>
    private static readonly (string Key, string DisplayKey)[] SeverityOptions =
    {
        (VulnSeverity.Critical, "L.Vuln.Severity.Critical"),
        (VulnSeverity.High, "L.Vuln.Severity.High"),
        (VulnSeverity.Medium, "L.Vuln.Severity.Medium"),
        (VulnSeverity.Low, "L.Vuln.Severity.Low"),
        (VulnSeverity.Info, "L.Vuln.Severity.Info")
    };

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

        // 第 0 项是「全部」，其后按 SeverityOptions 的顺序。
        CmbSeverity.ItemsSource = new[] { Core.LocalizationService.Get("L.Vuln.Severity.All") }
            .Concat(SeverityOptions.Select(option =>
                Core.LocalizationService.Get(option.DisplayKey)))
            .ToArray();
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

        Title = Core.LocalizationService.Format("L.VulnScan.TitleWithCount", total);

        TbTitle.Text = Core.LocalizationService.Format("L.VulnScan.Headline", total);

        TbSubtitle.Text = _scopeDescription
            + (total > 0
                ? Core.LocalizationService.Format("L.VulnScan.SubtitleHosts", hosts)
                : string.Empty);

        TbBoundary.Text = total == 0
            ? Core.LocalizationService.Get("L.VulnScan.BoundaryNone")
            : Core.LocalizationService.Format("L.VulnScan.BoundaryUncertain", uncertain);

        if (total == 0)
        {
            TbEmpty.Text = Core.LocalizationService.Get("L.VulnScan.Empty");
        }
    }

    private void ApplyFilter()
    {
        string keyword = TbKeyword.Text?.Trim() ?? string.Empty;
        bool onlyUncertain = ChkOnlyUncertain.IsChecked == true;

        // 下拉第 0 项是「全部」，1..n 对应 SeverityOptions。
        int severityIndex = CmbSeverity.SelectedIndex;
        string? severityKey = severityIndex >= 1 && severityIndex <= SeverityOptions.Length
            ? SeverityOptions[severityIndex - 1].Key
            : null;

        IEnumerable<VulnMatch> query = _all;

        if (severityKey is not null)
        {
            query = query.Where(match => match.Severity == severityKey);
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
            ? Core.LocalizationService.Get("L.VulnScan.CountNone")
            : filtered.Count > DisplayLimit
                ? Core.LocalizationService.Format(
                    "L.VulnScan.CountShown", shown, filtered.Count)
                : Core.LocalizationService.Format("L.VulnScan.CountTotal", filtered.Count);

        TbTruncated.Text = filtered.Count > DisplayLimit
            ? Core.LocalizationService.Format(
                "L.VulnScan.Truncated", DisplayLimit, filtered.Count)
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
            ? Core.LocalizationService.Get("L.VulnScan.UnknownHost")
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
            Title = Core.LocalizationService.Get("L.VulnScan.Dialog.ExportTitle"),
            Filter = Core.LocalizationService.Get("L.VulnScan.Dialog.CsvFilter"),
            FileName = Core.LocalizationService.Format(
                "L.VulnScan.Dialog.FileName",
                DateTime.Now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture))
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            StringBuilder builder = new();
            builder.AppendLine(Core.LocalizationService.Get("L.VulnScan.Csv.Header"));

            string confirmed = Core.LocalizationService.Get("L.VulnScan.Reliability.Confirmed");
            string uncertain = Core.LocalizationService.Get("L.VulnScan.Reliability.Uncertain");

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
                    match.IsReliable ? confirmed : uncertain,
                    Escape(match.IsReliable ? match.Entry.Description : match.UncertaintyReason)));
            }

            // 写 BOM：Excel 靠它识别中文，否则乱码。
            System.IO.File.WriteAllText(dialog.FileName, builder.ToString(), new UTF8Encoding(true));
            MessageBox.Show(this,
                Core.LocalizationService.Format(
                    "L.VulnScan.Exported", _all.Count, dialog.FileName),
                Core.LocalizationService.Get("L.VulnScan.ExportDoneTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception exception)
        {
            MessageBox.Show(this, exception.Message,
                Core.LocalizationService.Get("L.VulnScan.ExportFailedTitle"),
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
            ReliabilityText = match.IsReliable
                ? Core.LocalizationService.Get("L.VulnScan.Reliability.Confirmed")
                : Core.LocalizationService.Get("L.VulnScan.Reliability.Uncertain");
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