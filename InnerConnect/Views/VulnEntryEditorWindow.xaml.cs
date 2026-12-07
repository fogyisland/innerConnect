using System;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Windows;
using InnerConnect.Models;

namespace InnerConnect.Views;

/// <summary>
/// 手动添加漏洞条目的对话框。
///
/// 校验在确定时统一做，而不是边输入边拦：
/// 边输入边报错会打断输入节奏，用户习惯先填完再改。
/// </summary>
public partial class VulnEntryEditorWindow : Window
{
    /// <summary>CVE 编号格式：CVE-年份-序号。年份 4 位，序号至少 4 位。</summary>
    private static readonly Regex CveIdPattern = new(
        @"^CVE-\d{4}-\d{4,}$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public VulnEntryEditorWindow()
    {
        InitializeComponent();

        // 下拉显示本地化文本，取值按 SelectedIndex 映射回稳定标识——
        // 直接绑英文常量会让中文界面露出 "Critical" 这类标识符，
        // 直接绑显示文本又会让「存进库的级别」随语言变化。
        CmbSeverity.ItemsSource = VulnSeverity.All
            .Select(VulnSeverity.ToDisplay)
            .ToArray();
        CmbSeverity.SelectedIndex = Array.IndexOf(VulnSeverity.All, VulnSeverity.High);
    }

    public VulnEntry? Result { get; private set; }

    private void BtnOk_Click(object sender, RoutedEventArgs e)
    {
        string cveId = TxtCveId.Text.Trim().ToUpperInvariant();

        if (!CveIdPattern.IsMatch(cveId))
        {
            MessageBox.Show(this,
                Core.LocalizationService.Get("L.VulnEntry.BadCveId"),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            TxtCveId.Focus();
            return;
        }

        // 评分可留空（未评分），填了就必须是 0~10。
        double score = 0;
        string scoreText = TxtScore.Text.Trim();
        if (scoreText.Length > 0)
        {
            if (!double.TryParse(scoreText, NumberStyles.Float, CultureInfo.InvariantCulture, out score)
                || score is < 0 or > 10)
            {
                MessageBox.Show(this,
                    Core.LocalizationService.Get("L.VulnEntry.BadCvss"),
                    Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                    MessageBoxButton.OK, MessageBoxImage.Warning);
                TxtScore.Focus();
                return;
            }
        }

        string product = TxtProduct.Text.Trim();
        if (product.Length == 0)
        {
            MessageBox.Show(this,
                Core.LocalizationService.Get("L.VulnEntry.NeedProduct"),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            TxtProduct.Focus();
            return;
        }

        string versionStart = TxtVersionStart.Text.Trim();
        string versionEnd = TxtVersionEnd.Text.Trim();

        if (versionStart.Length > 0 && versionEnd.Length > 0
            && CompareVersionText(versionStart, versionEnd) > 0)
        {
            MessageBox.Show(this,
                Core.LocalizationService.Format("L.VulnEntry.BadRange", versionStart, versionEnd),
                Core.LocalizationService.Get("L.Common.InvalidInputTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            TxtVersionStart.Focus();
            return;
        }

        // 级别由用户选择；填了评分但没改级别时按评分自动换算，保持一致。
        int severityIndex = CmbSeverity.SelectedIndex;
        string severity = severityIndex >= 0 && severityIndex < VulnSeverity.All.Length
            ? VulnSeverity.All[severityIndex]
            : VulnSeverity.Unknown;

        if (scoreText.Length > 0 && severity == VulnSeverity.Unknown)
        {
            severity = VulnSeverity.FromCvss(score);
        }

        Result = new VulnEntry
        {
            CveId = cveId,
            Severity = severity,
            CvssScore = score,
            Description = TxtDescription.Text.Trim(),
            Vendor = TxtVendor.Text.Trim().ToLowerInvariant(),
            Product = product.ToLowerInvariant(),
            VersionStart = versionStart,
            VersionEnd = versionEnd,
            StartInclusive = CmbStartOp.SelectedIndex == 0,
            EndInclusive = CmbEndOp.SelectedIndex == 1,
            PublishedAt = null,
            Source = VulnEntry.SourceManual,
            CreatedAt = DateTime.Now
        };

        DialogResult = true;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }

    /// <summary>
    /// 粗略比较两个版本串的大小（仅用于校验"下界不大于上界"）。
    ///
    /// 按点分段、逐段按数值比较，数值相同则按文本比较。
    /// 这不是完整的语义化版本比较（不处理 pre-release 之类），
    /// 只用于拦住明显填反的情况。
    /// </summary>
    private static int CompareVersionText(string left, string right)
    {
        string[] leftParts = left.Split('.', '-', '_');
        string[] rightParts = right.Split('.', '-', '_');

        int length = Math.Max(leftParts.Length, rightParts.Length);

        for (int index = 0; index < length; index++)
        {
            string leftPart = index < leftParts.Length ? leftParts[index] : "0";
            string rightPart = index < rightParts.Length ? rightParts[index] : "0";

            bool leftNumeric = int.TryParse(leftPart, NumberStyles.Integer,
                CultureInfo.InvariantCulture, out int leftValue);
            bool rightNumeric = int.TryParse(rightPart, NumberStyles.Integer,
                CultureInfo.InvariantCulture, out int rightValue);

            if (leftNumeric && rightNumeric)
            {
                if (leftValue != rightValue)
                {
                    return leftValue.CompareTo(rightValue);
                }

                continue;
            }

            int textCompare = string.CompareOrdinal(leftPart, rightPart);
            if (textCompare != 0)
            {
                return textCompare;
            }
        }

        return 0;
    }
}