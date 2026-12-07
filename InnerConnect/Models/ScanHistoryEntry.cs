using System;
using InnerConnect.Core;

namespace InnerConnect.Models;

/// <summary>
/// 一次安全扫描的历史记录（只存摘要）。
///
/// ## 为什么只存摘要
///
/// 完整发现明细体积巨大：一台 Windows Server 2019 就能命中 3000 条漏洞，
/// 几十次扫描就能让数据库膨胀到几百 MB。而这些明细本身会随时间失效
/// （补丁打上、主机下线），留着反而误导。
///
/// 因此只保留「什么时候、扫了什么、各级别多少条」——
/// 足以回答「上周高危有几个」这类问题，也不需要长期维护旧数据。
///
/// ## 不存任何凭据
///
/// 记录里只有计数与库版本信息，**不含目标账号、密码、命令输出**。
/// </summary>
public sealed class ScanHistoryEntry : ObservableObject
{
    private int _id;
    private DateTime _scannedAt = DateTime.Now;
    private string _scanType = string.Empty;
    private string _targetSummary = string.Empty;
    private int _targetCount;
    private int _criticalCount;
    private int _highCount;
    private int _mediumCount;
    private int _lowCount;
    private int _infoCount;
    private int _uncertainCount;
    private string _vulnDatabaseInfo = string.Empty;
    private string _reportPath = string.Empty;

    public int Id
    {
        get => _id;
        set => Set(ref _id, value);
    }

    public DateTime ScannedAt
    {
        get => _scannedAt;
        set
        {
            if (Set(ref _scannedAt, value))
            {
                OnPropertyChanged(nameof(ScannedAtText));
            }
        }
    }

    /// <summary>扫描类型：安全检测 / 漏洞扫描 / AD 体检 / 账号合规。</summary>
    public string ScanType
    {
        get => _scanType;
        set => Set(ref _scanType, value);
    }

    /// <summary>目标摘要，如「192.168.1.1 等 12 个目标」。</summary>
    public string TargetSummary
    {
        get => _targetSummary;
        set => Set(ref _targetSummary, value);
    }

    public int TargetCount
    {
        get => _targetCount;
        set => Set(ref _targetCount, value);
    }

    public int CriticalCount
    {
        get => _criticalCount;
        set
        {
            if (Set(ref _criticalCount, value))
            {
                OnPropertyChanged(nameof(TotalCount));
                OnPropertyChanged(nameof(SeveritySummary));
            }
        }
    }

    public int HighCount
    {
        get => _highCount;
        set
        {
            if (Set(ref _highCount, value))
            {
                OnPropertyChanged(nameof(TotalCount));
                OnPropertyChanged(nameof(SeveritySummary));
            }
        }
    }

    public int MediumCount
    {
        get => _mediumCount;
        set
        {
            if (Set(ref _mediumCount, value))
            {
                OnPropertyChanged(nameof(TotalCount));
                OnPropertyChanged(nameof(SeveritySummary));
            }
        }
    }

    public int LowCount
    {
        get => _lowCount;
        set
        {
            if (Set(ref _lowCount, value))
            {
                OnPropertyChanged(nameof(TotalCount));
                OnPropertyChanged(nameof(SeveritySummary));
            }
        }
    }

    public int InfoCount
    {
        get => _infoCount;
        set
        {
            if (Set(ref _infoCount, value))
            {
                OnPropertyChanged(nameof(TotalCount));
                OnPropertyChanged(nameof(SeveritySummary));
            }
        }
    }

    /// <summary>标注「需人工确认」的条目数（仅漏洞扫描有意义）。</summary>
    public int UncertainCount
    {
        get => _uncertainCount;
        set => Set(ref _uncertainCount, value);
    }

    /// <summary>当时的漏洞库规模信息，用于说明「没命中」的可信度。</summary>
    public string VulnDatabaseInfo
    {
        get => _vulnDatabaseInfo;
        set => Set(ref _vulnDatabaseInfo, value);
    }

    /// <summary>生成的 PDF 路径（为空表示当时没生成报告）。</summary>
    public string ReportPath
    {
        get => _reportPath;
        set
        {
            if (Set(ref _reportPath, value))
            {
                OnPropertyChanged(nameof(HasReport));
                OnPropertyChanged(nameof(ReportStateText));
            }
        }
    }

    public int TotalCount => CriticalCount + HighCount + MediumCount + LowCount + InfoCount;

    /// <summary>
    /// 漏洞库是否为空。
    ///
    /// 界面的 DataTrigger 按这个判断，不按 <see cref="VulnDatabaseInfo"/> 的文本：
    /// 那是显示文案，随语言变化——用它匹配的话，
    /// 切到英文后「库为空」的警示色就没了。
    ///
    /// ## 为什么比较的是中文哨兵值
    ///
    /// <c>VulnDatabaseInfo</c> 会落库。库里既存着升级前的中文行，
    /// 也会存进之后用当前语言写的新行——拿「当前语言的文案」去比
    /// 任何一边的行都会漏判。
    ///
    /// 所以约定：库为空时**写稳定的哨兵值 <see cref="VulnDatabaseEmptySentinel"/>**
    /// （不随语言变化），显示时才映射成当前语言的文案（<see cref="VulnDatabaseInfoText"/>）。
    /// 这与「模块名」「审计分类」是同一套做法。
    /// </summary>
    public bool IsVulnDatabaseEmpty =>
        string.Equals(VulnDatabaseInfo, VulnDatabaseEmptySentinel, StringComparison.Ordinal);

    /// <summary>库为空时写进 <see cref="VulnDatabaseInfo"/> 的稳定哨兵值。</summary>
    public const string VulnDatabaseEmptySentinel = "漏洞库为空";

    /// <summary>
    /// 漏洞库信息的显示文本。
    ///
    /// 哨兵值映射成当前语言；其余内容（非空时的条目数与同步时间）是
    /// 写入时按当时语言生成的，原样显示。
    /// </summary>
    public string VulnDatabaseInfoText => IsVulnDatabaseEmpty
        ? Core.LocalizationService.Get("L.Security.Vuln.DbEmpty")
        : VulnDatabaseInfo;

    public string ScannedAtText => ScannedAt.ToString("yyyy-MM-dd HH:mm:ss");

    public bool HasReport => !string.IsNullOrWhiteSpace(ReportPath);

    public string ReportStateText => Core.LocalizationService.Get(
        HasReport ? "L.History.ReportGenerated" : "L.History.ReportNotGenerated");

    /// <summary>一句话汇总各级别数量。只列非零项，避免一行全是 0。</summary>
    public string SeveritySummary
    {
        get
        {
            System.Collections.Generic.List<string> parts = new();

            if (CriticalCount > 0)
            {
                parts.Add(Core.LocalizationService.Format(
                    "L.History.Severity.Critical", CriticalCount));
            }

            if (HighCount > 0)
            {
                parts.Add(Core.LocalizationService.Format(
                    "L.History.Severity.High", HighCount));
            }

            if (MediumCount > 0)
            {
                parts.Add(Core.LocalizationService.Format(
                    "L.History.Severity.Medium", MediumCount));
            }

            if (LowCount > 0)
            {
                parts.Add(Core.LocalizationService.Format(
                    "L.History.Severity.Low", LowCount));
            }

            if (InfoCount > 0)
            {
                parts.Add(Core.LocalizationService.Format(
                    "L.History.Severity.Info", InfoCount));
            }

            return parts.Count == 0
                ? Core.LocalizationService.Get("L.History.NoFindings")
                : string.Join(" · ", parts);
        }
    }
}