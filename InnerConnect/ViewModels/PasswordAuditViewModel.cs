using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;

namespace InnerConnect.ViewModels;

/// <summary>
/// 口令审计页：在本机调用 hashcat 对已授权的哈希做强度评估。
///
/// ## 与「离线审计」子页的关系
///
/// 两者是同一件事的两个阶段：
/// - 本页负责**产生**结果（调 hashcat 把哈希算成口令特征）
/// - 原来那个子页只负责**导入**别人算好的结果
///
/// 现在把产生与导入合到一处，用户不用再来回切页。
///
/// ## 安全边界（界面上必须如实说明）
///
/// 1. 程序不附带 hashcat，也不自动下载二进制——需用户自行到官网获取。
///    自动下载并执行可执行文件是恶意软件的行为模式，且无法验证完整性。
/// 2. 只对用户自己提供的哈希文件工作，不主动从域控抓取任何东西。
/// 3. 结果里不保存口令明文，只留长度与字符模式。
/// 4. 只能在获得书面授权的范围内使用。
/// </summary>
public sealed class PasswordAuditViewModel : ObservableObject
{
    private readonly ObservableCollection<OfflineAuditEntry> _results = new();

    // 环境
    private string _hashcatPath = string.Empty;
    private string _environmentStatus = "正在检测 hashcat…";
    private bool _isEnvironmentReady;

    // 输入
    private string _hashFilePath = string.Empty;
    private string _wordListPath = string.Empty;
    private string _outputPath = string.Empty;

    // 运行
    private bool _isRunning;
    private string _statusMessage = "先指定 hashcat 位置与哈希文件。";
    private HashcatProgress _progress = new();
    private string _resultSummary = string.Empty;

    private HashcatSession? _session;
    private System.Windows.Threading.DispatcherTimer? _progressTimer;

    public PasswordAuditViewModel()
    {
        DetectCommand = new RelayCommand(_ => DetectHashcat());
        BrowseHashcatCommand = new RelayCommand(_ => BrowseHashcat());
        BrowseHashCommand = new RelayCommand(_ => BrowseHashFile());
        BrowseWordListCommand = new RelayCommand(_ => BrowseWordList());
        BuildHashFileCommand = new RelayCommand(_ => BuildHashFileFromAccounts());
        StartCommand = new RelayCommand(_ => _ = StartAsync(), _ => CanStart);
        StopCommand = new RelayCommand(_ => Stop(), _ => IsRunning);
        ImportManuallyCommand = new RelayCommand(_ => ImportManually());

        DetectHashcat();
    }

    // ---------- 环境 ----------

    /// <summary>hashcat 可执行文件路径。</summary>
    public string HashcatPath
    {
        get => _hashcatPath;
        set
        {
            if (Set(ref _hashcatPath, value))
            {
                OnPropertyChanged(nameof(CanStart));
                StartCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string EnvironmentStatus
    {
        get => _environmentStatus;
        private set => Set(ref _environmentStatus, value);
    }

    /// <summary>hashcat 是否已定位且能运行。</summary>
    public bool IsEnvironmentReady
    {
        get => _isEnvironmentReady;
        private set
        {
            if (Set(ref _isEnvironmentReady, value))
            {
                OnPropertyChanged(nameof(CanStart));
                OnPropertyChanged(nameof(EnvironmentHint));
                StartCommand.RaiseCanExecuteChanged();
            }
        }
    }

    /// <summary>
    /// 环境区的提示。要区分「没找到」与「找到了但跑不起来」——
    /// 后者通常是 OpenCL 缺失，提示方向完全不同。
    /// </summary>
    public string EnvironmentHint
    {
        get
        {
            if (!IsEnvironmentReady)
            {
                return "未检测到可用的 hashcat。点「自动检测」或手动指定程序位置。";
            }

            return "hashcat 已就绪。";
        }
    }

    // ---------- 输入 ----------

    public string HashFilePath
    {
        get => _hashFilePath;
        set
        {
            if (Set(ref _hashFilePath, value))
            {
                OnPropertyChanged(nameof(CanStart));
                OnPropertyChanged(nameof(HashFileHint));
                StartCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string WordListPath
    {
        get => _wordListPath;
        set
        {
            if (Set(ref _wordListPath, value))
            {
                OnPropertyChanged(nameof(CanStart));
                StartCommand.RaiseCanExecuteChanged();
            }
        }
    }

    /// <summary>哈希文件的状况说明。</summary>
    public string HashFileHint
    {
        get
        {
            if (string.IsNullOrWhiteSpace(HashFilePath))
            {
                return "每行一个哈希。可从「账号合规」里挑出账号后点「生成哈希文件」。";
            }

            if (!File.Exists(HashFilePath))
            {
                return "文件不存在：" + HashFilePath;
            }

            try
            {
                int count = File.ReadLines(HashFilePath).Count(line => !string.IsNullOrWhiteSpace(line));
                return $"共 {count} 个哈希。";
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                return "无法读取：" + exception.Message;
            }
        }
    }

    // ---------- 运行状态 ----------

    public bool IsRunning
    {
        get => _isRunning;
        private set
        {
            if (Set(ref _isRunning, value))
            {
                OnPropertyChanged(nameof(CanStart));
                OnPropertyChanged(nameof(IsIdle));
                StartCommand.RaiseCanExecuteChanged();
                StopCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsIdle => !IsRunning;

    public string StatusMessage
    {
        get => _statusMessage;
        private set => Set(ref _statusMessage, value);
    }

    public HashcatProgress Progress
    {
        get => _progress;
        private set
        {
            if (Set(ref _progress, value))
            {
                OnPropertyChanged(nameof(RecoveredText));
                OnPropertyChanged(nameof(TriedText));
                OnPropertyChanged(nameof(RecoveredPercent));
                OnPropertyChanged(nameof(TriedPercent));
                OnPropertyChanged(nameof(SpeedText));
                OnPropertyChanged(nameof(EstimatedText));
            }
        }
    }

    public string RecoveredText => $"{Progress.Recovered} / {Progress.Total}";

    public string TriedText => Progress.TriedTotal > 0
        ? $"{Progress.Tried:N0} / {Progress.TriedTotal:N0}"
        : Progress.Tried.ToString("N0");

    public double RecoveredPercent => Progress.RecoveredPercent;

    public double TriedPercent => Progress.TriedPercent;

    public string SpeedText => string.IsNullOrEmpty(Progress.SpeedText) ? "—" : Progress.SpeedText;

    public string EstimatedText => string.IsNullOrEmpty(Progress.EstimatedText) ? "—" : Progress.EstimatedText;

    // ---------- 结果 ----------

    public ObservableCollection<OfflineAuditEntry> Results => _results;

    public string ResultSummary
    {
        get => _resultSummary;
        private set => Set(ref _resultSummary, value);
    }

    public bool HasResults => _results.Count > 0;

    /// <summary>只有环境、哈希文件、字典都齐了才能开始。</summary>
    public bool CanStart =>
        !IsRunning
        && IsEnvironmentReady
        && !string.IsNullOrWhiteSpace(HashFilePath)
        && File.Exists(HashFilePath)
        && !string.IsNullOrWhiteSpace(WordListPath)
        && File.Exists(WordListPath);

    // ---------- 命令 ----------

    public RelayCommand DetectCommand { get; }

    public RelayCommand BrowseHashcatCommand { get; }

    public RelayCommand BrowseHashCommand { get; }

    public RelayCommand BrowseWordListCommand { get; }

    /// <summary>从「账号合规」已读取的账号生成哈希文件占位（不含真哈希，见实现说明）。</summary>
    public RelayCommand BuildHashFileCommand { get; }

    public RelayCommand StartCommand { get; }

    public RelayCommand StopCommand { get; }

    /// <summary>手动导入已有的结果文件（不跑 hashcat）。</summary>
    public RelayCommand ImportManuallyCommand { get; }

    // ---------- 实现 ----------

    private void DetectHashcat()
    {
        string? found = HashcatRunner.DetectExecutable();

        if (found is null)
        {
            EnvironmentStatus = "未找到 hashcat。请到 hashcat.net 下载后解压，再点「手动指定」。";
            IsEnvironmentReady = false;
            return;
        }

        HashcatPath = found;
        VerifyEnvironment();
    }

    private void VerifyEnvironment()
    {
        (bool isReady, string message) = HashcatRunner.ProbeEnvironment(HashcatPath);
        IsEnvironmentReady = isReady;
        EnvironmentStatus = message;
    }

    private void BrowseHashcat()
    {
        OpenFileDialog dialog = new()
        {
            Title = "指定 hashcat.exe 的位置",
            Filter = "hashcat (hashcat.exe)|hashcat.exe|可执行文件 (*.exe)|*.exe"
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        HashcatPath = dialog.FileName;
        VerifyEnvironment();
    }

    private void BrowseHashFile()
    {
        OpenFileDialog dialog = new()
        {
            Title = "选择哈希文件",
            Filter = "哈希文件 (*.txt)|*.txt|所有文件 (*.*)|*.*",
            CheckFileExists = true
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        HashFilePath = dialog.FileName;
        OnPropertyChanged(nameof(HashFileHint));
    }

    private void BrowseWordList()
    {
        OpenFileDialog dialog = new()
        {
            Title = "选择口令字典",
            Filter = "文本文件 (*.txt)|*.txt|所有文件 (*.*)|*.*",
            CheckFileExists = true
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        WordListPath = dialog.FileName;
    }

    /// <summary>
    /// 生成哈希文件。
    ///
    /// ## 这里只生成「待填充」的模板，不生成真哈希
    ///
    /// 程序不读取 ntds.dit，也不懂怎么从中提取 NTLM 哈希——
    /// 那需要另一个工具。这里做的事是把「账号」列出来，
    /// 让用户知道该准备哪些账号的哈希，并给出格式示例。
    ///
    /// 直接把空的哈希行写进文件会被 hashcat 当成无效行，
    /// 所以生成的模板全部用 <c>#</c> 注释掉，用户填完再取消注释。
    /// </summary>
    private void BuildHashFileFromAccounts()
    {
        IReadOnlyList<AdAccountCompliance> accounts = ReportDataStore.LastAccounts;
        if (accounts.Count == 0)
        {
            MessageBox.Show(
                "还没有读取过账号。请先在「AD 活动目录问题审计 → 账号合规」里完成一次读取。",
                "没有账号数据", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = "保存哈希文件模板",
            Filter = "文本文件 (*.txt)|*.txt",
            FileName = $"待破解哈希_{DateTime.Now:yyyyMMdd_HHmmss}.txt"
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            System.Text.StringBuilder builder = new();
            builder.AppendLine("# 哈希文件模板");
            builder.AppendLine("#");
            builder.AppendLine("# 把每个账号对应的 NTLM 哈希填在冒号后面，然后去掉行首的 #。");
            builder.AppendLine("# 哈希来自 ntds.dit，需要用其它工具提取——本程序不读取 ntds.dit。");
            builder.AppendLine("# 每行一个，只填哈希本身（32 位十六进制），不要带账号名。");
            builder.AppendLine();

            foreach (AdAccountCompliance account in accounts.Where(item => item.Enabled))
            {
                builder.AppendLine($"# {account.Account}");
                builder.AppendLine("# 在此填入哈希");
            }

            File.WriteAllText(dialog.FileName, builder.ToString(), new System.Text.UTF8Encoding(true));

            HashFilePath = dialog.FileName;
            OnPropertyChanged(nameof(HashFileHint));

            MessageBox.Show(
                $"已生成模板：{dialog.FileName}\r\n\r\n"
                + "这是**待填充**的模板，里面的哈希需要你从 ntds.dit 里提取后填入。\r\n"
                + "填完记得去掉每行开头的 #，否则会被当成注释跳过。",
                "模板已生成", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(exception.Message, "生成失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async Task StartAsync()
    {
        if (!CanStart)
        {
            StatusMessage = "请先准备 hashcat、哈希文件与字典。";
            return;
        }

        string outputPath = Path.Combine(
            ScanHistoryService.DefaultReportFolder, "password-audit",
            $"audit_{DateTime.Now:yyyyMMdd_HHmmss}.txt");
        _outputPath = outputPath;

        _results.Clear();
        ResultSummary = string.Empty;
        OnPropertyChanged(nameof(HasResults));

        HashcatRunOptions options = new()
        {
            HashFilePath = HashFilePath,
            WordListPath = WordListPath,
            OutputPath = outputPath,
            AttackMode = HashcatAttackMode.Dictionary
        };

        IsRunning = true;
        StatusMessage = "正在启动 hashcat…";
        Progress = new HashcatProgress();

        try
        {
            _session = await Task.Run(() => HashcatSession.Start(HashcatPath, options));

            // 进度靠轮询而不是事件：hashcat 的状态行是整块刷新的，
            // 逐行解析反而更麻烦，轮询统一处理更稳。
            _progressTimer = new System.Windows.Threading.DispatcherTimer
            {
                Interval = TimeSpan.FromSeconds(1)
            };
            _progressTimer.Tick += (_, _) => RefreshProgress();
            _progressTimer.Start();

            StatusMessage = "正在运行。";
        }
        catch (Exception exception)
        {
            StatusMessage = "启动失败：" + exception.Message;
            IsRunning = false;
            _session?.Dispose();
            _session = null;
        }
    }

    private void RefreshProgress()
    {
        if (_session is null)
        {
            return;
        }

        Progress = _session.GetProgress();

        if (!_session.IsRunning)
        {
            FinishRun();
        }
    }

    /// <summary>
    /// 收尾：读结果、给结论。
    ///
    /// 无论正常结束、被停止还是异常退出，都要读一遍结果——
    /// 已经算出来的部分同样有价值。
    /// </summary>
    private void FinishRun()
    {
        _progressTimer?.Stop();
        _progressTimer = null;

        HashcatSession? session = _session;
        _session = null;
        IsRunning = false;

        if (session is null)
        {
            return;
        }

        try
        {
            string output = session.GetOutput();
            (bool isFinished, string summary) = HashcatRunner.ParseFinishState(output);

            List<OfflineAuditEntry> entries = session.CollectResults();

            _results.Clear();
            foreach (OfflineAuditEntry entry in entries)
            {
                _results.Add(entry);
            }

            OnPropertyChanged(nameof(HasResults));
            RefreshResultSummary();

            StatusMessage = isFinished
                ? summary
                : "运行结束。" + (entries.Count > 0
                    ? $"已得到 {entries.Count} 条结果。"
                    : "没有结果——请检查字典是否覆盖到这些密码。");
        }
        catch (Exception exception)
        {
            StatusMessage = "读取结果失败：" + exception.Message;
        }
        finally
        {
            session.Dispose();
        }
    }

    private void RefreshResultSummary()
    {
        if (_results.Count == 0)
        {
            ResultSummary = string.Empty;
            return;
        }

        int critical = _results.Count(item => item.Strength == PasswordStrength.Critical);
        int weak = _results.Count(item => item.Strength == PasswordStrength.Weak);
        int medium = _results.Count(item => item.Strength == PasswordStrength.Medium);
        int strong = _results.Count(item => item.Strength == PasswordStrength.Strong);
        int isNotCracked = _results.Count(item => !item.IsCracked);

        ResultSummary = $"共 {_results.Count} 条：极弱 {critical}、弱 {weak}、中 {medium}、"
            + $"强 {strong}、未破解 {isNotCracked}";
    }

    private void Stop()
    {
        _session?.Stop();
        StatusMessage = "正在停止…";
    }

    private void ImportManually()
    {
        OpenFileDialog dialog = new()
        {
            Title = "导入已有的结果文件",
            Filter = "审计结果 (*.txt;*.csv;*.potfile)|*.txt;*.csv;*.potfile|所有文件 (*.*)|*.*",
            CheckFileExists = true
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            List<OfflineAuditEntry> entries = new OfflineAuditService().Parse(dialog.FileName);

            _results.Clear();
            foreach (OfflineAuditEntry entry in entries)
            {
                _results.Add(entry);
            }

            OnPropertyChanged(nameof(HasResults));
            RefreshResultSummary();

            StatusMessage = entries.Count == 0
                ? "文件里没有可识别的记录。"
                : $"已导入 {entries.Count} 条记录。";
        }
        catch (Exception exception) when (exception is IOException
                                              or UnauthorizedAccessException
                                              or InvalidOperationException)
        {
            StatusMessage = "导入失败：" + exception.Message;
        }
    }
}