using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Net.Http;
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
    /// <summary>hashcat 官方下载页地址（由用户在浏览器自行下载，程序不自动下载二进制）。</summary>
    public const string HashcatDownloadUrl = "https://hashcat.net/hashcat/";

    private readonly ObservableCollection<OfflineAuditEntry> _results = new();

    // 环境
    private string _hashcatPath = string.Empty;
    private string _environmentStatus = Core.LocalizationService.Get("L.PasswordAudit.Status.Detecting");
    private bool _isEnvironmentReady;

    // 输入
    private string _hashFilePath = string.Empty;
    private string _wordListPath = string.Empty;
    private string _outputPath = string.Empty;

    // 运行
    private bool _isRunning;
    private string _statusMessage = Core.LocalizationService.Get("L.PasswordAudit.Status.Initial");
    private HashcatProgress _progress = new();
    private string _resultSummary = string.Empty;

    private HashcatSession? _session;
    private System.Windows.Threading.DispatcherTimer? _progressTimer;

    // 字典
    private readonly ObservableCollection<PasswordDictionaryFile> _localDictionaries = new();
    private bool _isDownloading;
    private string _downloadStatus = string.Empty;
    private double _downloadPercent;

    /// <summary>可下载的字典清单（静态，不需要每次刷新）。</summary>
    public IReadOnlyList<PasswordDictionaryOption> AvailableDictionaries =>
        PasswordDictionaryService.Available;

    /// <summary>本地已有的字典。</summary>
    public ObservableCollection<PasswordDictionaryFile> LocalDictionaries => _localDictionaries;

    /// <summary>当前字典目录。</summary>
    public string DictionaryFolder =>
        PasswordDictionaryService.ResolveFolder(AppServices.Settings.Current.DictionaryFolder);

    public bool IsDownloading
    {
        get => _isDownloading;
        private set
        {
            if (Set(ref _isDownloading, value))
            {
                OnPropertyChanged(nameof(IsIdle));
                DownloadDictionaryCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string DownloadStatus
    {
        get => _downloadStatus;
        private set => Set(ref _downloadStatus, value);
    }

    public double DownloadPercent
    {
        get => _downloadPercent;
        private set => Set(ref _downloadPercent, value);
    }

    public bool HasLocalDictionaries => _localDictionaries.Count > 0;

    public RelayCommand OpenHashcatDownloadCommand { get; }

    public RelayCommand DownloadDictionaryCommand { get; }

    public RelayCommand RefreshLocalDictionariesCommand { get; }

    public RelayCommand OpenDictionaryFolderCommand { get; }

    public RelayCommand BrowseDictionaryFolderCommand { get; }

    public RelayCommand UseLocalDictionaryCommand { get; }

    /// <summary>从磁盘删除一份本地字典。</summary>
    public RelayCommand DeleteLocalDictionaryCommand { get; }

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
        GenerateReportCommand = new RelayCommand(
            _ => GenerateReport(),
            _ => HasResults);

        OpenHashcatDownloadCommand = new RelayCommand(_ => OpenHashcatDownload());
        DownloadDictionaryCommand = new RelayCommand(
            parameter => _ = DownloadDictionaryAsync(parameter as PasswordDictionaryOption),
            _ => !IsDownloading);
        RefreshLocalDictionariesCommand = new RelayCommand(_ => RefreshLocalDictionaries());
        OpenDictionaryFolderCommand = new RelayCommand(_ => OpenDictionaryFolder());
        BrowseDictionaryFolderCommand = new RelayCommand(_ => BrowseDictionaryFolder());
        UseLocalDictionaryCommand = new RelayCommand(
            parameter => UseLocalDictionary(parameter as PasswordDictionaryFile),
            parameter => parameter is PasswordDictionaryFile);
        DeleteLocalDictionaryCommand = new RelayCommand(
            parameter => DeleteLocalDictionary(parameter as PasswordDictionaryFile),
            parameter => parameter is PasswordDictionaryFile && !IsDownloading);

        // 记住上次指定的 hashcat 路径。
        if (AppServices.Settings.Current.HashcatPath.Length > 0)
        {
            HashcatPath = AppServices.Settings.Current.HashcatPath;
            VerifyEnvironment();
        }
        else
        {
            DetectHashcat();
        }

        RefreshLocalDictionaries();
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
                return Core.LocalizationService.Get("L.PasswordAudit.Env.NotFound");
            }

            return Core.LocalizationService.Get("L.PasswordAudit.Env.Ready");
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
                return Core.LocalizationService.Get("L.PasswordAudit.HashHint.Empty");
            }

            if (!File.Exists(HashFilePath))
            {
                return Core.LocalizationService.Format(
                    "L.PasswordAudit.HashHint.NotFound", HashFilePath);
            }

            try
            {
                int count = File.ReadLines(HashFilePath).Count(line => !string.IsNullOrWhiteSpace(line));
                return Core.LocalizationService.Format("L.PasswordAudit.HashHint.Count", count);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                return Core.LocalizationService.Format(
                    "L.PasswordAudit.HashHint.Unreadable", exception.Message);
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

    /// <summary>用本次审计结果生成标准弱口令评估报告（PDF）。</summary>
    public RelayCommand GenerateReportCommand { get; }

    // ---------- 实现 ----------

    private void DetectHashcat()
    {
        string? found = HashcatRunner.DetectExecutable();

        if (found is null)
        {
            EnvironmentStatus = Core.LocalizationService.Format(
                "L.PasswordAudit.Detect.NotFound", HashcatDownloadUrl);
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
            Title = Core.LocalizationService.Get("L.PasswordAudit.Dialog.SpecifyHashcat"),
            Filter = Core.LocalizationService.Get("L.PasswordAudit.Dialog.HashcatFilter")
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        HashcatPath = dialog.FileName;
        VerifyEnvironment();

        // 记住这个路径，下次打开不用再找。
        AppServices.Settings.Current.HashcatPath = HashcatPath;
        AppServices.Settings.Save();
    }

    /// <summary>
    /// 打开 hashcat 官方下载页。
    ///
    /// 派生子进程、下载并执行可执行文件是恶意软件的典型行为，
    /// 也无法验证下载包的完整性，所以这一步交给用户自己在浏览器里完成。
    /// 字典是纯文本数据，可以直接下载，见 <see cref="DownloadDictionaryAsync"/>。
    /// </summary>
    private void OpenHashcatDownload()
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = HashcatDownloadUrl,
                UseShellExecute = true
            });

            StatusMessage = Core.LocalizationService.Format(
                "L.PasswordAudit.Status.OpenedOfficialSite", HashcatDownloadUrl);
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format(
                "L.PasswordAudit.Status.CannotOpenBrowser", exception.Message);
        }
    }

    // ---------- 字典 ----------

    /// <summary>重新扫描本地字典目录。</summary>
    public void RefreshLocalDictionaries()
    {
        _localDictionaries.Clear();

        foreach (PasswordDictionaryFile file in PasswordDictionaryService.ListLocal(DictionaryFolder))
        {
            _localDictionaries.Add(file);
        }

        OnPropertyChanged(nameof(HasLocalDictionaries));
        OnPropertyChanged(nameof(DictionaryFolder));
        UseLocalDictionaryCommand.RaiseCanExecuteChanged();
    }

    /// <summary>
    /// 下载一份字典。
    ///
    /// 下载期间禁用按钮，避免连点造成多个并发下载写同一个文件。
    /// </summary>
    private async Task DownloadDictionaryAsync(PasswordDictionaryOption? option)
    {
        if (option is null || IsDownloading)
        {
            return;
        }

        IsDownloading = true;
        DownloadPercent = 0;
        DownloadStatus = Core.LocalizationService.Format(
            "L.PasswordAudit.Download.Started", option.Name);

        Progress<(long Received, long Total)> progress = new(pair =>
        {
            if (pair.Total <= 0)
            {
                DownloadPercent = 0;
                return;
            }

            DownloadPercent = pair.Received * 100.0 / pair.Total;
            DownloadStatus = Core.LocalizationService.Format(
                "L.PasswordAudit.Download.Progress",
                option.Name, pair.Received / 1024, pair.Total / 1024);
        });

        try
        {
            PasswordDictionaryService service = new();

            string path = await service.DownloadAsync(
                option, DictionaryFolder, progress, CancellationToken.None);

            RefreshLocalDictionaries();

            DownloadPercent = 100;
            DownloadStatus = Core.LocalizationService.Format(
                "L.PasswordAudit.Download.Done", Path.GetFileName(path));

            // 下载完直接选中它，省掉再去列表里点一次。
            WordListPath = path;
        }
        catch (Exception exception) when (exception is HttpRequestException
                                              or TaskCanceledException
                                              or InvalidOperationException
                                              or IOException
                                              or UnauthorizedAccessException)
        {
            DownloadStatus = Core.LocalizationService.Format(
                "L.PasswordAudit.Download.Failed", exception.Message);
            DownloadPercent = 0;
        }
        finally
        {
            IsDownloading = false;
        }
    }

    /// <summary>把本地字典设为当前使用的字典。</summary>
    private void UseLocalDictionary(PasswordDictionaryFile? file)
    {
        if (file is null)
        {
            return;
        }

        WordListPath = file.FilePath;
        StatusMessage = Core.LocalizationService.Format(
            "L.PasswordAudit.Status.DictionaryChosen", file.FileName);
    }

    /// <summary>
    /// 删除一份本地字典。
    ///
    /// 必须确认：字典文件删了就没了，特别是用户自己辛苦攒的那份。
    /// 同时清掉旁挂的行数缓存，否则下次看到一个孤立的 .linecount 文件。
    /// </summary>
    private void DeleteLocalDictionary(PasswordDictionaryFile? file)
    {
        if (file is null)
        {
            return;
        }

        MessageBoxResult choice = MessageBox.Show(
            string.Join(
                "\r\n\r\n",
                Core.LocalizationService.Get("L.PasswordAudit.Delete.Confirm"),
                Core.LocalizationService.Format(
                    "L.PasswordAudit.Delete.ConfirmDetail",
                    file.FileName, file.SizeText, file.LineCountText),
                file.FilePath,
                Core.LocalizationService.Get("L.PasswordAudit.Delete.ConfirmWarning")),
            Core.LocalizationService.Get("L.PasswordAudit.Delete.Title"),
            MessageBoxButton.OKCancel, MessageBoxImage.Warning);

        if (choice != MessageBoxResult.OK)
        {
            return;
        }

        try
        {
            PasswordDictionaryService.TryDelete(file.FilePath);
            PasswordDictionaryService.TryDelete(file.FilePath + ".linecount");

            // 当前选用的就是被删的这份时，把输入框清空，
            // 否则下次运行会指向一个不存在的文件。
            if (string.Equals(WordListPath, file.FilePath, StringComparison.OrdinalIgnoreCase))
            {
                WordListPath = string.Empty;
            }

            RefreshLocalDictionaries();
            StatusMessage = Core.LocalizationService.Format(
                "L.PasswordAudit.Status.Deleted", file.FileName);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            StatusMessage = Core.LocalizationService.Format(
                "L.PasswordAudit.Status.DeleteFailed", exception.Message);
        }
    }

    private void OpenDictionaryFolder()
    {
        try
        {
            string folder = DictionaryFolder;
            Directory.CreateDirectory(folder);

            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = folder,
                UseShellExecute = true
            });
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format(
                "L.PasswordAudit.Status.CannotOpenFolder", exception.Message);
        }
    }

    private void BrowseDictionaryFolder()
    {
        // 用文件夹选择对话框（WPF 没有内置的，走 WinForms 那个）。
        using System.Windows.Forms.FolderBrowserDialog dialog = new()
        {
            Description = Core.LocalizationService.Get(
                "L.PasswordAudit.Dialog.ChooseDictionaryFolder"),
            ShowNewFolderButton = true,
            SelectedPath = Directory.Exists(DictionaryFolder) ? DictionaryFolder : DefaultDictionaryBase()
        };

        if (dialog.ShowDialog() != System.Windows.Forms.DialogResult.OK)
        {
            return;
        }

        AppServices.Settings.Current.DictionaryFolder = dialog.SelectedPath;
        AppServices.Settings.Save();

        RefreshLocalDictionaries();
        StatusMessage = Core.LocalizationService.Format(
            "L.PasswordAudit.Status.DictionaryFolderChanged", dialog.SelectedPath);
    }

    private static string DefaultDictionaryBase() => PasswordDictionaryService.DefaultFolder;

    private void BrowseHashFile()
    {
        OpenFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.PasswordAudit.Dialog.ChooseHashFile"),
            Filter = Core.LocalizationService.Get("L.PasswordAudit.Dialog.HashFileFilter"),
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
            Title = Core.LocalizationService.Get("L.PasswordAudit.Dialog.ChooseWordList"),
            Filter = Core.LocalizationService.Get("L.PasswordAudit.Dialog.WordListFilter"),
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
                Core.LocalizationService.Get("L.PasswordAudit.Template.NoAccounts"),
                Core.LocalizationService.Get("L.PasswordAudit.Template.NoAccountsTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.PasswordAudit.Template.SaveTitle"),
            Filter = Core.LocalizationService.Get("L.PasswordAudit.Template.SaveFilter"),
            FileName = Core.LocalizationService.Format(
                "L.PasswordAudit.Template.FileName",
                DateTime.Now.ToString("yyyyMMdd_HHmmss", System.Globalization.CultureInfo.InvariantCulture))
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            System.Text.StringBuilder builder = new();
            builder.AppendLine(Core.LocalizationService.Get("L.PasswordAudit.Template.Header1"));
            builder.AppendLine("#");
            builder.AppendLine(Core.LocalizationService.Get("L.PasswordAudit.Template.Header2"));
            builder.AppendLine(Core.LocalizationService.Get("L.PasswordAudit.Template.Header3"));
            builder.AppendLine(Core.LocalizationService.Get("L.PasswordAudit.Template.Header4"));
            builder.AppendLine();

            string fillHere = Core.LocalizationService.Get("L.PasswordAudit.Template.FillHere");
            foreach (AdAccountCompliance account in accounts.Where(item => item.Enabled))
            {
                builder.AppendLine($"# {account.Account}");
                builder.AppendLine(fillHere);
            }

            File.WriteAllText(dialog.FileName, builder.ToString(), new System.Text.UTF8Encoding(true));

            HashFilePath = dialog.FileName;
            OnPropertyChanged(nameof(HashFileHint));

            MessageBox.Show(
                string.Join(
                    "\r\n\r\n",
                    Core.LocalizationService.Format(
                        "L.PasswordAudit.Template.Done", dialog.FileName),
                    Core.LocalizationService.Get("L.PasswordAudit.Template.DoneBody"),
                    Core.LocalizationService.Get("L.PasswordAudit.Template.DoneBody2")),
                Core.LocalizationService.Get("L.PasswordAudit.Template.DoneTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(
                exception.Message,
                Core.LocalizationService.Get("L.PasswordAudit.Template.FailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async Task StartAsync()
    {
        // 状态栏显示「正在执行…」：口令审计可能跑很久。
        using Core.AppEvents.BusyScope _busy = Core.AppEvents.EnterBusy();
        if (!CanStart)
        {
            StatusMessage = Core.LocalizationService.Get("L.PasswordAudit.Status.NeedPrepare");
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
        StatusMessage = Core.LocalizationService.Get("L.PasswordAudit.Status.Starting");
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

            StatusMessage = Core.LocalizationService.Get("L.PasswordAudit.Status.Running");
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format(
                "L.PasswordAudit.Status.StartFailed", exception.Message);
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

            if (entries.Count > 0)
            {
                ReportDataStore.LastOfflineAuditEntries = entries;
                ReportDataStore.LastOfflineAuditAt = DateTime.Now;
                new ReportSnapshotStore().SavePasswordAudit(
                    entries, Core.LocalizationService.Get("L.PasswordAudit.SnapshotLabel"));
            }

            OnPropertyChanged(nameof(HasResults));
            RefreshResultSummary();

            StatusMessage = isFinished
                ? summary
                : Core.LocalizationService.Get("L.PasswordAudit.Status.RunEnded")
                  + (entries.Count > 0
                      ? Core.LocalizationService.Format(
                          "L.PasswordAudit.Status.FinishedWithResults", entries.Count)
                      : Core.LocalizationService.Get("L.PasswordAudit.Status.FinishedNoResults"));
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format(
                "L.PasswordAudit.Status.ReadResultsFailed", exception.Message);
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

        ResultSummary = Core.LocalizationService.Format(
            "L.PasswordAudit.Summary",
            _results.Count, critical, weak, medium, strong, isNotCracked);
    }

    private void Stop()
    {
        _session?.Stop();
        StatusMessage = Core.LocalizationService.Get("L.PasswordAudit.Status.Stopping");
    }

    private void ImportManually()
    {
        OpenFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.PasswordAudit.Dialog.ImportTitle"),
            Filter = Core.LocalizationService.Get("L.PasswordAudit.Dialog.ImportFilter"),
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

            if (entries.Count > 0)
            {
                ReportDataStore.LastOfflineAuditEntries = entries;
                ReportDataStore.LastOfflineAuditAt = DateTime.Now;
                new ReportSnapshotStore().SavePasswordAudit(
                    entries, Core.LocalizationService.Get("L.PasswordAudit.SnapshotLabel"));
            }

            OnPropertyChanged(nameof(HasResults));
            RefreshResultSummary();

            StatusMessage = entries.Count == 0
                ? Core.LocalizationService.Get("L.PasswordAudit.Status.ImportEmpty")
                : Core.LocalizationService.Format("L.PasswordAudit.Status.Imported", entries.Count);
        }
        catch (Exception exception) when (exception is IOException
                                              or UnauthorizedAccessException
                                              or InvalidOperationException)
        {
            StatusMessage = Core.LocalizationService.Format(
                "L.PasswordAudit.Status.ImportFailed", exception.Message);
        }
    }

    /// <summary>
    /// 用本次审计结果生成标准弱口令评估报告（PDF）。
    ///
    /// ## 为什么单独出一个入口
    ///
    /// 「安全报告」页生成的是**综合**报告（域审计 + 账号合规 + 安全检测 + 口令）。
    /// 而口令审计做完后，公司管理员往往只想要一份**聚焦密码强度**的材料：
    /// 分布统计、极弱账号清单、整改建议。
    ///
    /// 所以这里只勾选口令相关章节，生成的是一份可直接交给管理员的专项报告，
    /// 不含其它模块的噪声。
    ///
    /// ## 报告不含明文
    ///
    /// 只写账号、强度、长度、字符模式。口令原文与完整哈希从不进入报告。
    /// </summary>
    private void GenerateReport()
    {
        if (_results.Count == 0)
        {
            StatusMessage = Core.LocalizationService.Get("L.PasswordAudit.Status.NoResultsForReport");
            return;
        }

        SaveFileDialog dialog = new()
        {
            Title = Core.LocalizationService.Get("L.PasswordAudit.Dialog.ReportTitle"),
            Filter = Core.LocalizationService.Get("L.PasswordAudit.Dialog.ReportFilter"),
            FileName = Core.LocalizationService.Format(
                "L.PasswordAudit.Dialog.ReportFileName",
                DateTime.Now.ToString("yyyyMMdd_HHmmss", System.Globalization.CultureInfo.InvariantCulture))
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            StatusMessage = Core.LocalizationService.Get("L.PasswordAudit.Status.GeneratingReport");

            // 把本次结果写入报告数据源，确保报告用的是「这一批」而不是上次遗留的。
            ReportDataStore.LastOfflineAuditEntries = _results.ToList();
            ReportDataStore.LastOfflineAuditAt = DateTime.Now;

            ReportInputData input = ReportInputData.FromMemoryStore();

            // 只保留口令章节：这是一份专项报告，不是综合报告。
            ReportOptions options = new()
            {
                IncludeAdAudit = false,
                IncludePolicyGap = false,
                IncludeAccountCompliance = false,
                IncludePasswordAudit = true,
                IncludeSecurity = false
            };

            PdfReportService service = new();
            ReportSummary summary = service.BuildFromData(dialog.FileName, options, input);

            StatusMessage = Core.LocalizationService.Format(
                "L.PasswordAudit.Status.ReportDone",
                dialog.FileName, _results.Count, summary.ModuleCount);

            // 顺手归档到报告历史，方便以后回看。
            try
            {
                new ScanHistoryService().ArchiveManualReport(dialog.FileName);
            }
            catch (Exception archiveException)
            {
                // 归档是次要动作，失败不该影响「报告已生成」这个事实。
                System.Diagnostics.Debug.WriteLine("报告归档失败：" + archiveException.Message);
            }
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format(
                "L.PasswordAudit.Status.ReportFailed", exception.Message);
        }
    }
}