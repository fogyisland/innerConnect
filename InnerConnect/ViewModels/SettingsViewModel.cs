using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Views;

namespace InnerConnect.ViewModels;

/// <summary>
/// 设置页 ViewModel：工具路径/地址、默认端口、扫描参数、自定义工具。
/// </summary>
public sealed class SettingsViewModel : ObservableObject
{
    private readonly ObservableCollection<CustomTool> _tools = new();
    private CustomTool? _selectedTool;

    public SettingsViewModel()
    {
        Editing = AppServices.Settings.Current.Clone();
        foreach (CustomTool tool in AppServices.Settings.Tools)
        {
            _tools.Add(tool.Clone());
        }

        AddToolCommand = new RelayCommand(_ => AddTool());
        RemoveToolCommand = new RelayCommand(_ => RemoveTool(), _ => SelectedTool is not null);
        SaveCommand = new RelayCommand(_ => Save());
        CancelCommand = new RelayCommand(_ => CloseRequested?.Invoke(false));
        SetLockCommand = new RelayCommand(_ => SetLock());
        DisableLockCommand = new RelayCommand(_ => DisableLock(), _ => LockEnabled);
        GenerateMcpKeyCommand = new RelayCommand(_ => GenerateMcpKey());
        ClearMcpKeyCommand = new RelayCommand(_ => McpAuthKey = string.Empty);
        CopyMcpConfigCommand = new RelayCommand(_ => CopyMcpConfig());
        LockEnabled = AppServices.AppLock.IsEnabled;
        _mcpAuthKey = AppServices.McpServer.LoadAuthKey();

        // 语言选项：显示名固定不翻译（「中文（简体）」/「English」），
        // 否则中文用户看到被翻译成「Chinese」的选项会找不到自己要的那个。
        Languages = Core.AppLanguageNames.All;
        _selectedLanguage = Languages.FirstOrDefault(
            item => item.Language == Core.LocalizationService.Current)
            ?? Languages[0];
    }

    /// <summary>可选的语言。</summary>
    public IReadOnlyList<Core.LanguageOption> Languages { get; }

    private Core.LanguageOption _selectedLanguage = null!;

    /// <summary>
    /// 当前选中的语言。切换立即生效并写入设置。
    ///
    /// 立刻生效而不是等「保存设置」：语言是最容易试错的一项，
    /// 用户切过去发现不合适要能马上切回来。延迟生效会让这个探索变得难受。
    ///
    /// ## 切换前必须提示
    ///
    /// 切换后**不是所有东西都会自动刷新**：已打开的窗口要关掉重开，
    /// 已生成的结果要重新执行，已落库的记录保持写入时的语言。
    /// 不提示的话，用户会以为「切了没生效」——主窗口标题就曾因此被当成缺陷上报。
    /// 所以先弹确认，取消时把选中项改回原值（直接写字段，避免再次进入本 setter）。
    /// </summary>
    public Core.LanguageOption SelectedLanguage
    {
        get => _selectedLanguage;
        set
        {
            if (value is null || ReferenceEquals(value, _selectedLanguage))
            {
                return;
            }

            if (value.Language == Core.LocalizationService.Current)
            {
                Set(ref _selectedLanguage, value);
                return;
            }

            // 提示用**切换前**的语言：用户此刻读的是当前界面。
            MessageBoxResult result = MessageBox.Show(
                Core.LocalizationService.Get("L.Settings.Language.ConfirmBody"),
                Core.LocalizationService.Get("L.Settings.Language.ConfirmTitle"),
                MessageBoxButton.OKCancel,
                MessageBoxImage.Information,
                MessageBoxResult.OK);

            if (result != MessageBoxResult.OK)
            {
                // 回滚到原选中项：写字段 + 通知界面，不走 setter（否则会再弹一次）。
                OnPropertyChanged(nameof(SelectedLanguage));
                return;
            }

            Set(ref _selectedLanguage, value);
            Core.LocalizationService.SetLanguage(value.Language);
        }
    }

    private string _mcpAuthKey = string.Empty;
    private string _mcpCopyHint = string.Empty;

    public bool McpEnabled
    {
        get => Editing.McpEnabled;
        set
        {
            if (Editing.McpEnabled == value) return;
            Editing.McpEnabled = value;
            OnPropertyChanged(nameof(McpEnabled));
            OnPropertyChanged(nameof(McpStatusText));
        }
    }

    public string McpHost
    {
        get => Editing.McpHost;
        set
        {
            string normalized = value?.Trim() ?? "127.0.0.1";
            if (Editing.McpHost == normalized) return;
            Editing.McpHost = normalized;
            OnPropertyChanged(nameof(McpHost));
            OnPropertyChanged(nameof(McpConfigExample));
            OnPropertyChanged(nameof(McpUsageExample));
        }
    }

    public int McpPort
    {
        get => Editing.McpPort;
        set
        {
            if (Editing.McpPort == value) return;
            Editing.McpPort = value;
            OnPropertyChanged(nameof(McpPort));
            OnPropertyChanged(nameof(McpConfigExample));
            OnPropertyChanged(nameof(McpUsageExample));
        }
    }

    public bool McpAllowRemoteControl
    {
        get => Editing.McpAllowRemoteControl;
        set
        {
            if (Editing.McpAllowRemoteControl == value) return;
            Editing.McpAllowRemoteControl = value;
            OnPropertyChanged(nameof(McpAllowRemoteControl));
            OnPropertyChanged(nameof(McpStatusText));
        }
    }

    /// <summary>可选 MCP Bearer 访问密钥（通过 DPAPI 单独加密存库，不写入明文设置 JSON）。</summary>
    public string McpAuthKey
    {
        get => _mcpAuthKey;
        set
        {
            if (Set(ref _mcpAuthKey, value ?? string.Empty))
            {
                OnPropertyChanged(nameof(McpConfigExample));
            }
        }
    }

    public string McpCopyHint
    {
        get => _mcpCopyHint;
        private set => Set(ref _mcpCopyHint, value);
    }

    public string McpStatusText
    {
        get
        {
            if (AppServices.McpServer.IsRunning)
            {
                int count = new Services.McpToolDispatcher().ListTools(AppServices.Settings.Current.McpAllowRemoteControl).Count;
                return Core.LocalizationService.Format(
                    "L.Settings.McpStatus.Running", AppServices.McpServer.EndpointUrl, count);
            }

            if (!string.IsNullOrEmpty(AppServices.McpServer.LastError))
            {
                return Core.LocalizationService.Format(
                    "L.Settings.McpStatus.Failed", AppServices.McpServer.LastError);
            }

            return McpEnabled
                ? Core.LocalizationService.Get("L.Settings.McpStatus.EnabledPending")
                : Core.LocalizationService.Get("L.Settings.McpStatus.Disabled");
        }
    }

    public string McpConfigExample =>
        Services.McpServerService.BuildClientConfigExample(McpHost, McpPort, McpAuthKey);

    public string McpUsageExample =>
        Services.McpServerService.BuildUsagePromptExample(McpHost, McpPort);

    public ICommand GenerateMcpKeyCommand { get; }

    public ICommand ClearMcpKeyCommand { get; }

    public ICommand CopyMcpConfigCommand { get; }

    private void GenerateMcpKey()
    {
        McpAuthKey = Services.McpServerService.GenerateRandomAuthKey();
        McpCopyHint = Core.LocalizationService.Get("L.Settings.McpHint.KeyGenerated");
    }

    private void CopyMcpConfig()
    {
        try
        {
            System.Windows.Clipboard.SetText(McpConfigExample);
            McpCopyHint = Core.LocalizationService.Get("L.Settings.McpHint.ConfigCopied");
        }
        catch (Exception exception)
        {
            McpCopyHint = Core.LocalizationService.Format(
                "L.Settings.McpHint.CopyFailed", exception.Message);
        }
    }

    private bool _lockEnabled;

    /// <summary>当前是否已启用程序锁。</summary>
    public bool LockEnabled
    {
        get => _lockEnabled;
        private set
        {
            if (Set(ref _lockEnabled, value))
            {
                OnPropertyChanged(nameof(LockStatusText));

                // 「关闭程序锁」只在已启用时才有意义，未启用时灰掉而不是点了没反应。
                DisableLockCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string LockStatusText => LockEnabled
        ? Core.LocalizationService.Get("L.Settings.LockStatus.Enabled")
        : Core.LocalizationService.Get("L.Settings.LockStatus.Disabled");

    public RelayCommand SetLockCommand { get; }

    public RelayCommand DisableLockCommand { get; }

    /// <summary>
    /// 数据占用（含漏洞库），例如「数据占用：251.2 MB」。
    ///
    /// 漏洞库一次同步就是几十 MB、几十万条，不显示出来用户只会被
    /// 文件夹体积吓一跳，不知道该去哪里清理。
    /// </summary>
    public string DatabaseUsageText =>
        Core.LocalizationService.Format("L.Settings.DataUsage.Value", FormatBytes(AppServices.Database.GetDatabaseSizeBytes()));

    /// <summary>数据文件的位置（程序目录下的 data\）。</summary>
    public string DatabasePathText =>
        Core.LocalizationService.Format("L.Settings.DataUsage.Path", AppServices.Database.DatabasePath);

    /// <summary>把字节数写成人看得懂的体积。</summary>
    private static string FormatBytes(long bytes)
    {
        if (bytes <= 0)
        {
            return "0 KB";
        }

        string[] units = { "KB", "MB", "GB", "TB" };
        double value = bytes;
        int unit = -1;

        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024;
            unit++;
        }

        return unit < 0
            ? $"{bytes:N0} B"
            : $"{value:0.#} {units[unit]}";
    }

    private void SetLock()
    {
        bool alreadyEnabled = AppServices.AppLock.IsEnabled;

        // 已启用时改密码必须先验证旧密码，否则任何人碰到这台机器都能把锁换成自己的。
        LockPasswordWindow dialog = new(requireCurrent: alreadyEnabled)
        {
            Owner = Application.Current.MainWindow
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        if (AppServices.AppLock.SetPassword(dialog.Password, dialog.CurrentPassword, out string error))
        {
            LockEnabled = true;

            MessageBox.Show(
                Core.LocalizationService.Get(alreadyEnabled
                    ? "L.Settings.Lock.Changed"
                    : "L.Settings.Lock.Set"),
                Core.LocalizationService.Get("L.Settings.Lock.SuccessTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        else
        {
            MessageBox.Show(
                error,
                Core.LocalizationService.Get("L.Settings.Lock.FailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void DisableLock()
    {
        if (!AppServices.AppLock.IsEnabled)
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.Settings.Lock.NotEnabled"),
                Core.LocalizationService.Get("L.Settings.Lock.NotEnabledTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        LockPasswordWindow dialog = new(confirmMode: true) { Owner = Application.Current.MainWindow };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        if (AppServices.AppLock.Disable(dialog.Password, out string error))
        {
            LockEnabled = false;
            MessageBox.Show(
                Core.LocalizationService.Get("L.Settings.Lock.Disabled"),
                Core.LocalizationService.Get("L.Settings.Lock.DisabledTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        else
        {
            MessageBox.Show(
                error,
                Core.LocalizationService.Get("L.Settings.Lock.DisableFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    public AppSettings Editing { get; }

    /// <summary>网关使用方式的可选项（下拉框绑定）。</summary>
    public IReadOnlyList<string> GatewayModes => RdpGatewayModeText.All;

    /// <summary>
    /// 当前选中的网关模式。
    ///
    /// 用字符串中转而不是直接绑枚举：ComboBox 直接绑枚举会显示英文名，
    /// 而界面需要中文，转换器又比这层薄包装更绕。
    /// </summary>
    public string SelectedGatewayMode
    {
        get => RdpGatewayModeText.Format(Editing.RdpGatewayMode);
        set
        {
            if (value is null)
            {
                return;
            }

            RdpGatewayMode mode = RdpGatewayModeText.Parse(value);
            if (Editing.RdpGatewayMode == mode)
            {
                return;
            }

            Editing.RdpGatewayMode = mode;
            OnPropertyChanged(nameof(SelectedGatewayMode));
            OnPropertyChanged(nameof(IsGatewayEnabled));
            OnPropertyChanged(nameof(IsGatewayCredentialIndependent));
        }
    }

    /// <summary>
    /// 网关是否与目标机共用凭据。
    ///
    /// 包装 <see cref="AppSettings.RdpGatewayUseSameCredential"/> 的原因：
    /// 勾选变化要联动「网关账号 / 网关域」的可用性，
    /// 直接绑 Editing 上的字段收不到 ViewModel 的通知。
    /// </summary>
    public bool GatewayUseSameCredential
    {
        get => Editing.RdpGatewayUseSameCredential;
        set
        {
            if (Editing.RdpGatewayUseSameCredential == value)
            {
                return;
            }

            Editing.RdpGatewayUseSameCredential = value;
            OnPropertyChanged(nameof(GatewayUseSameCredential));
            OnPropertyChanged(nameof(IsGatewayCredentialIndependent));
        }
    }

    /// <summary>是否启用了网关（选中「无」时网关字段全部禁用）。</summary>
    public bool IsGatewayEnabled => Editing.RdpGatewayMode != RdpGatewayMode.None;

    /// <summary>网关凭据是否独立于目标机（共用时不需要填网关账号）。</summary>
    public bool IsGatewayCredentialIndependent =>
        IsGatewayEnabled && !Editing.RdpGatewayUseSameCredential;

    public ObservableCollection<CustomTool> Tools => _tools;

    public CustomTool? SelectedTool
    {
        get => _selectedTool;
        set
        {
            if (Set(ref _selectedTool, value))
            {
                RemoveToolCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public ICommand AddToolCommand { get; }

    public RelayCommand RemoveToolCommand { get; }

    public ICommand SaveCommand { get; }

    public ICommand CancelCommand { get; }

    /// <summary>参数为是否保存成功。</summary>
    public event Action<bool>? CloseRequested;

    private void AddTool()
    {
        CustomTool tool = new()
        {
            Name = Core.LocalizationService.Format(
                "L.Settings.CustomTools.DefaultName", _tools.Count + 1),
            Command = string.Empty,
            Arguments = "{host}:{port}"
        };
        _tools.Add(tool);
        SelectedTool = tool;
    }

    private void RemoveTool()
    {
        if (SelectedTool is null)
        {
            return;
        }

        CustomTool tool = SelectedTool;
        _tools.Remove(tool);
        SelectedTool = _tools.FirstOrDefault();
    }

    private void Save()
    {
        List<string> names = _tools.Select(item => item.Name.Trim()).Where(name => name.Length > 0).ToList();
        if (names.Count != names.Distinct(StringComparer.OrdinalIgnoreCase).Count())
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.Settings.Save.DuplicateToolName"),
                Core.LocalizationService.Get("L.Settings.Save.InvalidTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        foreach (CustomTool tool in _tools)
        {
            if (string.IsNullOrWhiteSpace(tool.Name) || string.IsNullOrWhiteSpace(tool.Command))
            {
                MessageBox.Show(
                    Core.LocalizationService.Get("L.Settings.Save.MissingToolFields"),
                    Core.LocalizationService.Get("L.Settings.Save.InvalidTitle"),
                    MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
        }

        // 选了网关却没填地址时必须拦下：否则连接时会静默回退直连，
        // 用户以为走了网关、实际没有，安全边界被绕过。
        if (Editing.RdpGatewayMode != RdpGatewayMode.None
            && string.IsNullOrWhiteSpace(Editing.RdpGatewayHostname))
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.Settings.Save.GatewayHostnameEmpty"),
                Core.LocalizationService.Get("L.Settings.Save.InvalidTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        try
        {
            AppServices.Settings.Apply(Editing, _tools);
            AppServices.McpServer.SaveAuthKey(McpAuthKey);
            bool mcpOk = AppServices.McpServer.ApplySettings(AppServices.Settings.Current, out string mcpError);
            OnPropertyChanged(nameof(McpStatusText));
            AppEvents.RaiseSettingsChanged();

            if (!mcpOk)
            {
                MessageBox.Show(
                    Core.LocalizationService.Format("L.Settings.Save.McpStartFailed", mcpError),
                    Core.LocalizationService.Get("L.Settings.Save.McpStartFailedTitle"),
                    MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            CloseRequested?.Invoke(true);
        }
        catch (Exception exception)
        {
            MessageBox.Show(
                exception.Message,
                Core.LocalizationService.Get("L.Settings.Save.FailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    /// <summary>把设置里的网关配置转换成连接时使用的对象。</summary>
    public static RdpGatewaySettings ToGatewaySettings(AppSettings settings)
    {
        return new RdpGatewaySettings
        {
            IsEnabled = settings.RdpGatewayMode != RdpGatewayMode.None,
            Hostname = settings.RdpGatewayHostname ?? string.Empty,
            UseSameCredentialAsHost = settings.RdpGatewayUseSameCredential,
            UserName = settings.RdpGatewayUserName ?? string.Empty,
            Domain = settings.RdpGatewayDomain ?? string.Empty,

            // 「按服务器设置自动判断」与「始终使用」在实际写入控件时不同。
            UseDetectMode = settings.RdpGatewayMode == RdpGatewayMode.Detect,

            // 密码不落盘，这里必然为空，由连接窗口补填。
            Password = string.Empty
        };
    }
}
