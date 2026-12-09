using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Views;

namespace InnerConnect.ViewModels;

/// <summary>
/// 功能三：远程连接。包含外部工具连接与基于 ActiveX 的嵌入式 RDP 会话。
/// </summary>
public sealed class RemoteViewModel : ObservableObject
{
    private const int DefaultDesktopWidth = 1280;
    private const int DefaultDesktopHeight = 720;

    /// <summary>已断开 RDP 会话最多保留的数量。活跃会话不设上限。</summary>
    private const int MaxClosedSessions = 10;

    /// <summary>已断开 SSH 会话最多保留的数量。</summary>
    private const int MaxClosedSshSessions = 10;

    private readonly ObservableCollection<string> _kinds = new();
    private readonly ObservableCollection<HostGroup> _groups = new();
    private readonly ObservableCollection<RdpSession> _sessions = new();
    private readonly ObservableCollection<SshSession> _sshSessions = new();
    private readonly List<HostInfo> _allHosts = new();
    private ObservableCollection<HostInfo> _hosts = new();
    private string _address = string.Empty;
    private string _portText = "3389";
    private string? _selectedKind = ConnectionKinds.Rdp;
    private string _searchText = string.Empty;
    private string _statusMessage = Core.LocalizationService.Get("L.Remote.Status.Ready");
    private HostInfo? _selectedHost;
    private HostGroup? _selectedGroup;
    private RdpSession? _selectedSession;
    private int _selectedInnerTabIndex;
    private SshSession? _selectedSshSession;

    public RemoteViewModel()
    {
        ShowAllGroupCommand = new RelayCommand(_ => SelectedGroup = null);
        RefreshCommand = new RelayCommand(_ =>
        {
            RefreshGroups();
            Refresh();
        });
        ConnectCommand = new RelayCommand(_ => ConnectQuick());
        ConnectHostCommand = new RelayCommand(parameter => ConnectHost(parameter as HostInfo));
        ConnectEmbeddedCommand = new RelayCommand(_ => ConnectEmbeddedQuick());
        ConnectEmbeddedHostCommand = new RelayCommand(parameter => ConnectEmbedded(parameter as HostInfo));
        DisconnectSessionCommand = new RelayCommand(_ => DisconnectSession(), _ => SelectedSession is not null);
        CloseSessionCommand = new RelayCommand(_ => CloseSession(), _ => SelectedSession is not null);
        ConnectEmbeddedSshCommand = new RelayCommand(_ => ConnectEmbeddedSshQuick());
        ConnectEmbeddedSshHostCommand = new RelayCommand(parameter => ConnectEmbeddedSsh(parameter as HostInfo));
        DisconnectSshSessionCommand = new RelayCommand(_ => DisconnectSshSession(), _ => SelectedSshSession is not null);
        CloseSshSessionCommand = new RelayCommand(_ => CloseSshSession(), _ => SelectedSshSession is not null);
        ReconnectRdpCommand = new RelayCommand(parameter => ReconnectRdp(parameter as RdpSession));
        ReconnectSshCommand = new RelayCommand(parameter => ReconnectSsh(parameter as SshSession));
        AppEvents.HostsChanged += OnHostsChanged;
        AppEvents.SettingsChanged += OnSettingsChanged;
        AppEvents.EmbeddedRdpRequested += OnEmbeddedRdpRequested;
        AppEvents.EmbeddedSshRequested += OnEmbeddedSshRequested;
        AppEvents.DirectConnectionRequested += OnDirectConnectionRequested;

        // 会话标题、主机计数、状态栏都是现拼的，切语言要重算。
        Core.LocalizationService.LanguageChanged += OnLanguageChanged;

        RebuildKinds();
        ApplyPortForSelectedKind();
        RefreshGroups();
        Refresh();
    }

    public string Address
    {
        get => _address;
        set => Set(ref _address, value);
    }

    public string PortText
    {
        get => _portText;
        set => Set(ref _portText, value);
    }

    public ObservableCollection<string> Kinds => _kinds;

    public ObservableCollection<HostGroup> Groups => _groups;

    /// <summary>当前筛选结果的数量提示，显示在搜索栏右侧。</summary>
    public string HostCountText => Hosts.Count == _allHosts.Count
        ? Core.LocalizationService.Format("L.Remote.Count.All", Hosts.Count)
        : Core.LocalizationService.Format("L.Remote.Count.Filtered", Hosts.Count, _allHosts.Count);

    /// <summary>会话区子页：0=主机清单，1=RDP 会话，2=SSH 会话。</summary>
    public int SelectedInnerTabIndex
    {
        get => _selectedInnerTabIndex;
        set => Set(ref _selectedInnerTabIndex, value);
    }

    public HostGroup? SelectedGroup
    {
        get => _selectedGroup;
        set
        {
            if (Set(ref _selectedGroup, value))
            {
                ApplyFilter();
            }
        }
    }

    public ICommand ShowAllGroupCommand { get; }

    public string? SelectedKind
    {
        get => _selectedKind;
        set
        {
            if (Set(ref _selectedKind, value))
            {
                // 端口随协议切换，取自“设置”里配置的默认端口。
                ApplyPortForSelectedKind();
            }
        }
    }

    public string SearchText
    {
        get => _searchText;
        set
        {
            if (Set(ref _searchText, value))
            {
                ApplyFilter();
            }
        }
    }

    public ObservableCollection<HostInfo> Hosts
    {
        get => _hosts;
        private set => Set(ref _hosts, value);
    }

    public HostInfo? SelectedHost
    {
        get => _selectedHost;
        set => Set(ref _selectedHost, value);
    }

    public ObservableCollection<RdpSession> Sessions => _sessions;

    /// <summary>
    /// 活跃的 RDP 会话，全部展示，不设上限。
    ///
    /// 必须返回新的列表快照，不能直接返回 Where 的惰性查询：
    /// ListBox 绑定 IEnumerable 时只会在 PropertyChanged 时重新取一次，
    /// 而 _sessions.Add 不会触发集合变更通知，导致新建的会话不显示。
    /// </summary>
    public IReadOnlyList<RdpSession> ActiveSessions =>
        _sessions.Where(item => item.IsActive).ToList();

    /// <summary>已断开的 RDP 会话，只保留最近 MaxClosedSessions 个。</summary>
    public IReadOnlyList<RdpSession> ClosedSessions =>
        _sessions.Where(item => !item.IsActive)
            .OrderByDescending(item => item.ClosedAt ?? DateTime.MinValue)
            .Take(MaxClosedSessions)
            .ToList();

    /// <summary>活跃的 SSH 会话，全部展示。</summary>
    public IReadOnlyList<SshSession> ActiveSshSessions =>
        _sshSessions.Where(item => item.IsActive).ToList();

    /// <summary>已断开的 SSH 会话，只保留最近 MaxClosedSshSessions 个。</summary>
    public IReadOnlyList<SshSession> ClosedSshSessions =>
        _sshSessions.Where(item => !item.IsActive)
            .OrderByDescending(item => item.ClosedAt ?? DateTime.MinValue)
            .Take(MaxClosedSshSessions)
            .ToList();

    /// <summary>活跃 RDP 会话数量，用于列表标题展示。</summary>
    public string ActiveSessionHeader => Core.LocalizationService.Format("L.Remote.Header.ActiveSessions", ActiveSessions.Count);

    /// <summary>已断开 RDP 会话数量。</summary>
    public string ClosedSessionHeader => Core.LocalizationService.Format("L.Remote.Header.ClosedSessions", ClosedSessions.Count);

    public string ActiveSshSessionHeader => Core.LocalizationService.Format("L.Remote.Header.ActiveSessions", ActiveSshSessions.Count);

    public string ClosedSshSessionHeader => Core.LocalizationService.Format("L.Remote.Header.ClosedSessions", ClosedSshSessions.Count);

    public RdpSession? SelectedSession
    {
        get => _selectedSession;
        set
        {
            if (Set(ref _selectedSession, value))
            {
                DisconnectSessionCommand.RaiseCanExecuteChanged();
                CloseSessionCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public ObservableCollection<SshSession> SshSessions => _sshSessions;

    public SshSession? SelectedSshSession
    {
        get => _selectedSshSession;
        set
        {
            if (Set(ref _selectedSshSession, value))
            {
                DisconnectSshSessionCommand.RaiseCanExecuteChanged();
                CloseSshSessionCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => Set(ref _statusMessage, value);
    }

    public ICommand RefreshCommand { get; }

    public ICommand ConnectCommand { get; }

    public ICommand ConnectHostCommand { get; }

    public ICommand ConnectEmbeddedCommand { get; }

    public ICommand ConnectEmbeddedHostCommand { get; }

    public RelayCommand DisconnectSessionCommand { get; }

    public RelayCommand CloseSessionCommand { get; }

    public ICommand ConnectEmbeddedSshCommand { get; }

    public ICommand ConnectEmbeddedSshHostCommand { get; }

    public RelayCommand DisconnectSshSessionCommand { get; }

    public RelayCommand CloseSshSessionCommand { get; }

    public RelayCommand ReconnectRdpCommand { get; }

    public RelayCommand ReconnectSshCommand { get; }

    /// <summary>解除静态事件订阅。</summary>
    public void Detach()
    {
        AppEvents.HostsChanged -= OnHostsChanged;
        AppEvents.SettingsChanged -= OnSettingsChanged;
        AppEvents.EmbeddedRdpRequested -= OnEmbeddedRdpRequested;
        Core.LocalizationService.LanguageChanged -= OnLanguageChanged;
    }

    /// <summary>
    /// 语言切换后刷新现拼的文案：会话数量标题、主机计数、状态栏。
    /// </summary>
    private void OnLanguageChanged()
    {
        OnPropertyChanged(nameof(ActiveSessionHeader));
        OnPropertyChanged(nameof(ClosedSessionHeader));
        OnPropertyChanged(nameof(ActiveSshSessionHeader));
        OnPropertyChanged(nameof(ClosedSshSessionHeader));
        OnPropertyChanged(nameof(HostCountText));
        OnPropertyChanged(nameof(StatusMessage));
    }

    private void RebuildKinds()
    {
        _kinds.Clear();
        foreach (string kind in ConnectionKinds.BuiltIn)
        {
            _kinds.Add(kind);
        }

        foreach (CustomTool tool in AppServices.Settings.Tools.Where(item => item.IsEnabled))
        {
            _kinds.Add(tool.Name);
        }

        if (_selectedKind is null || !_kinds.Contains(_selectedKind))
        {
            _selectedKind = _kinds.FirstOrDefault();
        }
    }

    private void OnHostsChanged()
    {
        RefreshGroups();
        Refresh();
    }

    private void OnSettingsChanged()
    {
        RebuildKinds();
        ApplyPortForSelectedKind();
        Refresh();
    }

    /// <summary>按当前协议从“设置”中取默认端口；自定义工具沿用 RDP 默认端口。</summary>
    private static int PortForKind(string? kind)
    {
        AppSettings settings = AppServices.Settings.Current;
        return kind switch
        {
            ConnectionKinds.Ssh => settings.SshPort,
            ConnectionKinds.Telnet => settings.TelnetPort,
            _ => settings.RdpPort
        };
    }

    private void ApplyPortForSelectedKind()
    {
        PortText = PortForKind(_selectedKind).ToString(CultureInfo.InvariantCulture);
    }

    private void RefreshGroups()
    {
        _groups.Clear();

        // 与分组管理页一致：按树形前序展开，带缩进层级。
        foreach (HostGroup group in HostGroup.BuildTree(AppServices.Database.GetAllGroups()))
        {
            _groups.Add(group);
        }

        if (_selectedGroup is not null)
        {
            HostGroup? updated = _groups.FirstOrDefault(group => group.Id == _selectedGroup.Id);
            if (updated is not null)
            {
                _selectedGroup = updated;
                OnPropertyChanged(nameof(SelectedGroup));
            }
            else
            {
                _selectedGroup = null;
                OnPropertyChanged(nameof(SelectedGroup));
            }
        }
    }

    private void Refresh()
    {
        _allHosts.Clear();

        // 与分组页保持一致：只列出可远程连接的主机。
        // 扫描发现但 3389/22/23 全关的条目没有可用操作，不应出现在连接列表里。
        _allHosts.AddRange(AppServices.Database.GetAllHosts()
            .Where(host => !host.DiscoveredByScan || host.HasConnectablePort));
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        string keyword = SearchText.Trim();
        IEnumerable<HostInfo> query = _allHosts;

        if (SelectedGroup is not null)
        {
            // 与分组管理页保持一致：选中父分组时把子孙分组的主机一并列出。
            // 否则用户点「某公司」只会看到直接挂在它下面的主机（通常为 0），
            // 误以为分组里没有机器。
            HashSet<string> groupNames = CollectGroupNames(SelectedGroup);
            query = query.Where(host => groupNames.Contains(host.GroupName));
        }

        List<HostInfo> filtered = query
            .Where(host => string.IsNullOrEmpty(keyword)
                || host.IpAddress.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                || host.Alias.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                || host.Hostname.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                || host.GroupName.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                || host.MacDisplay.Contains(keyword, StringComparison.OrdinalIgnoreCase))
            .OrderBy(host => host.GroupName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(host => host.IpAddress, StringComparer.OrdinalIgnoreCase)
            .ToList();
        Hosts = new ObservableCollection<HostInfo>(filtered);
        OnPropertyChanged(nameof(HostCountText));
    }

    /// <summary>收集指定分组及其所有子孙分组的名称。</summary>
    private HashSet<string> CollectGroupNames(HostGroup root)
    {
        HashSet<string> names = new(StringComparer.OrdinalIgnoreCase) { root.Name };
        HashSet<int> visited = new();
        Queue<HostGroup> pending = new();
        pending.Enqueue(root);

        while (pending.Count > 0)
        {
            HostGroup current = pending.Dequeue();
            if (!visited.Add(current.Id))
            {
                continue;
            }

            foreach (HostGroup child in _groups.Where(group => group.ParentId == current.Id))
            {
                names.Add(child.Name);
                pending.Enqueue(child);
            }
        }

        return names;
    }

    private void ConnectQuick()
    {
        if (string.IsNullOrWhiteSpace(Address))
        {
            StatusMessage = Core.LocalizationService.Get("L.Remote.Status.NoAddress");
            MessageBox.Show(Core.LocalizationService.Get("L.Remote.Status.NoAddress"), Core.LocalizationService.Get("L.Remote.Tip.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(PortText, NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 1 or > 65535)
        {
            StatusMessage = Core.LocalizationService.Get("L.Remote.Status.InvalidPort");
            MessageBox.Show(Core.LocalizationService.Get("L.Remote.PortMustBeInt"), Core.LocalizationService.Get("L.Remote.Tip.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string kind = SelectedKind ?? ConnectionKinds.Rdp;
        try
        {
            AppServices.Remote.Connect(Address.Trim(), kind, port);
            RememberHost(Address.Trim(), port, kind);
            LogConnectionEvent(kind, Address.Trim(), port, string.Empty, Services.LocalizationConnectionAudit.ModeExternal, Services.LocalizationConnectionAudit.ResultStarted);
            StatusMessage = Core.LocalizationService.Format("L.Remote.Status.SessionCreated", kind, Address, port);
        }
        catch (Exception exception)
        {
            LogConnectionEvent(kind, Address.Trim(), port, string.Empty, Services.LocalizationConnectionAudit.ModeExternal, Services.LocalizationConnectionAudit.ResultFailed, exception.Message);
            StatusMessage = exception.Message;
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Remote.ConnectFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void LogConnectionEvent(
        string protocol, string host, int port, string userName, string mode, string result, string note = "")
    {
        try
        {
            AppServices.Database.LogConnection(
                DateTime.Now, protocol, host, port, userName, CurrentOperator(), mode, result, note);
            AppEvents.RaiseConnectionLogged();
        }
        catch (Exception exception)
        {
            System.Diagnostics.Debug.WriteLine("写入连接审计失败：" + exception.Message);
        }
    }

    /// <summary>
    /// 连接过的服务器自动加入主机库，保证下次能在「全部主机」里直接选到。
    /// 已存在的主机不会被覆盖。
    /// </summary>
    private void RememberHost(string host, int port, string protocol)
    {
        try
        {
            int rdpPort = protocol == ConnectionKinds.Rdp ? port : AppServices.Settings.Current.RdpPort;
            int sshPort = protocol == ConnectionKinds.Ssh ? port : AppServices.Settings.Current.SshPort;
            if (AppServices.Database.EnsureHostExists(host, rdpPort, sshPort))
            {
                AppEvents.RaiseHostsChanged();
            }
        }
        catch (Exception exception)
        {
            System.Diagnostics.Debug.WriteLine("记录主机失败：" + exception.Message);
        }
    }

    /// <summary>操作者：本机 Windows 账号。外部工具连接无法得知目标账号，靠它追溯是谁操作的。</summary>
    private static string CurrentOperator()
    {
        string user = Environment.UserName;
        string domain = Environment.UserDomainName;
        return string.IsNullOrEmpty(domain) ? user : $"{domain}\\{user}";
    }

    private void ConnectHost(HostInfo? host)
    {
        if (host is null)
        {
            return;
        }

        // 外部客户端要跟机器类型对上：Windows 用远程桌面，Linux 用 ssh。
        string kind = ResolveExternalKind(host, SelectedKind);
        int port = kind switch
        {
            ConnectionKinds.Ssh => host.SshPort,
            ConnectionKinds.Telnet => AppServices.Settings.Current.TelnetPort,
            _ => host.RdpPort
        };

        try
        {
            AppServices.Remote.Connect(host, kind);
            LogConnectionEvent(kind, host.IpAddress, port, string.Empty, Services.LocalizationConnectionAudit.ModeExternal, Services.LocalizationConnectionAudit.ResultStarted);
            StatusMessage = Core.LocalizationService.Format("L.Remote.Status.SessionCreatedNamed", kind, host.DisplayName);
        }
        catch (Exception exception)
        {
            LogConnectionEvent(kind, host.IpAddress, port, string.Empty, Services.LocalizationConnectionAudit.ModeExternal, Services.LocalizationConnectionAudit.ResultFailed, exception.Message);
            StatusMessage = exception.Message;
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Remote.ConnectFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    /// <summary>
    /// 主机列表某一行点「外部」时，该起哪个外部客户端。
    ///
    /// ## 为什么要看机器类型
    ///
    /// 外部客户端要跟机器类型对上：Windows 用远程桌面（mstsc），Linux 用 ssh。
    /// 之前一律用快速连接面板里选的类型（默认 RDP），于是 Linux 机器点「外部」
    /// 会起 mstsc——连不上，用户只会以为机器有问题。
    ///
    /// 系统类型认不出来时沿用用户在面板里选的类型。
    /// </summary>
    internal static string ResolveExternalKind(HostInfo host, string? fallbackKind)
    {
        if (host.IsLinuxSystem)
        {
            return ConnectionKinds.Ssh;
        }

        if (host.IsWindowsSystem)
        {
            return ConnectionKinds.Rdp;
        }

        return string.IsNullOrWhiteSpace(fallbackKind) ? ConnectionKinds.Rdp : fallbackKind;
    }

    private void ConnectEmbeddedQuick()
    {
        if (string.IsNullOrWhiteSpace(Address))
        {
            MessageBox.Show(Core.LocalizationService.Get("L.Remote.Status.NoAddress"), Core.LocalizationService.Get("L.Remote.Tip.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(PortText, NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 1 or > 65535)
        {
            MessageBox.Show(Core.LocalizationService.Get("L.Remote.PortMustBeInt"), Core.LocalizationService.Get("L.Remote.Tip.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        ConnectEmbedded(new HostInfo { IpAddress = Address.Trim(), RdpPort = port });
    }

    private void OnEmbeddedRdpRequested(HostInfo host) => ConnectEmbedded(host);

    /// <summary>
    /// 响应别处发起的内置 SSH 请求（分组页、主机详情窗口）。
    ///
    /// 走的是同一个 ConnectEmbeddedSsh：凭据窗口 + 内嵌终端，
    /// 不再另起一个外部 ssh 客户端窗口。
    /// </summary>
    private void OnEmbeddedSshRequested(HostInfo host) => ConnectEmbeddedSsh(host);

    /// <summary>
    /// 响应 MCP 等编程接口发来的直连请求：按协议直接建立内置 RDP/SSH 会话或外部连接，
    /// 并自动切换到「远程连接」主标签页，避免阻塞弹窗。
    /// </summary>
    private void OnDirectConnectionRequested(DirectConnectionRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Host))
        {
            request.Succeeded = false;
            request.Message = Core.LocalizationService.Get("L.Remote.Mcp.HostRequired");
            return;
        }

        string protocol = request.Protocol.Trim().ToUpperInvariant();
        string host = request.Host.Trim();

        try
        {
            if (protocol == "RDP" && request.Embedded)
            {
                int port = request.Port is >= 1 and <= 65535 ? request.Port : AppServices.Settings.Current.RdpPort;
                RdpSessionView view = new();
                RdpSession session = new(host, port, request.UserName, request.Domain, request.Password, view);
                TrackSession(session);
                RdpGatewaySettings gateway = request.Gateway ?? new RdpGatewaySettings { IsEnabled = false };
                session.Connect(DefaultDesktopWidth, DefaultDesktopHeight, gateway, false);
                _sessions.Add(session);
                RefreshSessionGroups();
                SelectedSession = session;
                SelectedInnerTabIndex = 1;
                AppEvents.RaiseTabRequested(TabIndexes.Remote);
                LogConnectionEvent(ConnectionKinds.Rdp, host, port, request.UserName, Services.LocalizationConnectionAudit.ModeMcpRdp, Services.LocalizationConnectionAudit.ResultCreated);
                StatusMessage = Core.LocalizationService.Format("L.Remote.Mcp.RdpCreated", session.DisplayName);
                request.Succeeded = true;
                request.Message = Core.LocalizationService.Format("L.Remote.Mcp.RdpOpened", host, port,
                string.IsNullOrEmpty(request.UserName) ? Core.LocalizationService.Get("L.Remote.Mcp.UserPending") : request.UserName);
                return;
            }

            if (protocol == "SSH" && request.Embedded)
            {
                int port = request.Port is >= 1 and <= 65535 ? request.Port : AppServices.Settings.Current.SshPort;
                if (string.IsNullOrWhiteSpace(request.UserName))
                {
                    request.Succeeded = false;
                    request.Message = Core.LocalizationService.Get("L.Remote.Mcp.SshUserRequired");
                    return;
                }

                SshSessionView view = new();
                SshSession session = new(host, port, request.UserName, request.Password, view);
                TrackSession(session);
                session.Connect(100, 30, jump: null);
                _sshSessions.Add(session);
                RefreshSessionGroups();
                SelectedSshSession = session;
                SelectedInnerTabIndex = 2;
                AppEvents.RaiseTabRequested(TabIndexes.Remote);
                LogConnectionEvent(ConnectionKinds.Ssh, host, port, request.UserName, Services.LocalizationConnectionAudit.ModeMcpSsh, Services.LocalizationConnectionAudit.ResultCreated);
                StatusMessage = Core.LocalizationService.Format("L.Remote.Mcp.SshCreated", session.DisplayName);
                request.Succeeded = true;
                request.Message = Core.LocalizationService.Format("L.Remote.Mcp.SshOpened", request.UserName, host, port);
                return;
            }

            // 外部客户端模式（支持 RDP / SSH / Telnet）
            string kind = protocol switch
            {
                "SSH" => ConnectionKinds.Ssh,
                "TELNET" => ConnectionKinds.Telnet,
                _ => ConnectionKinds.Rdp
            };
            int extPort = request.Port is >= 1 and <= 65535 ? request.Port : PortForKind(kind);
            HostInfo hostInfo = new()
            {
                IpAddress = host,
                RdpPort = kind == ConnectionKinds.Rdp ? extPort : AppServices.Settings.Current.RdpPort,
                SshPort = kind == ConnectionKinds.Ssh ? extPort : AppServices.Settings.Current.SshPort
            };
            AppServices.Remote.Connect(hostInfo, kind);
            LogConnectionEvent(kind, host, extPort, request.UserName, Services.LocalizationConnectionAudit.ModeMcpExternal, Services.LocalizationConnectionAudit.ResultStarted);
            StatusMessage = Core.LocalizationService.Format("L.Remote.Mcp.ExternalStarted", kind, host, extPort);
            request.Succeeded = true;
            request.Message = Core.LocalizationService.Format("L.Remote.Mcp.ExternalClientStarted", kind, host, extPort);
        }
        catch (Exception exception)
        {
            LogConnectionEvent(protocol, host, request.Port, request.UserName, Services.LocalizationConnectionAudit.ModeMcpConnect, Services.LocalizationConnectionAudit.ResultFailed, exception.Message);
            request.Succeeded = false;
            request.Message = Core.LocalizationService.Format("L.Remote.Mcp.ConnectFailed", protocol, exception.Message);
        }
    }

    private void ConnectEmbedded(HostInfo? host)
    {
        if (host is null)
        {
            return;
        }

        RdpCredentialWindow window = new() { Owner = Application.Current.MainWindow };

        // 默认**不走网关**：主机不绑定网关，需要走哪个网关由用户在窗口里选。
        // 密码不在这里预填（本来就不存密码），由用户在窗口里输入。

        if (window.ShowDialog() != true)
        {
            return;
        }

        try
        {
            int port = host.RdpPort is >= 1 and <= 65535 ? host.RdpPort : 3389;
            RdpSessionView view = new();
            RdpSession session = new(
                host.IpAddress,
                port,
                window.UserName,
                window.Domain,
                window.Password,
                view);
            TrackSession(session);
            session.Connect(DefaultDesktopWidth, DefaultDesktopHeight, window.Gateway, window.EnableDiagnostics);
            _sessions.Add(session);

            // _sessions.Add 不会触发属性变更通知，必须显式刷新，
            // 否则「活跃会话」列表里看不到刚建立的会话。
            RefreshSessionGroups();

            SelectedSession = session;
            SelectedInnerTabIndex = 1; // 立即切到 RDP 会话页，否则用户看不到连接结果
            LogConnectionEvent(
                ConnectionKinds.Rdp, host.IpAddress, port, window.UserName, Services.LocalizationConnectionAudit.ModeRdpBuiltIn, Services.LocalizationConnectionAudit.ResultCreated);
            StatusMessage = Core.LocalizationService.Format("L.Remote.Status.RdpCreated", session.DisplayName);
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Remote.Status.RdpCreateFailed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Remote.SessionFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void DisconnectSession()
    {
        if (SelectedSession is null)
        {
            return;
        }

        SelectedSession.View.Disconnect();
        SelectedSession.MarkDisconnected(Core.LocalizationService.Get("L.Remote.Disconnected"));
        RefreshSessionGroups();
    }

    /// <summary>双击已断开的 RDP 会话：复用原凭据重连。</summary>
    private void ReconnectRdp(RdpSession? session)
    {
        if (session is null || session.IsActive)
        {
            return;
        }

        SelectedSession = session;
        SelectedInnerTabIndex = 1;
        session.Reconnect();
        LogConnectionEvent(
            ConnectionKinds.Rdp, session.Host, session.Port, session.UserName, Services.LocalizationConnectionAudit.ModeRdpBuiltIn, Services.LocalizationConnectionAudit.ResultReconnect);
        StatusMessage = Core.LocalizationService.Format("L.Remote.Status.Reconnecting", session.DisplayName);
        RefreshSessionGroups();
    }

    /// <summary>双击已断开的 SSH 会话：复用原凭据重连。</summary>
    private void ReconnectSsh(SshSession? session)
    {
        if (session is null || session.IsActive)
        {
            return;
        }

        SelectedSshSession = session;
        SelectedInnerTabIndex = 2;
        session.Reconnect();
        LogConnectionEvent(
            ConnectionKinds.Ssh, session.Host, session.Port, session.UserName, Services.LocalizationConnectionAudit.ModeSshBuiltIn, Services.LocalizationConnectionAudit.ResultReconnect);
        StatusMessage = Core.LocalizationService.Format("L.Remote.Status.Reconnecting", session.DisplayName);
        RefreshSessionGroups();
    }

    /// <summary>会话活跃状态变化后刷新分组集合绑定。</summary>
    private void RefreshSessionGroups()
    {
        TrimClosedSessions();

        OnPropertyChanged(nameof(ActiveSessions));
        OnPropertyChanged(nameof(ClosedSessions));
        OnPropertyChanged(nameof(ActiveSshSessions));
        OnPropertyChanged(nameof(ClosedSshSessions));
        OnPropertyChanged(nameof(ActiveSessionHeader));
        OnPropertyChanged(nameof(ClosedSessionHeader));
        OnPropertyChanged(nameof(ActiveSshSessionHeader));
        OnPropertyChanged(nameof(ClosedSshSessionHeader));
    }

    /// <summary>
    /// 已断开会话超过上限时，移除最旧的并释放其控件。
    ///
    /// 只从列表移除并不会释放 ActiveX / WebView2，
    /// 累积下去会一直占着内存与系统资源，因此这里显式 Dispose。
    /// 活跃会话永不清理。
    /// </summary>
    private void TrimClosedSessions()
    {
        List<RdpSession> excessRdp = _sessions
            .Where(item => !item.IsActive)
            .OrderByDescending(item => item.ClosedAt ?? DateTime.MinValue)
            .Skip(MaxClosedSessions)
            .ToList();

        foreach (RdpSession session in excessRdp)
        {
            _sessions.Remove(session);
            session.Detach();
            session.View.DisposeControl();
        }

        List<SshSession> excessSsh = _sshSessions
            .Where(item => !item.IsActive)
            .OrderByDescending(item => item.ClosedAt ?? DateTime.MinValue)
            .Skip(MaxClosedSshSessions)
            .ToList();

        foreach (SshSession session in excessSsh)
        {
            _sshSessions.Remove(session);
            session.Detach();
            session.View.DisposeControl();
        }
    }

    /// <summary>会话状态由控件异步回调更新，这里监听以便实时把会话移到对应分组。</summary>
    private void TrackSession<T>(T session) where T : ObservableObject
    {
        session.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(RdpSession.IsActive))
            {
                RefreshSessionGroups();
            }
        };
    }    private void CloseSession()
    {
        if (SelectedSession is null)
        {
            return;
        }

        RdpSession session = SelectedSession;
        _sessions.Remove(session);
        SelectedSession = _sessions.FirstOrDefault();
        session.Detach();
        session.View.DisposeControl();
        StatusMessage = Core.LocalizationService.Format("L.Remote.Status.SessionClosed", session.DisplayName);
    }

    private void ConnectEmbeddedSshQuick()
    {
        if (string.IsNullOrWhiteSpace(Address))
        {
            MessageBox.Show(Core.LocalizationService.Get("L.Remote.Status.NoAddress"), Core.LocalizationService.Get("L.Remote.Tip.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        int port = int.TryParse(PortText, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed)
            && parsed is >= 1 and <= 65535
            ? parsed
            : 22;
        ConnectEmbeddedSsh(new HostInfo { IpAddress = Address.Trim(), SshPort = port });
    }

    private void ConnectEmbeddedSsh(HostInfo? host)
    {
        if (host is null)
        {
            return;
        }

        int defaultPort = host.SshPort is >= 1 and <= 65535
            ? host.SshPort
            : PortForKind(ConnectionKinds.Ssh);
        SshCredentialWindow window = new(defaultPort) { Owner = Application.Current.MainWindow };
        if (window.ShowDialog() != true)
        {
            return;
        }

        try
        {
            SshSessionView view = new();
            SshSession session = new(
                host.IpAddress,
                window.Port,
                window.UserName,
                window.Password,
                view);
            TrackSession(session);
            session.Connect(100, 30, window.Jump);
            _sshSessions.Add(session);

            RefreshSessionGroups();

            SelectedSshSession = session;
            SelectedInnerTabIndex = 2; // 立即切到 SSH 会话页
            LogConnectionEvent(
                ConnectionKinds.Ssh, host.IpAddress, window.Port, window.UserName, Services.LocalizationConnectionAudit.ModeSshBuiltIn, Services.LocalizationConnectionAudit.ResultCreated);
            StatusMessage = Core.LocalizationService.Format("L.Remote.Status.SshCreated", session.DisplayName);
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.Remote.Status.SshCreateFailed", exception.Message);
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Remote.SessionFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void DisconnectSshSession()
    {
        if (SelectedSshSession is null)
        {
            return;
        }

        SelectedSshSession.View.Disconnect();
        SelectedSshSession.MarkDisconnected(Core.LocalizationService.Get("L.Remote.Disconnected"));
        RefreshSessionGroups();
    }

    private void CloseSshSession()
    {
        if (SelectedSshSession is null)
        {
            return;
        }

        SshSession session = SelectedSshSession;
        _sshSessions.Remove(session);
        SelectedSshSession = _sshSessions.FirstOrDefault();
        session.Detach();
        session.View.DisposeControl();
        StatusMessage = Core.LocalizationService.Format("L.Remote.Status.SessionClosed", session.DisplayName);
    }
}
