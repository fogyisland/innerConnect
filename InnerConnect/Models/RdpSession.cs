using InnerConnect.Core;
using InnerConnect.Views;

namespace InnerConnect.Models;

/// <summary>
/// 一个内置 RDP 会话。密码只在内存中暂存，用于初始化 ActiveX 控件，不写入数据库或配置。
/// </summary>
public sealed class RdpSession : ObservableObject
{
    private string _statusText = Core.LocalizationService.Get("L.Session.Connecting");
    private bool _isActive = true;
    public RdpSession(string host, int port, string userName, string domain, string password, RdpSessionView view)
    {
        Host = host;
        Port = port;
        UserName = userName;
        Domain = domain;
        Password = password;
        View = view;
        DisplayName = $"{host}:{port}";
        view.StatusChanged += OnStatusChanged;
        view.ConnectionStateChanged += OnConnectionStateChanged;
    }

    public string Host { get; }

    public int Port { get; }

    public string UserName { get; }

    public string Domain { get; }

    public string Password { get; }

    public RdpSessionView View { get; }

    public string DisplayName { get; }

    public string StatusText
    {
        get => _statusText;
        private set => Set(ref _statusText, value);
    }

    /// <summary>true 表示连接中/已登录，false 表示已断开或失败，用于分组展示。</summary>
    public bool IsActive
    {
        get => _isActive;
        private set
        {
            if (Set(ref _isActive, value))
            {
                OnPropertyChanged(nameof(GroupTitle));
                OnPropertyChanged(nameof(StatusBadge));
            }
        }
    }

    public string GroupTitle => Core.LocalizationService.Get(
        IsActive ? "L.Session.GroupActive" : "L.Session.GroupDisconnected");

    public string StatusBadge => Core.LocalizationService.Get(
        IsActive ? "L.Session.BadgeActive" : "L.Session.BadgeDisconnected");

    /// <summary>
    /// 会话变为非活跃的时间。用于「已断开会话」按时间排序、只保留最近若干条。
    /// 活跃时为 null。
    /// </summary>
    public DateTime? ClosedAt { get; private set; }

    public void Connect(
        int width, int height, Models.RdpGatewaySettings? gateway = null, bool diagnostics = false)
    {
        View.Connect(Host, Port, UserName, Domain, Password, width, height, gateway, diagnostics);
    }

    /// <summary>双击已断开会话时重连，复用原凭据。</summary>
    public void Reconnect()
    {
        StatusText = Core.LocalizationService.Get("L.Session.Reconnecting");
        IsActive = true;
        View.Reconnect();
    }

    /// <summary>用户主动断开时立即标记为非活跃。</summary>
    public void MarkDisconnected(string status)
    {
        StatusText = status;
        if (IsActive)
        {
            ClosedAt = DateTime.Now;
        }

        IsActive = false;
    }

    private void OnStatusChanged(string message) => StatusText = message;

    /// <summary>
    /// 会话活跃状态由控件显式上报，不再靠匹配中文关键字。
    /// 之前靠 "断开"/"失败" 之类的字符串判断，一旦调整文案就会失效。
    /// </summary>
    private void OnConnectionStateChanged(bool isActive)
    {
        if (!isActive && IsActive)
        {
            // 首次转为断开时记录时间，重连后再断开会更新时间，保证排序符合直觉。
            ClosedAt = DateTime.Now;
        }
        else if (isActive)
        {
            ClosedAt = null;
        }

        IsActive = isActive;
    }

    /// <summary>释放事件订阅，避免关闭会话后视图仍引用已移除的会话对象。</summary>
    public void Detach()
    {
        View.StatusChanged -= OnStatusChanged;
        View.ConnectionStateChanged -= OnConnectionStateChanged;
    }
}