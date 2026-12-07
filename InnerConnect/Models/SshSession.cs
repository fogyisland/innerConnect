using InnerConnect.Core;
using InnerConnect.Services;
using InnerConnect.Views;

namespace InnerConnect.Models;

/// <summary>
/// 一个内置 SSH 会话。密码只用于建立连接，不持久化。
/// </summary>
public sealed class SshSession : ObservableObject
{
    private string _statusText = Core.LocalizationService.Get("L.Session.Connecting");
    private bool _isActive = true;

    public SshSession(string host, int port, string userName, string password, SshSessionView view)
    {
        Host = host;
        Port = port;
        UserName = userName;
        Password = password;
        View = view;
        DisplayName = $"{userName}@{host}:{port}";
        view.StatusChanged += OnStatusChanged;
        view.ConnectionStateChanged += OnConnectionStateChanged;
    }

    public string Host { get; }

    public int Port { get; }

    public string UserName { get; }

    public string Password { get; }

    public SshSessionView View { get; }

    public string DisplayName { get; }

    public string StatusText
    {
        get => _statusText;
        private set => Set(ref _statusText, value);
    }

    /// <summary>true 表示连接中/已连接，false 表示已断开或失败，用于分组展示。</summary>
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

    /// <summary>会话变为非活跃的时间。用于“已断开会话”排序与只保留最近若干条。</summary>
    public DateTime? ClosedAt { get; private set; }

    public void Connect(int columns, int rows, SshJumpSettings? jump = null) =>
        View.Connect(Host, Port, UserName, Password, columns, rows, jump);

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

    /// <summary>会话活跃状态由控件显式上报，避免依赖状态文案匹配。</summary>
    private void OnConnectionStateChanged(bool isActive)
    {
        if (!isActive && IsActive)
        {
            ClosedAt = DateTime.Now;
        }
        else if (isActive)
        {
            ClosedAt = null;
        }

        IsActive = isActive;
    }

    /// <summary>释放事件订阅。</summary>
    public void Detach()
    {
        View.StatusChanged -= OnStatusChanged;
        View.ConnectionStateChanged -= OnConnectionStateChanged;
    }
}