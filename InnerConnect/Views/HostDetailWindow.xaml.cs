using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;

// UseWindowsForms 会引入 System.Drawing / System.Windows.Forms 的同名类型，
// 这里显式消歧，避免 Brush / Brushes / Clipboard 变成歧义引用。
using MediaBrush = System.Windows.Media.Brush;
using MediaBrushes = System.Windows.Media.Brushes;
using WpfClipboard = System.Windows.Clipboard;

namespace InnerConnect.Views;

/// <summary>
/// 主机详情窗口：双击主机行时打开，汇总展示一台主机的全部已知信息。
///
/// 与「编辑服务器」窗口的分工：
/// - 本窗口是**只读视图 + 少量动作**（复制地址 / 连接 / 唤醒 / 跳到编辑）；
/// - 编辑窗口只负责改字段。
/// 两者分开是因为用户双击通常是想"看看这是什么机器"，而不是想改它，
/// 直接弹编辑框会让人误以为必须保存。
/// </summary>
public partial class HostDetailWindow : Window
{
    private readonly HostInfo _host;
    private readonly IReadOnlyList<ServiceFingerprint> _fingerprints;

    /// <summary>用户是否在详情窗口里点了「编辑」，由调用方决定后续处理。</summary>
    public bool EditRequested { get; private set; }

    /// <summary>用户是否点了「网络唤醒」。</summary>
    public bool WakeRequested { get; private set; }

    /// <summary>用户请求发起连接时的协议（null 表示没点连接按钮）。</summary>
    public string? ConnectKind { get; private set; }

    /// <summary>用户请求的电源操作；null 表示没点电源按钮。</summary>
    public PowerAction? RequestedPowerAction { get; private set; }

    /// <summary>电源操作类型，与 ViewModel 侧保持一致。</summary>
    public enum PowerAction
    {
        On,
        Off,
        Reboot,
        Hibernate
    }

    public HostDetailWindow(HostInfo host, IReadOnlyList<ServiceFingerprint> fingerprints)
    {
        InitializeComponent();
        _host = host;
        _fingerprints = fingerprints;
        Fill();
    }

    private void Fill()
    {
        Title = $"主机详情 - {_host.DisplayName}";

        TbTitle.Text = _host.DisplayName;
        TbSubtitle.Text = BuildSubtitle();
        FillAliveBadge();

        TbIp.Text = ValueOrDash(_host.IpAddress);
        TbHostname.Text = ValueOrDash(_host.Hostname);
        TbGroup.Text = ValueOrDash(_host.GroupName);
        TbSystem.Text = ValueOrDash(_host.SystemType);

        // MAC 为空时说明是协议拿不到，把原因直接写在值里，避免被当成"程序坏了"。
        TbMac.Text = string.IsNullOrWhiteSpace(_host.MacAddress)
            ? "未获取（跨网段或本机未与该主机通信过）"
            : _host.MacDisplay;

        TbPorts.Text = BuildPortsText();
        TbExpiry.Text = _host.ExpiryDate.HasValue
            ? $"{_host.ExpiryDate.Value:yyyy-MM-dd}（{(IsExpired ? "已过期" : "有效")}）"
            : "长期有效";
        TbLastSeen.Text = _host.LastSeen.HasValue
            ? _host.LastSeen.Value.ToString("yyyy-MM-dd HH:mm:ss")
            : "未记录";

        TbNote.Text = string.IsNullOrWhiteSpace(_host.Note) ? "（无）" : _host.Note;

        BindFingerprints();
        BindActions();
    }

    private bool IsExpired => _host.ExpiryDate.HasValue && _host.ExpiryDate.Value.Date < DateTime.Today;

    private string BuildSubtitle()
    {
        List<string> parts = new();
        if (!string.IsNullOrWhiteSpace(_host.Alias))
        {
            parts.Add(_host.IpAddress);
        }

        if (_host.RdpPort != 3389)
        {
            parts.Add($"RDP 端口 {_host.RdpPort}");
        }

        if (_host.SshPort != 22)
        {
            parts.Add($"SSH 端口 {_host.SshPort}");
        }

        if (_host.DiscoveredByScan)
        {
            parts.Add("由扫描发现");
        }

        return parts.Count == 0 ? "手动录入的主机" : string.Join("  ·  ", parts);
    }

    private void FillAliveBadge()
    {
        // 三种状态用不同底色，与主界面的「状态」列语义保持一致：
        // 在线 = 绿，端口可达但 Ping 不通 = 黄（ICMP 被拦很常见），其余 = 灰。
        if (_host.IsAlive)
        {
            BdAlive.Background = (MediaBrush)FindResource("BrushSuccess");
            TbAlive.Text = "在线";
            TbAlive.Foreground = MediaBrushes.White;
            return;
        }

        if (_host.HasConnectablePort)
        {
            BdAlive.Background = (MediaBrush)FindResource("BrushWarning");
            TbAlive.Text = "端口可达";
            TbAlive.Foreground = MediaBrushes.White;
            return;
        }

        BdAlive.Background = (MediaBrush)FindResource("BrushBorderSoft");
        TbAlive.Text = "状态未知";
        TbAlive.Foreground = (MediaBrush)FindResource("BrushTextSecondary");
    }

    private string BuildPortsText()
    {
        List<string> ports = new();
        if (_host.IsPort22Open)
        {
            ports.Add("22 / SSH");
        }

        if (_host.IsPort3389Open)
        {
            ports.Add("3389 / RDP");
        }

        if (_host.IsPort23Open)
        {
            ports.Add("23 / Telnet");
        }

        if (ports.Count == 0)
        {
            return "未检测到可用的远程端口";
        }

        // 顺带说明自定义端口，避免用户以为「3389 未开放」就完全不能用。
        string baseText = string.Join("  ·  ", ports);
        return _host.RdpPort == 3389 && _host.SshPort == 22
            ? baseText
            : $"{baseText}（连接使用 RDP {_host.RdpPort} / SSH {_host.SshPort}）";
    }

    private void BindFingerprints()
    {
        if (_fingerprints.Count == 0)
        {
            // 结构化明细只存在于"本次扫描的结果对象"里，不落库。
            // 从数据库读回的主机只有拼好的摘要字符串，此时若报"未采集"就是错的——
            // 用户明明扫到过。这里退回把摘要按条目展示，并如实说明原始 banner 未保留。
            if (!string.IsNullOrWhiteSpace(_host.Fingerprint))
            {
                BindFromSummary(_host.Fingerprint);
                return;
            }

            BdNoFingerprint.Visibility = Visibility.Visible;
            IcFingerprints.Visibility = Visibility.Collapsed;
            return;
        }

        BdNoFingerprint.Visibility = Visibility.Collapsed;
        IcFingerprints.Visibility = Visibility.Visible;

        IcFingerprints.ItemsSource = _fingerprints.Select(item => new FingerprintRow
        {
            Protocol = item.Protocol,
            PortText = $"{item.Port} 端口",
            Detail = item.Detail,
            RawBanner = string.IsNullOrWhiteSpace(item.RawBanner) ? string.Empty : $"原始：{item.RawBanner}"
        }).ToList();
    }

    /// <summary>
    /// 仅有摘要文本时（主机来自数据库而非本次扫描）按分隔符拆成条目展示。
    ///
    /// 摘要由 <c>" | "</c> 拼接，每个条目形如「SSH 2.0 / OpenSSH 8.9p1 / Ubuntu」，
    /// 首段是协议名，剩余段是版本与产品。原始 banner 在这种情形下已不可得，
    /// 因此如实留空而不是用摘要冒充原始数据。
    /// </summary>
    private void BindFromSummary(string summary)
    {
        BdNoFingerprint.Visibility = Visibility.Collapsed;
        IcFingerprints.Visibility = Visibility.Visible;

        List<FingerprintRow> rows = new();

        foreach (string part in summary.Split(" | ", StringSplitOptions.RemoveEmptyEntries))
        {
            string[] segments = part.Split(" / ", StringSplitOptions.RemoveEmptyEntries);
            string protocol = segments.Length > 0 ? segments[0].Trim() : part.Trim();
            string detail = segments.Length > 1
                ? string.Join(" / ", segments.Skip(1)).Trim()
                : string.Empty;

            rows.Add(new FingerprintRow
            {
                Protocol = protocol,
                PortText = "历史记录",
                Detail = detail.Length > 0 ? detail : part.Trim(),
                RawBanner = string.Empty
            });
        }

        IcFingerprints.ItemsSource = rows;
    }

    private void BindActions()
    {
        // 开机依赖 MAC（WOL 魔术包需要网卡地址）。
        BtnPowerOn.IsEnabled = _host.CanWake;
        BtnPowerOn.ToolTip = _host.CanWake
            ? $"向 {_host.MacAddress} 发送唤醒包"
            : "该主机没有 MAC 地址，无法唤醒（跨网段扫描通常拿不到 MAC）";

        // 关机/重启/休眠走远程调用，不需要 MAC，但目标必须在运行。
        // 已明确离线的机器禁用，避免点了必然失败。
        bool canRemoteControl = _host.IsAlive || _host.HasConnectablePort;
        BtnPowerOff.IsEnabled = canRemoteControl;
        BtnReboot.IsEnabled = canRemoteControl;
        BtnHibernate.IsEnabled = canRemoteControl;

        string remoteHint = canRemoteControl
            ? "需要目标机的管理员账号"
            : "目标当前不在线，无法远程执行（可先用「一键开机」唤醒）";

        BtnPowerOff.ToolTip = remoteHint;
        BtnReboot.ToolTip = remoteHint;
        BtnHibernate.ToolTip = canRemoteControl
            ? "需要目标机已启用休眠功能，否则不会生效"
            : remoteHint;

        // 只有对应端口开放才给连接按钮：否则点开只会是一个连不上的窗口。
        BtnConnectRdp.Visibility = _host.IsPort3389Open ? Visibility.Visible : Visibility.Collapsed;
        BtnConnectSsh.Visibility = _host.IsPort22Open ? Visibility.Visible : Visibility.Collapsed;

        // SSH 按钮在没有 22 但 RDP 可用时不需要占位；两者都不可用时整排连接按钮隐藏。
        if (BtnConnectRdp.Visibility == Visibility.Collapsed
            && BtnConnectSsh.Visibility == Visibility.Collapsed)
        {
            BtnConnectRdp.Visibility = Visibility.Collapsed;
            BtnConnectSsh.Visibility = Visibility.Collapsed;
        }
    }

    private void BtnPowerOn_Click(object sender, RoutedEventArgs e)
    {
        RequestedPowerAction = PowerAction.On;
        DialogResult = true;
    }

    private void BtnPowerOff_Click(object sender, RoutedEventArgs e)
    {
        RequestedPowerAction = PowerAction.Off;
        DialogResult = true;
    }

    private void BtnReboot_Click(object sender, RoutedEventArgs e)
    {
        RequestedPowerAction = PowerAction.Reboot;
        DialogResult = true;
    }

    private void BtnHibernate_Click(object sender, RoutedEventArgs e)
    {
        RequestedPowerAction = PowerAction.Hibernate;
        DialogResult = true;
    }

    private static string ValueOrDash(string? value) =>
        string.IsNullOrWhiteSpace(value) ? "—" : value;

    private void BtnCopyIp_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            WpfClipboard.SetText(_host.IpAddress);
            BtnCopyIp.Content = "已复制";
        }
        catch (Exception exception)
        {
            // 剪贴板可能被其它进程占用（COM 异常），这时如实提示而不是静默失败。
            MessageBox.Show(this, $"复制失败：{exception.Message}", "复制地址",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnConnectRdp_Click(object sender, RoutedEventArgs e)
    {
        ConnectKind = ConnectionKinds.Rdp;
        DialogResult = true;
    }

    private void BtnConnectSsh_Click(object sender, RoutedEventArgs e)
    {
        ConnectKind = ConnectionKinds.Ssh;
        DialogResult = true;
    }

    private void BtnEdit_Click(object sender, RoutedEventArgs e)
    {
        EditRequested = true;
        DialogResult = true;
    }

    private void BtnClose_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }

    /// <summary>指纹列表的展示行（把 ServiceFingerprint 摊平成可绑定的字段）。</summary>
    private sealed class FingerprintRow
    {
        public string Protocol { get; init; } = string.Empty;

        public string PortText { get; init; } = string.Empty;

        public string Detail { get; init; } = string.Empty;

        public string RawBanner { get; init; } = string.Empty;
    }
}