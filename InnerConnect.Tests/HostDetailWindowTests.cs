using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using InnerConnect.Models;
using InnerConnect.Services;
using InnerConnect.Views;
using Xunit;

// 测试工程启用了 UseWindowsForms，Button 等类型名冲突，这里显式消歧。
using Button = System.Windows.Controls.Button;
using ItemsControl = System.Windows.Controls.ItemsControl;
using TextBlock = System.Windows.Controls.TextBlock;

namespace InnerConnect.Tests;

/// <summary>
/// 主机详情窗口的数据填充。
///
/// 这个窗口是"双击后看到的信息"，填错或漏填不会被 XAML 编译期发现，
/// 表现是用户双击后仍然"信息不足"——正是本次要解决的问题。
/// 因此逐项断言控件里确实有值，而不是只验证窗口能打开。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class HostDetailWindowTests
{
    /// <summary>
    /// 窗口里所有可断言的值。
    ///
    /// WPF 控件有线程亲和性，窗口必须在 STA 线程创建、也在同一线程读取，
    /// 因此这里在 STA 线程内一次性取完，测试线程只对这份快照做断言。
    /// </summary>
    private sealed class Snapshot
    {
        public string Title { get; init; } = string.Empty;
        public string Subtitle { get; init; } = string.Empty;
        public string AliveBadge { get; init; } = string.Empty;
        public string Ip { get; init; } = string.Empty;
        public string Hostname { get; init; } = string.Empty;
        public string Group { get; init; } = string.Empty;
        public string System { get; init; } = string.Empty;
        public string Mac { get; init; } = string.Empty;
        public string Ports { get; init; } = string.Empty;
        public string Expiry { get; init; } = string.Empty;
        public string LastSeen { get; init; } = string.Empty;
        public string Note { get; init; } = string.Empty;

        public Visibility NoFingerprintVisibility { get; init; }
        public Visibility FingerprintListVisibility { get; init; }
        public List<(string Protocol, string PortText, string Detail, string RawBanner)> FingerprintRows { get; init; } = new();

        public bool WakeEnabled { get; init; }
        public string WakeToolTip { get; init; } = string.Empty;
        public Visibility RdpButtonVisibility { get; init; }
        public Visibility SshButtonVisibility { get; init; }
    }

    private static Snapshot Read(HostInfo host, IReadOnlyList<ServiceFingerprint> fingerprints)
    {
        Snapshot? snapshot = null;

        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            HostDetailWindow window = new(host, fingerprints);
            window.UpdateLayout();

            snapshot = new Snapshot
            {
                Title = Text(window, "TbTitle"),
                Subtitle = Text(window, "TbSubtitle"),
                AliveBadge = Text(window, "TbAlive"),
                Ip = Text(window, "TbIp"),
                Hostname = Text(window, "TbHostname"),
                Group = Text(window, "TbGroup"),
                System = Text(window, "TbSystem"),
                Mac = Text(window, "TbMac"),
                Ports = Text(window, "TbPorts"),
                Expiry = Text(window, "TbExpiry"),
                LastSeen = Text(window, "TbLastSeen"),
                Note = Text(window, "TbNote"),

                NoFingerprintVisibility = Element(window, "BdNoFingerprint").Visibility,
                FingerprintListVisibility = Element(window, "IcFingerprints").Visibility,
                FingerprintRows = ReadRows(window),

                WakeEnabled = ButtonOf(window, "BtnPowerOn").IsEnabled,
                WakeToolTip = ButtonOf(window, "BtnPowerOn").ToolTip?.ToString() ?? string.Empty,
                RdpButtonVisibility = ButtonOf(window, "BtnConnectRdp").Visibility,
                SshButtonVisibility = ButtonOf(window, "BtnConnectSsh").Visibility
            };

            window.Close();
        });

        Assert.Null(error);
        Assert.NotNull(snapshot);
        return snapshot!;
    }

    private static string Text(HostDetailWindow window, string name) =>
        ((TextBlock)Element(window, name)).Text;

    private static FrameworkElement Element(HostDetailWindow window, string name)
    {
        FrameworkElement? element = window.FindName(name) as FrameworkElement;
        Assert.NotNull(element);
        return element!;
    }

    private static Button ButtonOf(HostDetailWindow window, string name) =>
        (Button)Element(window, name);

    private static List<(string Protocol, string PortText, string Detail, string RawBanner)> ReadRows(
        HostDetailWindow window)
    {
        List<(string, string, string, string)> rows = new();

        object? source = ((ItemsControl)Element(window, "IcFingerprints")).ItemsSource;
        if (source is null)
        {
            return rows;
        }

        foreach (object item in (System.Collections.IEnumerable)source)
        {
            System.Type type = item.GetType();
            rows.Add((
                (string)type.GetProperty("Protocol")!.GetValue(item)!,
                (string)type.GetProperty("PortText")!.GetValue(item)!,
                (string)type.GetProperty("Detail")!.GetValue(item)!,
                (string)type.GetProperty("RawBanner")!.GetValue(item)!));
        }

        return rows;
    }

    private static HostInfo SampleHost() => new()
    {
        Id = 1,
        IpAddress = "192.168.31.1",
        Hostname = "XiaoQiang.local",
        Alias = "主路由",
        GroupName = "网络设备",
        SystemType = SystemTypes.NetworkDevice,
        Note = "机房 A 柜",
        IsAlive = true,
        IsPort22Open = true,
        IsPort23Open = true,
        DiscoveredByScan = true,
        MacAddress = "A4-A9-30-81-3F-A1",
        MacVendor = "Shenzhen RF-Link",
        Fingerprint = "SSH 2.0 / dropbear / 嵌入式（Dropbear） | Telnet（明文协议）",
        RdpPort = 3389,
        SshPort = 22,
        LastSeen = new DateTime(2026, 12, 5, 10, 30, 0)
    };

    private static IReadOnlyList<ServiceFingerprint> SampleFingerprints() => new[]
    {
        new ServiceFingerprint
        {
            Port = 22,
            Protocol = "SSH",
            SystemType = SystemTypes.NetworkDevice,
            Product = "dropbear 2020.81",
            Version = "2.0",
            Detail = "SSH 2.0 / dropbear / 嵌入式（Dropbear）",
            RawBanner = "SSH-2.0-dropbear_2020.81"
        },
        new ServiceFingerprint
        {
            Port = 23,
            Protocol = "Telnet",
            SystemType = SystemTypes.NetworkDevice,
            Product = "Telnet 服务",
            Detail = "Telnet（明文协议）",
            RawBanner = "IAC 协商 12 字节"
        }
    };

    // ===== 基本信息 =====

    [Fact]
    public void 基本信息_逐项填入窗口()
    {
        Snapshot s = Read(SampleHost(), SampleFingerprints());

        Assert.Equal("192.168.31.1", s.Ip);
        Assert.Equal("XiaoQiang.local", s.Hostname);
        Assert.Equal("网络设备", s.Group);
        Assert.Equal("网络设备", s.System);
        Assert.Contains("A4-A9-30-81-3F-A1", s.Mac);
        Assert.Contains("Shenzhen RF-Link", s.Mac);
        Assert.Equal("机房 A 柜", s.Note);
    }

    [Fact]
    public void 标题用别名且副标题给出IP地址()
    {
        Snapshot s = Read(SampleHost(), SampleFingerprints());

        // 有别名时标题显示别名，地址放到副标题里，避免"只有别名不知道是哪台"。
        Assert.Equal("主路由", s.Title);
        Assert.Contains("192.168.31.1", s.Subtitle);
        Assert.Contains("扫描发现", s.Subtitle);
    }

    [Fact]
    public void 无别名时标题退化为IP地址()
    {
        HostInfo host = SampleHost();
        host.Alias = string.Empty;

        Snapshot s = Read(host, SampleFingerprints());

        Assert.Equal("192.168.31.1", s.Title);
    }

    [Fact]
    public void 开放端口列全部可连接端口()
    {
        Snapshot s = Read(SampleHost(), SampleFingerprints());

        Assert.Contains("22 / SSH", s.Ports);
        Assert.Contains("23 / Telnet", s.Ports);
        Assert.DoesNotContain("3389", s.Ports);
    }

    [Fact]
    public void 无开放端口时如实说明而非留空()
    {
        HostInfo host = SampleHost();
        host.IsPort22Open = false;
        host.IsPort23Open = false;
        host.IsPort3389Open = false;

        Snapshot s = Read(host, Array.Empty<ServiceFingerprint>());

        Assert.Contains("未检测到", s.Ports);
    }

    [Fact]
    public void 自定义端口时在端口行里提示()
    {
        HostInfo host = SampleHost();
        host.RdpPort = 13389;

        Snapshot s = Read(host, SampleFingerprints());

        // 只写"3389 未开放"会让人以为完全不能用，实际连接用的是自定义端口。
        Assert.Contains("13389", s.Ports);
    }

    [Fact]
    public void MAC缺失时说明原因而不是显示空白()
    {
        HostInfo host = SampleHost();
        host.MacAddress = string.Empty;
        host.MacVendor = string.Empty;

        Snapshot s = Read(host, SampleFingerprints());

        Assert.Contains("未获取", s.Mac);
        Assert.Contains("跨网段", s.Mac);
    }

    [Fact]
    public void 过期日期_长期有效与已过期都写清楚()
    {
        Assert.Equal("长期有效", Read(SampleHost(), SampleFingerprints()).Expiry);

        HostInfo expired = SampleHost();
        expired.ExpiryDate = DateTime.Today.AddDays(-1);
        Assert.Contains("已过期", Read(expired, SampleFingerprints()).Expiry);

        HostInfo valid = SampleHost();
        valid.ExpiryDate = DateTime.Today.AddDays(30);
        string validText = Read(valid, SampleFingerprints()).Expiry;
        Assert.Contains("有效", validText);
        Assert.DoesNotContain("已过期", validText);
    }

    [Fact]
    public void 最近发现时间格式化输出()
    {
        Snapshot s = Read(SampleHost(), SampleFingerprints());

        Assert.Equal("2026-12-05 10:30:00", s.LastSeen);
    }

    [Fact]
    public void 无最近发现记录时显示未记录()
    {
        HostInfo host = SampleHost();
        host.LastSeen = null;

        Snapshot s = Read(host, SampleFingerprints());

        Assert.Equal("未记录", s.LastSeen);
    }

    [Fact]
    public void 无备注时显示占位符而不是空白()
    {
        HostInfo host = SampleHost();
        host.Note = string.Empty;

        Snapshot s = Read(host, SampleFingerprints());

        Assert.Equal("（无）", s.Note);
    }

    // ===== 指纹区块 =====

    [Fact]
    public void 有结构化指纹时显示列表且隐藏空状态()
    {
        Snapshot s = Read(SampleHost(), SampleFingerprints());

        Assert.Equal(Visibility.Collapsed, s.NoFingerprintVisibility);
        Assert.Equal(Visibility.Visible, s.FingerprintListVisibility);
        Assert.Equal(2, s.FingerprintRows.Count);

        Assert.Equal("SSH", s.FingerprintRows[0].Protocol);
        Assert.Contains("22", s.FingerprintRows[0].PortText);
        Assert.Contains("dropbear", s.FingerprintRows[0].Detail);
        Assert.Contains("SSH-2.0-dropbear", s.FingerprintRows[0].RawBanner);
    }

    [Fact]
    public void 完全没有指纹时显示原因说明()
    {
        HostInfo host = SampleHost();
        host.Fingerprint = string.Empty;

        Snapshot s = Read(host, Array.Empty<ServiceFingerprint>());

        Assert.Equal(Visibility.Visible, s.NoFingerprintVisibility);
        Assert.Equal(Visibility.Collapsed, s.FingerprintListVisibility);
        Assert.Empty(s.FingerprintRows);
    }

    [Fact]
    public void 仅有摘要文本时仍显示条目而不是报未采集()
    {
        // 从数据库读回的主机没有结构化明细，只有摘要字符串。
        // 此时若显示"未采集到指纹"就是错的——用户明明扫到过。
        Snapshot s = Read(SampleHost(), Array.Empty<ServiceFingerprint>());

        Assert.Equal(Visibility.Collapsed, s.NoFingerprintVisibility);
        Assert.Equal(Visibility.Visible, s.FingerprintListVisibility);
        Assert.Equal(2, s.FingerprintRows.Count);
    }

    [Fact]
    public void 摘要拆分保留协议名与详情()
    {
        HostInfo host = SampleHost();
        host.Fingerprint = "SSH 2.0 / OpenSSH 8.9p1 / Ubuntu";

        Snapshot s = Read(host, Array.Empty<ServiceFingerprint>());

        Assert.Single(s.FingerprintRows);
        Assert.Equal("SSH 2.0", s.FingerprintRows[0].Protocol);
        Assert.Contains("OpenSSH 8.9p1", s.FingerprintRows[0].Detail);
        Assert.Contains("Ubuntu", s.FingerprintRows[0].Detail);
    }

    [Fact]
    public void 摘要拆分_原始banner不可得时如实留空()
    {
        // 摘要里没有原始 banner，不能用摘要冒充原始数据。
        Snapshot s = Read(SampleHost(), Array.Empty<ServiceFingerprint>());

        Assert.All(s.FingerprintRows, row => Assert.Equal(string.Empty, row.RawBanner));
    }

    // ===== 动作按钮 =====

    [Fact]
    public void 无MAC时唤醒按钮禁用并说明原因()
    {
        HostInfo host = SampleHost();
        host.MacAddress = string.Empty;

        Snapshot s = Read(host, SampleFingerprints());

        Assert.False(s.WakeEnabled);
        Assert.Contains("MAC", s.WakeToolTip);
    }

    [Fact]
    public void 有MAC时唤醒按钮可用()
    {
        Snapshot s = Read(SampleHost(), SampleFingerprints());

        Assert.True(s.WakeEnabled);
        Assert.Contains("A4-A9-30-81-3F-A1", s.WakeToolTip);
    }

    [Fact]
    public void 连接按钮按端口开放情况显示()
    {
        // 22 与 23 开放、3389 关闭：只给 SSH，不给 RDP。
        Snapshot s = Read(SampleHost(), SampleFingerprints());

        Assert.Equal(Visibility.Visible, s.SshButtonVisibility);
        Assert.Equal(Visibility.Collapsed, s.RdpButtonVisibility);
    }

    [Fact]
    public void 只有RDP时只显示RDP按钮()
    {
        HostInfo host = SampleHost();
        host.IsPort22Open = false;
        host.IsPort23Open = false;
        host.IsPort3389Open = true;

        Snapshot s = Read(host, Array.Empty<ServiceFingerprint>());

        Assert.Equal(Visibility.Visible, s.RdpButtonVisibility);
        Assert.Equal(Visibility.Collapsed, s.SshButtonVisibility);
    }

    // ===== 状态徽标 =====

    [Fact]
    public void 在线主机显示在线徽标()
    {
        Assert.Equal("在线", Read(SampleHost(), SampleFingerprints()).AliveBadge);
    }

    [Fact]
    public void 仅端口可达时显示端口可达徽标()
    {
        // ICMP 被防火墙拦截很常见，此时不能显示成"离线"。
        HostInfo host = SampleHost();
        host.IsAlive = false;

        Assert.Equal("端口可达", Read(host, SampleFingerprints()).AliveBadge);
    }

    [Fact]
    public void 完全未知时显示状态未知徽标()
    {
        HostInfo host = SampleHost();
        host.IsAlive = false;
        host.IsPort22Open = false;
        host.IsPort23Open = false;
        host.IsPort3389Open = false;

        Assert.Equal("状态未知", Read(host, Array.Empty<ServiceFingerprint>()).AliveBadge);
    }
}