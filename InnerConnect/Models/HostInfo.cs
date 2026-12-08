using System;
using System.Collections.Generic;
using InnerConnect.Core;
using InnerConnect.Services;

namespace InnerConnect.Models;

/// <summary>
/// 一台受管主机：包含扫描探测结果与人工维护的元数据（别名/分组/过期日期/备注）。
/// </summary>
public sealed class HostInfo : ObservableObject
{
    private int _id;
    private string _ipAddress = string.Empty;
    private string _hostname = string.Empty;
    private string _alias = string.Empty;
    private string _systemType = SystemTypes.Unknown;
    private string _groupName = string.Empty;
    private string _note = string.Empty;
    private bool _isAlive;
    private bool _isPort22Open;
    private bool _isPort3389Open;
    private bool _isPort23Open;
    private bool _discoveredByScan;
    private int _rdpPort = 3389;
    private int _sshPort = 22;
    private DateTime? _expiryDate;
    private DateTime? _lastSeen;
    private string _macAddress = string.Empty;
    private string _macVendor = string.Empty;
    private string _fingerprint = string.Empty;
    private IReadOnlyList<ServiceFingerprint> _fingerprints = Array.Empty<ServiceFingerprint>();
    private bool _isSelected;

    public int Id
    {
        get => _id;
        set => Set(ref _id, value);
    }

    public string IpAddress
    {
        get => _ipAddress;
        set => Set(ref _ipAddress, value);
    }

    public string Hostname
    {
        get => _hostname;
        set => Set(ref _hostname, value);
    }

    public string Alias
    {
        get => _alias;
        set => Set(ref _alias, value);
    }

    public string SystemType
    {
        get => _systemType;
        set
        {
            if (Set(ref _systemType, value))
            {
                OnPropertyChanged(nameof(IsWindowsSystem));
                OnPropertyChanged(nameof(IsLinuxSystem));
            }
        }
    }

    /// <summary>
    /// 是否是 Windows 系统。
    ///
    /// 用来决定要不要显示 SSH 入口：Windows 机器基本不用 SSH。
    /// </summary>
    public bool IsWindowsSystem => SystemType == SystemTypes.Windows;

    /// <summary>
    /// 是否是 Linux 系统。
    ///
    /// 用来决定要不要显示 RDP 入口：Linux 机器基本不用远程桌面。
    /// </summary>
    public bool IsLinuxSystem => SystemType == SystemTypes.Linux;

    public string GroupName
    {
        get => _groupName;
        set => Set(ref _groupName, value);
    }

    public string Note
    {
        get => _note;
        set => Set(ref _note, value);
    }

    public bool IsAlive
    {
        get => _isAlive;
        set => Set(ref _isAlive, value);
    }

    public bool IsPort22Open
    {
        get => _isPort22Open;
        set => Set(ref _isPort22Open, value);
    }

    public bool IsPort3389Open
    {
        get => _isPort3389Open;
        set
        {
            if (Set(ref _isPort3389Open, value))
            {
                OnPropertyChanged(nameof(StatusText));
                OnPropertyChanged(nameof(HasConnectablePort));
            }
        }
    }

    /// <summary>Telnet(23) 是否可达。</summary>
    public bool IsPort23Open
    {
        get => _isPort23Open;
        set
        {
            if (Set(ref _isPort23Open, value))
            {
                OnPropertyChanged(nameof(StatusText));
                OnPropertyChanged(nameof(HasConnectablePort));
            }
        }
    }

    /// <summary>
    /// 是否存在可用的远程连接方式（3389 / 22 / 23 至少一个可达）。
    /// 「全部主机」只展示这类主机，其余（仅 ping 通或完全不可达）不列入，
    /// 避免列表里堆满无法连接、也判断不出系统的条目。
    /// </summary>
    public bool HasConnectablePort => IsPort3389Open || IsPort22Open || IsPort23Open;

    /// <summary>
    /// 是否由终端扫描发现。扫描发现的条目在端口全部关闭后不再展示；
    /// 人工新增 / 导入的主机不受此限制。
    /// </summary>
    public bool DiscoveredByScan
    {
        get => _discoveredByScan;
        set => Set(ref _discoveredByScan, value);
    }

    public int RdpPort
    {
        get => _rdpPort;
        set => Set(ref _rdpPort, value);
    }

    public int SshPort
    {
        get => _sshPort;
        set => Set(ref _sshPort, value);
    }

    public DateTime? ExpiryDate
    {
        get => _expiryDate;
        set
        {
            if (Set(ref _expiryDate, value))
            {
                OnPropertyChanged(nameof(IsExpired));
                OnPropertyChanged(nameof(ExpiryDisplay));
            }
        }
    }

    public DateTime? LastSeen
    {
        get => _lastSeen;
        set => Set(ref _lastSeen, value);
    }

    /// <summary>
    /// 网卡 MAC 地址（形如 AA-BB-CC-DD-EE-FF）。
    /// 从本机 ARP 表读取，只有与目标同网段时才有值；跨网段通常为空。
    /// 用于识别设备厂商与发送 Wake-on-LAN。
    /// </summary>
    public string MacAddress
    {
        get => _macAddress;
        set
        {
            if (Set(ref _macAddress, value))
            {
                OnPropertyChanged(nameof(MacDisplay));
                OnPropertyChanged(nameof(CanWake));
            }
        }
    }

    /// <summary>OUI 查询到的厂商名，查不到时为空。</summary>
    public string MacVendor
    {
        get => _macVendor;
        set
        {
            if (Set(ref _macVendor, value))
            {
                OnPropertyChanged(nameof(MacDisplay));
            }
        }
    }

    /// <summary>MAC 展示文本：有厂商时显示「AA-BB-.. （厂商）」。</summary>
    public string MacDisplay =>
        string.IsNullOrWhiteSpace(MacAddress)
            ? string.Empty
            : string.IsNullOrWhiteSpace(MacVendor)
                ? MacAddress
                : $"{MacAddress}（{MacVendor}）";

    /// <summary>是否有 MAC 可用于网络唤醒。</summary>
    public bool CanWake => !string.IsNullOrWhiteSpace(MacAddress);

    /// <summary>
    /// 服务指纹摘要。由扫描时的 banner 探测得出，
    /// 形如「SSH 2.0 / OpenSSH 8.9p1 / Ubuntu」或「RDP / CredSSP/NLA」。
    /// 空字符串表示未探测到（端口关闭或协议不明）。
    /// </summary>
    public string Fingerprint
    {
        get => _fingerprint;
        set
        {
            if (Set(ref _fingerprint, value))
            {
                OnPropertyChanged(nameof(HasFingerprint));
                OnPropertyChanged(nameof(FingerprintText));
            }
        }
    }

    /// <summary>
    /// 结构化的指纹明细，仅在本次扫描结果中存在（不落库）。
    ///
    /// 落库只保存拼好的摘要文本：指纹是"扫描那一刻的样子"，
    /// 存成结构化多行会让 schema 变复杂，而摘要足够展示在列表里。
    /// 详情窗口优先用这里的数据显示原始 banner，取不到就退回摘要字符串。
    /// </summary>
    public IReadOnlyList<ServiceFingerprint> Fingerprints
    {
        get => _fingerprints;
        set
        {
            _fingerprints = value ?? Array.Empty<ServiceFingerprint>();
            OnPropertyChanged(nameof(HasDetailFingerprint));
        }
    }

    /// <summary>是否有结构化指纹明细（用于详情窗口判断显示列表还是摘要）。</summary>
    public bool HasDetailFingerprint => _fingerprints.Count > 0;

    /// <summary>是否有指纹信息可供展示。</summary>
    public bool HasFingerprint => !string.IsNullOrWhiteSpace(Fingerprint);

    /// <summary>
    /// 指纹摘要的显示文本。
    ///
    /// <see cref="Fingerprint"/> 是落库原值、也是漏洞比对的解析输入，
    /// 不能翻译；界面显示走 <c>LocalizationFingerprints</c> 的映射。
    /// </summary>
    public string FingerprintText => Services.LocalizationFingerprints.DisplayText(Fingerprint);

    /// <summary>
    /// 列表勾选状态（界面专用，**不落库**）。
    ///
    /// 放在模型上而不是 ViewModel 里，是因为勾选框要绑到每一行；
    /// 用 ViewModel 维护 ID 集合的话，绑定需要转换器把「行对象 + 集合」合成布尔值，
    /// 反而更绕。
    ///
    /// 与 <see cref="IsAlive"/> 等业务字段不同，这个属性不参与任何持久化与比对逻辑。
    /// </summary>
    public bool IsSelected
    {
        get => _isSelected;
        set => Set(ref _isSelected, value);
    }

    public bool IsExpired => ExpiryDate.HasValue && ExpiryDate.Value.Date < DateTime.Today;

    public string ExpiryDisplay =>
        ExpiryDate?.ToString("yyyy-MM-dd") ?? Core.LocalizationService.Get("L.Host.ExpiryNever");

    public string StatusText => Core.LocalizationService.Get(IsAlive
        ? "L.Host.StatusOnline"
        : (HasConnectablePort ? "L.Host.StatusPortReachable" : "L.Host.StatusUnknown"));

    public string DisplayName => string.IsNullOrWhiteSpace(Alias) ? IpAddress : Alias;

    public HostInfo Clone() => new()
    {
        Id = Id,
        IpAddress = IpAddress,
        Hostname = Hostname,
        Alias = Alias,
        SystemType = SystemType,
        GroupName = GroupName,
        Note = Note,
        IsAlive = IsAlive,
        IsPort22Open = IsPort22Open,
        IsPort3389Open = IsPort3389Open,
        IsPort23Open = IsPort23Open,
        DiscoveredByScan = DiscoveredByScan,
        MacAddress = MacAddress,
        MacVendor = MacVendor,
        Fingerprint = Fingerprint,
        RdpPort = RdpPort,
        SshPort = SshPort,
        ExpiryDate = ExpiryDate,
        LastSeen = LastSeen
    };
}
