using System;
using InnerConnect.Core;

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
        set => Set(ref _systemType, value);
    }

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

    public bool IsExpired => ExpiryDate.HasValue && ExpiryDate.Value.Date < DateTime.Today;

    public string ExpiryDisplay => ExpiryDate?.ToString("yyyy-MM-dd") ?? "长期有效";

    public string StatusText => IsAlive ? "在线" : (HasConnectablePort ? "端口可达" : "未知");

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
        RdpPort = RdpPort,
        SshPort = SshPort,
        ExpiryDate = ExpiryDate,
        LastSeen = LastSeen
    };
}
