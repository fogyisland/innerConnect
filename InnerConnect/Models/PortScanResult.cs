using InnerConnect.Core;

namespace InnerConnect.Models;

/// <summary>
/// 单个端口的扫描结果。
/// </summary>
public sealed class PortScanResult : ObservableObject
{
    private string _ipAddress = string.Empty;
    private int _port;
    private bool _isOpen;
    private string _service = string.Empty;

    public string IpAddress
    {
        get => _ipAddress;
        set => Set(ref _ipAddress, value);
    }

    public int Port
    {
        get => _port;
        set => Set(ref _port, value);
    }

    public bool IsOpen
    {
        get => _isOpen;
        set => Set(ref _isOpen, value);
    }

    public string Service
    {
        get => _service;
        set => Set(ref _service, value);
    }

    public string Status => Core.LocalizationService.Get(IsOpen ? "L.PortScan.Open" : "L.PortScan.Closed");

    /// <summary>
    /// 是否提供“连接”入口。只有 3389/22/23 有对应客户端，
    /// 其他端口给出连接按钮只会打开一个连不上的窗口。
    /// </summary>
    public bool CanConnect => IsOpen && Port is 3389 or 22 or 23;

    public static string GetServiceName(int port) => port switch
    {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        443 => "HTTPS",
        445 => "SMB",
        1433 => "SQL Server",
        3306 => "MySQL",
        3389 => Core.LocalizationService.Get("L.PortScan.Name.RemoteDesktop"),
        5900 => "VNC",
        8080 => "HTTP-Alt",
        _ => "-"
    };
}
