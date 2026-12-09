using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 远程连接启动器：调用系统 mstsc / ssh / telnet，或用户自定义工具与 URL。
/// 凭证不在程序中保存，由目标工具现场提示输入。
/// </summary>
public sealed class RemoteConnectionService
{
    private readonly SettingsService _settings;

    public RemoteConnectionService(SettingsService settings)
    {
        _settings = settings;
    }

    public void Connect(HostInfo host, string kind)
    {
        // 主机记录里的端口只是「扫出来/填进去的」一个值，
        // 外部客户端按协议默认端口连更稳妥，所以这里**只传 IP 地址**。
        switch (kind)
        {
            case ConnectionKinds.Rdp:
                LaunchRdp(host.IpAddress, port: null);
                break;
            case ConnectionKinds.Ssh:
                LaunchSsh(host.IpAddress, port: null);
                break;
            case ConnectionKinds.Telnet:
                LaunchTelnet(host.IpAddress, port: null);
                break;
            default:
                CustomTool tool = _settings.Tools.FirstOrDefault(item => item.Name == kind)
                    ?? throw new InvalidOperationException(Core.LocalizationService.Format(
                        "L.RemoteConn.ToolNotFound", kind));
                if (!tool.IsEnabled)
                {
                    throw new InvalidOperationException(Core.LocalizationService.Format(
                        "L.RemoteConn.ToolDisabled", kind));
                }

                LaunchCustom(tool, host.IpAddress, ResolvePort(host, kind));
                break;
        }
    }

    public void Connect(string address, string kind, int port)
    {
        switch (kind)
        {
            case ConnectionKinds.Rdp:
                LaunchRdp(address, port);
                break;
            case ConnectionKinds.Ssh:
                LaunchSsh(address, port);
                break;
            case ConnectionKinds.Telnet:
                LaunchTelnet(address, port);
                break;
            default:
                CustomTool tool = _settings.Tools.FirstOrDefault(item => item.Name == kind)
                    ?? throw new InvalidOperationException(Core.LocalizationService.Format(
                        "L.RemoteConn.ToolNotFound", kind));
                if (!tool.IsEnabled)
                {
                    throw new InvalidOperationException(Core.LocalizationService.Format(
                        "L.RemoteConn.ToolDisabled", kind));
                }

                LaunchCustom(tool, address, port);
                break;
        }
    }

    /// <summary>
    /// 外部客户端只传 IP 时实际会连的端口（各协议的默认端口）。
    ///
    /// 审计记录要写这个，而不是主机记录里的端口——
    /// 否则日志里写的端口和真正连的端口对不上。
    /// </summary>
    public static int ExternalDefaultPort(string kind) => kind switch
    {
        ConnectionKinds.Ssh => 22,
        ConnectionKinds.Telnet => 23,
        _ => 3389
    };

    private void LaunchRdp(string address, int? port)
    {
        string tool = ResolveTool(_settings.Current.MsMscPath, "mstsc");
        StartProcess(tool, $"/v:{BuildRdpTarget(address, port)}");
    }

    /// <summary>
    /// 拼出 mstsc 的目标。
    ///
    /// 端口为 null 时**只传 IP 地址**，让 mstsc 自己用默认端口 3389。
    /// </summary>
    internal static string BuildRdpTarget(string address, int? port) =>
        port is >= 1 and <= 65535
            ? $"{address}:{port.Value.ToString(CultureInfo.InvariantCulture)}"
            : address;

    private void LaunchSsh(string address, int? port)
    {
        string ssh = ResolveTool(_settings.Current.SshPath, "ssh");
        string command = ResolveTool(_settings.Current.CmdPath, "cmd.exe");
        StartProcess(command, $"/k \"{BuildSshCommand(ssh, port, address)}\"");
    }

    /// <summary>
    /// 拼出外部 ssh 客户端的命令行。
    ///
    /// ## 为什么必须显式放开 ssh-rsa
    ///
    /// 老设备（路由器、交换机、旧版 Linux）只提供 <c>ssh-rsa</c>（SHA-1）主机密钥，
    /// 而 OpenSSH 8.8 之后默认不再接受，直接就断了：
    /// <c>Unable to negotiate with ... no matching host key type found. Their offer: ssh-rsa</c>。
    ///
    /// 这里的 <c>+</c> 是「追加」不是「替换」：新设备的算法照旧优先，
    /// 只是不再把老设备挡在门外。
    ///
    /// 端口为 null 时**只传 IP 地址**，由客户端自己用协议默认端口。
    /// </summary>
    internal static string BuildSshCommand(string sshPath, int? port, string address)
    {
        string portArgument = port is >= 1 and <= 65535
            ? $" -p {port.Value.ToString(CultureInfo.InvariantCulture)}"
            : string.Empty;

        return $"{Quote(sshPath)} -o HostKeyAlgorithms=+ssh-rsa{portArgument} {address}";
    }

    private void LaunchTelnet(string address, int? port)
    {
        string configured = _settings.Current.TelnetPath;
        if (string.IsNullOrWhiteSpace(configured) || (Path.IsPathRooted(configured) && !File.Exists(configured)))
        {
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.RemoteConn.TelnetNotFound"));
        }

        string telnet = ResolveTool(configured, "telnet");
        string command = ResolveTool(_settings.Current.CmdPath, "cmd.exe");
        string innerCommand = port is >= 1 and <= 65535
            ? $"{Quote(telnet)} {address} {port.Value.ToString(CultureInfo.InvariantCulture)}"
            : $"{Quote(telnet)} {address}";
        StartProcess(command, $"/k \"{innerCommand}\"");
    }

    private static void LaunchCustom(CustomTool tool, string address, int port)
    {
        string command = tool.Command
            .Replace("{host}", address, StringComparison.OrdinalIgnoreCase)
            .Replace("{port}", port.ToString(CultureInfo.InvariantCulture), StringComparison.OrdinalIgnoreCase);
        string arguments = tool.Arguments
            .Replace("{host}", address, StringComparison.OrdinalIgnoreCase)
            .Replace("{port}", port.ToString(CultureInfo.InvariantCulture), StringComparison.OrdinalIgnoreCase);

        if (string.IsNullOrWhiteSpace(command))
        {
            throw new InvalidOperationException(Core.LocalizationService.Format(
                "L.RemoteConn.ToolNotConfigured", tool.Name));
        }

        StartProcess(command, arguments);
    }

    private static int ResolvePort(HostInfo host, string kind)
    {
        if (kind == ConnectionKinds.Rdp)
        {
            return host.RdpPort;
        }

        if (kind == ConnectionKinds.Ssh)
        {
            return host.SshPort;
        }

        if (host.IsPort3389Open)
        {
            return host.RdpPort;
        }

        return host.IsPort22Open ? host.SshPort : host.RdpPort;
    }

    private static void StartProcess(string fileName, string arguments)
    {
        try
        {
            ProcessStartInfo startInfo = new()
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = true
            };
            Process.Start(startInfo);
        }
        catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            throw new InvalidOperationException(Core.LocalizationService.Format(
                "L.RemoteConn.CannotStart", fileName, exception.Message), exception);
        }
    }

    private static string ResolveTool(string configuredPath, string fallbackName)
    {
        if (string.IsNullOrWhiteSpace(configuredPath))
        {
            return fallbackName;
        }

        bool isUrl = configuredPath.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || configuredPath.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

        if (isUrl)
        {
            return configuredPath;
        }

        if (Path.IsPathRooted(configuredPath) && !File.Exists(configuredPath))
        {
            throw new InvalidOperationException(Core.LocalizationService.Format(
                "L.RemoteConn.ToolFileMissing", configuredPath));
        }

        return configuredPath;
    }

    private static string Quote(string value) =>
        value.Contains(' ') && !value.StartsWith('"') ? $"\"{value}\"" : value;
}
