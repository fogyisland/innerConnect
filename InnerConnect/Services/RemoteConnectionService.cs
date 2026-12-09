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
        switch (kind)
        {
            case ConnectionKinds.Rdp:
                LaunchRdp(host.IpAddress, host.RdpPort);
                break;
            case ConnectionKinds.Ssh:
                LaunchSsh(host.IpAddress, host.SshPort);
                break;
            case ConnectionKinds.Telnet:
                LaunchTelnet(host.IpAddress, _settings.Current.TelnetPort);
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

    private void LaunchRdp(string address, int port)
    {
        string tool = ResolveTool(_settings.Current.MsMscPath, "mstsc");
        StartProcess(tool, $"/v:{address}:{port}");
    }

    private void LaunchSsh(string address, int port)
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
    /// </summary>
    internal static string BuildSshCommand(string sshPath, int port, string address) =>
        $"{Quote(sshPath)} -o HostKeyAlgorithms=+ssh-rsa -p {port.ToString(CultureInfo.InvariantCulture)} {address}";

    private void LaunchTelnet(string address, int port)
    {
        string configured = _settings.Current.TelnetPath;
        if (string.IsNullOrWhiteSpace(configured) || (Path.IsPathRooted(configured) && !File.Exists(configured)))
        {
            throw new InvalidOperationException(
                Core.LocalizationService.Get("L.RemoteConn.TelnetNotFound"));
        }

        string telnet = ResolveTool(configured, "telnet");
        string command = ResolveTool(_settings.Current.CmdPath, "cmd.exe");
        string innerCommand = $"{Quote(telnet)} {address} {port.ToString(CultureInfo.InvariantCulture)}";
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
