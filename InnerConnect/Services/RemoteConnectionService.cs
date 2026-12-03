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
                    ?? throw new InvalidOperationException($"自定义工具“{kind}”不存在，请到“设置”中检查。");
                if (!tool.IsEnabled)
                {
                    throw new InvalidOperationException($"自定义工具“{kind}”已被禁用。");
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
                    ?? throw new InvalidOperationException($"自定义工具“{kind}”不存在，请到“设置”中检查。");
                if (!tool.IsEnabled)
                {
                    throw new InvalidOperationException($"自定义工具“{kind}”已被禁用。");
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
        string innerCommand = $"{Quote(ssh)} -p {port.ToString(CultureInfo.InvariantCulture)} {address}";
        StartProcess(command, $"/k \"{innerCommand}\"");
    }

    private void LaunchTelnet(string address, int port)
    {
        string configured = _settings.Current.TelnetPath;
        if (string.IsNullOrWhiteSpace(configured) || (Path.IsPathRooted(configured) && !File.Exists(configured)))
        {
            throw new InvalidOperationException(
                "未找到 telnet.exe。请在“设置”中指定正确路径，或以管理员身份执行：\r\ndism /online /Enable-Feature /FeatureName:TelnetClient");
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
            throw new InvalidOperationException($"自定义工具“{tool.Name}”未配置命令或地址。");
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
            throw new InvalidOperationException($"无法启动工具“{fileName}”：{exception.Message}", exception);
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
            throw new InvalidOperationException($"工具文件不存在：{configuredPath}，请在“设置”中修正路径。");
        }

        return configuredPath;
    }

    private static string Quote(string value) =>
        value.Contains(' ') && !value.StartsWith('"') ? $"\"{value}\"" : value;
}
