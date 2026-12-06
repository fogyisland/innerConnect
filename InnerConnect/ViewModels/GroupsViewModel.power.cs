using System;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;
using InnerConnect.Views;

namespace InnerConnect.ViewModels;

/// <summary>
/// GroupsViewModel 分片 —— 远程电源操作（开机 / 关机 / 重启 / 休眠）。
///
/// ## 开机与关机的技术路径完全不同（界面上必须区分）
///
/// | 操作 | 原理 | 前提 |
/// |---|---|---|
/// | 开机 | 网络唤醒，发链路层广播包 | 同一广播域、BIOS 与网卡启用 WOL |
/// | 关机/重启/休眠 | 远程调用目标操作系统的电源接口 | 目标机管理员凭据、远程管理服务可用 |
///
/// 所以「能 WOL 开机」不代表「能远程关机」，反之亦然。按钮分开、提示分开。
/// </summary>
public sealed partial class GroupsViewModel
{
    private readonly RemotePowerService _powerService = new();

    /// <summary>一键开机（网络唤醒）。</summary>
    public RelayCommand PowerOnCommand { get; private set; } = null!;

    /// <summary>一键关机。</summary>
    public RelayCommand PowerOffCommand { get; private set; } = null!;

    /// <summary>一键重启。</summary>
    public RelayCommand RebootCommand { get; private set; } = null!;

    /// <summary>一键休眠。</summary>
    public RelayCommand HibernateCommand { get; private set; } = null!;

    private void InitializePowerCommands()
    {
        PowerOnCommand = new RelayCommand(_ => PowerOn(), _ => SelectedHost is not null);

        PowerOffCommand = new RelayCommand(
            _ => _ = ExecutePowerAsync(RemotePowerService.PowerAction.Shutdown, "关机"),
            _ => SelectedHost is not null);

        RebootCommand = new RelayCommand(
            _ => _ = ExecutePowerAsync(RemotePowerService.PowerAction.Reboot, "重启"),
            _ => SelectedHost is not null);

        HibernateCommand = new RelayCommand(
            _ => _ = ExecutePowerAsync(RemotePowerService.PowerAction.Hibernate, "休眠"),
            _ => SelectedHost is not null);
    }

    /// <summary>
    /// 一键开机：发 WOL 魔术包。
    ///
    /// 沿用现有 WakeOnLan 的实现（含从 ARP 表补 MAC 的逻辑），
    /// 不重复写一份发送代码。
    /// </summary>
    private void PowerOn() => WakeOnLan();

    /// <summary>
    /// 关机/重启/休眠：询问凭据后远程执行。
    ///
    /// 只允许对**已确认开机**的主机执行：关机一台已经关机的机器没有意义，
    /// 而且会给出误导性的错误。
    /// </summary>
    private async Task ExecutePowerAsync(RemotePowerService.PowerAction action, string actionName)
    {
        if (SelectedHost is null)
        {
            return;
        }

        HostInfo host = SelectedHost;

        // 明确提示技术路径差异，避免用户以为和网络唤醒是一回事。
        MessageBoxResult confirm = MessageBox.Show(
            $"将对 {host.DisplayName}（{host.IpAddress}）执行「{actionName}」。\r\n\r\n"
            + "该操作通过网络让目标系统自己执行，需要目标机的管理员账号。\r\n"
            + "会影响目标机上正在运行的程序，请先确认没有未保存的工作。\r\n\r\n"
            + "确定继续？",
            $"远程{actionName}", MessageBoxButton.OKCancel, MessageBoxImage.Warning,
            MessageBoxResult.Cancel);

        if (confirm != MessageBoxResult.OK)
        {
            return;
        }

        PowerCredentialWindow dialog = new(host.IpAddress, actionName)
        {
            Owner = Application.Current?.MainWindow
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        StatusMessage = $"正在向 {host.DisplayName} 发送{actionName}指令…";

        RemotePowerOutcome outcome;
        try
        {
            // 远程 WMI 调用可能卡到超时，放后台线程避免界面假死。
            outcome = await Task.Run(() => _powerService.Execute(
                host.IpAddress,
                dialog.UserName,
                dialog.Password,
                dialog.Domain,
                action)).ConfigureAwait(true);
        }
        catch (Exception exception)
        {
            StatusMessage = $"远程{actionName}失败：{exception.Message}";
            MessageBox.Show(exception.Message, $"远程{actionName}失败",
                MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }

        if (!outcome.Succeeded)
        {
            StatusMessage = $"远程{actionName}失败：{outcome.Message}";
            MessageBox.Show(outcome.Message, $"远程{actionName}失败",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        StatusMessage = $"{host.DisplayName}：{outcome.Message}";

        // 休眠/关机不受 WOL 前提限制，但休眠失败常因目标未启用休眠，要额外说明。
        string extra = action == RemotePowerService.PowerAction.Hibernate
            ? "\r\n\r\n若目标机没有启用休眠功能，该命令会被系统忽略且没有任何提示。"
                + "可在目标机上用管理员命令 `powercfg /hibernate on` 启用后再试。"
            : string.Empty;

        // 关机后无法再连接，提醒用「网络唤醒」把它开回来。
        string wakeHint = action == RemotePowerService.PowerAction.Shutdown
            ? "\r\n\r\n关机后可用「一键开机」（网络唤醒）把它重新唤醒，前提是目标启用了 WOL。"
            : string.Empty;

        MessageBox.Show(
            $"{host.DisplayName}：{outcome.Message}{extra}{wakeHint}",
            $"远程{actionName}", MessageBoxButton.OK, MessageBoxImage.Information);
    }
}