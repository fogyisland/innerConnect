using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Views;

namespace InnerConnect.ViewModels;

/// <summary>
/// 功能四：固定分组管理 + 系统类型过滤 + 分页浏览 + 批量连接入口。

/// </summary>
/// <summary>
/// GroupsViewModel 分片 —— 远程连接入口（RDP / SSH / Telnet / 自定义工具）。
/// </summary>
public sealed partial class GroupsViewModel : ObservableObject
{
    public ICommand ConnectRdpCommand { get; }

    public ICommand ConnectSshCommand { get; }

    public ICommand ConnectTelnetCommand { get; }

    public ICommand ConnectCustomCommand { get; }

    private void ConnectEmbeddedRdp()
    {
        if (SelectedHost is null)
        {
            MessageBox.Show(Core.LocalizationService.Get("L.Groups.SelectHostFirstShort"), Core.LocalizationService.Get("L.Groups.Tip.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        AppEvents.RaiseEmbeddedRdpRequested(SelectedHost);
        StatusMessage = Core.LocalizationService.Format("L.Groups.Status.OpeningEmbeddedRdp", SelectedHost.DisplayName);
    }

    private void Connect(string kind)
    {
        if (SelectedHost is null)
        {
            MessageBox.Show(Core.LocalizationService.Get("L.Groups.SelectHostFirstShort"), Core.LocalizationService.Get("L.Groups.Tip.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        ConnectHostWithKind(kind);
    }

    /// <summary>
    /// 按指定协议连接当前选中的主机。
    ///
    /// 供主机详情窗口的「RDP / SSH」按钮复用：那些按钮不改变选中行，
    /// 直接走 Connect(kind) 的语义是"连接当前选中项"，正好符合需求。
    /// </summary>
    public void ConnectHostWithKind(string kind)
    {
        if (SelectedHost is null)
        {
            MessageBox.Show(Core.LocalizationService.Get("L.Groups.SelectHostFirstShort"), Core.LocalizationService.Get("L.Groups.Tip.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        try
        {
            AppServices.Remote.Connect(SelectedHost, kind);
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.ConnectionStarted", kind, SelectedHost.DisplayName);
        }
        catch (Exception exception)
        {
            StatusMessage = exception.Message;
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Groups.ConnectFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ConnectCustom()
    {
        if (SelectedHost is null)
        {
            MessageBox.Show(Core.LocalizationService.Get("L.Groups.SelectHostFirstShort"), Core.LocalizationService.Get("L.Groups.Tip.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (SelectedCustomTool is null)
        {
            MessageBox.Show(Core.LocalizationService.Get("L.Groups.NoCustomTool"), Core.LocalizationService.Get("L.Groups.Tip.Title"), MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        try
        {
            AppServices.Remote.Connect(SelectedHost, SelectedCustomTool.Name);
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.ToolLaunched", SelectedCustomTool.Name);
        }
        catch (Exception exception)
        {
            StatusMessage = exception.Message;
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Groups.LaunchToolFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

}
