using System;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Services;
using InnerConnect.Views;

namespace InnerConnect.ViewModels;

/// <summary>
/// GroupsViewModel 分片 —— 详细资产扫描。
///
/// ## 为什么单独一个文件
///
/// 资产扫描是唯一会「登录目标机器」的操作：它要账号密码、要走 WMI、
/// 还要把结果落到库里。与其它分组操作混在一起会让这个文件迅速失控。
/// </summary>
public sealed partial class GroupsViewModel
{
    /// <summary>详细资产扫描（右键菜单）。</summary>
    public ICommand ScanHostAssetsCommand { get; private set; } = null!;

    /// <summary>扫描进行中：防止重复触发。</summary>
    private bool _isScanningAssets;

    /// <summary>初始化资产扫描相关的命令。</summary>
    private void InitializeAssetCommands()
    {
        ScanHostAssetsCommand = new RelayCommand(_ => _ = ScanHostAssetsAsync());
    }

    /// <summary>
    /// 扫描选中主机的详细资产（硬件 / 系统 / 软件），结果落到库里并展示在详情窗口。
    /// </summary>
    private async Task ScanHostAssetsAsync()
    {
        if (_isScanningAssets)
        {
            return;
        }

        HostInfo? host = SelectedHost;
        if (host is null)
        {
            MessageBox.Show(
                Core.LocalizationService.Get("L.Groups.SelectHostFirstShort"),
                Core.LocalizationService.Get("L.Groups.Tip.Title"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        HostAssetCredentialWindow credentialWindow = new(host.IpAddress)
        {
            Owner = Application.Current?.MainWindow
        };

        if (credentialWindow.ShowDialog() != true)
        {
            return;
        }

        _isScanningAssets = true;
        StatusMessage = Core.LocalizationService.Format("L.Groups.Asset.Scanning", host.DisplayName);

        try
        {
            HostAssetScanner scanner = new(
                credentialWindow.UserName,
                credentialWindow.Password,
                credentialWindow.Domain);

            HostAssetProfile profile = await scanner.ScanAsync(
                host.IpAddress,
                new Progress<string>(message => StatusMessage = message),
                CancellationToken.None);

            profile.HostId = host.Id;
            AppServices.Database.SaveHostAsset(profile);

            StatusMessage = Core.LocalizationService.Format(
                "L.Groups.Asset.Completed",
                host.DisplayName,
                profile.Hardware.Count,
                profile.System.Count,
                profile.Software.Count);

            // 扫完直接把详情窗口打开：用户点的就是这个，结果应该在眼前。
            ShowHostDetail(host);
        }
        catch (Exception exception)
        {
            StatusMessage = exception.Message;
            MessageBox.Show(
                exception.Message,
                Core.LocalizationService.Get("L.Groups.Asset.FailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _isScanningAssets = false;
        }
    }
}
