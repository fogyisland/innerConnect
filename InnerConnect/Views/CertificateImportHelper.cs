using System.Windows;
using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 导入网关证书的共用逻辑。
///
/// ## 为什么要抽出来
///
/// 网关证书有两个入口：连接窗口（这次连接要用）与网关设置（给库里的网关提前备好）。
/// 两处各写一遍的话，改一处漏一处，就会出现「一个入口能导入、另一个静默失败」。
/// </summary>
public static class CertificateImportHelper
{
    /// <summary>
    /// 选择证书文件并导入信任。
    /// </summary>
    /// <returns>用户取消时返回 false；导入成功返回 true，失败也返回 true（已提示）。</returns>
    public static bool Import(Window owner)
    {
        Microsoft.Win32.OpenFileDialog dialog = new()
        {
            Title = LocalizationService.Get("L.Certificate.DialogTitle"),
            Filter = LocalizationService.Get("L.Certificate.DialogFilter"),
            CheckFileExists = true
        };

        if (dialog.ShowDialog(owner) != true)
        {
            return false;
        }

        CertificateImportDialog certDialog = new(dialog.FileName) { Owner = owner };
        if (certDialog.ShowDialog() != true)
        {
            return false;
        }

        if (certDialog.Outcome is null)
        {
            return false;
        }

        MessageBox.Show(
            owner,
            certDialog.Outcome.Message,
            LocalizationService.Get(certDialog.Outcome.Succeeded
                ? "L.Certificate.ImportedTitle"
                : "L.Certificate.ImportFailedTitle"),
            MessageBoxButton.OK,
            certDialog.Outcome.Succeeded ? MessageBoxImage.Information : MessageBoxImage.Warning);

        return true;
    }
}
