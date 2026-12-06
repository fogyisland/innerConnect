using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using Microsoft.Web.WebView2.Core;

namespace InnerConnect.Views;

/// <summary>
/// 内嵌 PDF 预览窗口。
///
/// ## 为什么用 WebView2 而不是 PDF 控件
///
/// 项目已经依赖 WebView2（SSH 终端与帮助页在用），
/// 而 Chromium 内置完整的 PDF 阅读器：缩放、翻页、搜索、目录、打印都有。
/// 自己实现 PDF 渲染要引入重型渲染库，且很难达到同等体验。
///
/// ## 参数必须 URL 编码
///
/// 报告文件名含中文与空格（如「安全检测_20261206_143005.pdf」），
/// 拼进 URL 前不编码会因非法字符导致加载失败。
/// </summary>
public partial class PdfViewerWindow : Window
{
    /// <summary>虚拟主机名。用固定的、不会与真实域名冲突的名字。</summary>
    private const string VirtualHost = "icreport.local";

    private readonly string _pdfPath;

    /// <summary>
    /// 打开指定 PDF 的预览窗口。
    /// </summary>
    /// <param name="pdfPath">PDF 绝对路径。</param>
    public PdfViewerWindow(string pdfPath)
    {
        InitializeComponent();

        _pdfPath = pdfPath ?? string.Empty;
        Title = "报告预览 - " + Path.GetFileName(_pdfPath);
        TbPath.Text = _pdfPath;

        Loaded += async (_, _) => await LoadAsync();
    }

    private async Task LoadAsync()
    {
        if (!File.Exists(_pdfPath))
        {
            ShowPlaceholder(
                "报告文件不存在。\r\n\r\n"
                + $"路径：{_pdfPath}\r\n\r\n"
                + "可能被移动或删除。可以回到「安全历史」用当前数据重新生成。");
            return;
        }

        try
        {
            await PdfBrowser.EnsureCoreWebView2Async();

            // 把 PDF 所在目录映射成虚拟站点，浏览器才能按 URL 读取文件。
            // 直接 file:// 会被 WebView2 的安全策略限制。
            string folder = Path.GetDirectoryName(_pdfPath) ?? string.Empty;
            if (folder.Length == 0)
            {
                ShowPlaceholder("无法确定报告所在目录。");
                return;
            }

            PdfBrowser.CoreWebView2.SetVirtualHostNameToFolderMapping(
                VirtualHost, folder, CoreWebView2HostResourceAccessKind.Allow);

            // 文件名可能含中文与空格，必须编码。
            string fileName = Uri.EscapeDataString(Path.GetFileName(_pdfPath));
            PdfBrowser.CoreWebView2.Navigate($"https://{VirtualHost}/{fileName}");

            TbPlaceholder.Visibility = Visibility.Collapsed;
        }
        catch (Exception exception)
        {
            // WebView2 Runtime 缺失是常见情况（老版本 Win10），要给出可操作提示。
            ShowPlaceholder(
                "无法初始化内置浏览器。\r\n\r\n"
                + "本功能依赖 Microsoft WebView2 Runtime。\r\n"
                + "Windows 11 与较新的 Windows 10 通常已内置；\r\n"
                + "若缺失，请到微软官网下载「WebView2 Runtime（Evergreen）」安装后重试，\r\n"
                + "或点上方「用系统默认程序打开」。\r\n\r\n"
                + "错误详情：" + exception.Message);
        }
    }

    private void ShowPlaceholder(string message)
    {
        TbPlaceholder.Text = message;
        TbPlaceholder.Visibility = Visibility.Visible;
    }

    private void BtnExternal_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (!File.Exists(_pdfPath))
            {
                MessageBox.Show(this, "报告文件不存在，无法用外部程序打开。", "文件不存在",
                    MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            Process.Start(new ProcessStartInfo { FileName = _pdfPath, UseShellExecute = true });
        }
        catch (Exception exception)
        {
            MessageBox.Show(this,
                $"无法打开报告：{exception.Message}\r\n\r\n路径：{_pdfPath}",
                "打开失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnOpenFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            string folder = Path.GetDirectoryName(_pdfPath) ?? string.Empty;
            if (folder.Length == 0 || !Directory.Exists(folder))
            {
                MessageBox.Show(this, "报告目录不存在。", "提示",
                    MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            Process.Start(new ProcessStartInfo { FileName = folder, UseShellExecute = true });
        }
        catch (Exception exception)
        {
            MessageBox.Show(this, exception.Message, "无法打开目录",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnClose_Click(object sender, RoutedEventArgs e) => Close();
}