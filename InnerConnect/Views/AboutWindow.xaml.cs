using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Input;

// UseWindowsForms 会引入 System.Windows.Forms 的同名类型，这里显式消歧。
using WpfClipboard = System.Windows.Clipboard;

namespace InnerConnect.Views;

/// <summary>
/// 关于窗口。
///
/// ## 产品名与说明为什么不再读程序集元数据
///
/// 以前这两项取自 csproj 的 <c>Product</c> / <c>Description</c>，理由是「不在代码里另写一份」。
/// 但程序集元数据是**编译期常量**，无法随界面语言变化——英文环境下关于窗口会整块露出中文，
/// 而且改起来要重新编译。
///
/// 现在：显示走 <see cref="Core.ProductInfo"/>（本地化资源），
/// 程序集元数据只留给 Windows 文件属性（资源管理器 → 属性 → 详细信息），那本来就不能按语言切换。
///
/// 版本号仍从程序集读取：它不是文案，不存在翻译问题。
/// </summary>
public partial class AboutWindow : Window
{
    public AboutWindow()
    {
        InitializeComponent();

        Assembly assembly = typeof(AboutWindow).Assembly;

        TbProduct.Text = Core.ProductInfo.DisplayName;

        TbVersion.Text = Core.LocalizationService.Format(
            "L.About.Version", assembly.GetName().Version?.ToString(3) ?? "1.0.0");

        TbDescription.Text = Core.LocalizationService.Get("L.About.Description");

        TbFeatures.Text = Core.LocalizationService.Get("L.About.Features");
        TbAuthor.Text = Core.ProductInfo.Author;

        TbEmail.Text = Core.ProductInfo.AuthorEmail;
        TbRepository.Text = Core.ProductInfo.RepositoryUrl;
    }

    private void Link_Click(object sender, MouseButtonEventArgs e)
    {
        if (sender is not FrameworkElement element || element.Tag is not string kind)
        {
            return;
        }

        string target = kind switch
        {
            "email" => $"mailto:{Core.ProductInfo.AuthorEmail}",
            "repo" => Core.ProductInfo.RepositoryUrl,
            _ => string.Empty
        };

        if (target.Length == 0)
        {
            return;
        }

        OpenExternal(target);
        e.Handled = true;
    }

    private void BtnCopyEmail_Click(object sender, RoutedEventArgs e) =>
        CopyToClipboard(
            Core.ProductInfo.AuthorEmail,
            Core.LocalizationService.Get("L.About.CopiedLabel.Email"));

    private void BtnCopyRepo_Click(object sender, RoutedEventArgs e) =>
        CopyToClipboard(
            Core.ProductInfo.RepositoryUrl,
            Core.LocalizationService.Get("L.About.CopiedLabel.Repository"));

    /// <summary>
    /// 复制到剪贴板。剪贴板可能被其它程序占用，失败时要如实提示而不是静默。
    /// </summary>
    private void CopyToClipboard(string text, string what)
    {
        try
        {
            WpfClipboard.SetText(text);
            MessageBox.Show(this,
                Core.LocalizationService.Format("L.About.Copied", what, text),
                Core.LocalizationService.Get("L.About.CopiedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception exception)
        {
            MessageBox.Show(this,
                Core.LocalizationService.Format("L.About.CopyFailed", exception.Message, text),
                Core.LocalizationService.Get("L.About.CopyFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    /// <summary>
    /// 用系统默认程序打开链接。
    ///
    /// 只允许 http/https 与 mailto：地址是硬编码常量，
    /// 但保留这道检查，避免以后改成可配置时留下任意协议执行的入口。
    /// </summary>
    private void OpenExternal(string target)
    {
        bool allowed = target.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase)
            || target.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            || target.StartsWith("http://", StringComparison.OrdinalIgnoreCase);

        if (!allowed)
        {
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo { FileName = target, UseShellExecute = true });
        }
        catch (Exception exception)
        {
            // 没有默认浏览器 / 邮件客户端时会失败：把地址显示出来让用户手动处理。
            MessageBox.Show(this,
                Core.LocalizationService.Format("L.About.OpenLinkFailed", exception.Message, target),
                Core.LocalizationService.Get("L.Common.OpenFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnClose_Click(object sender, RoutedEventArgs e) => Close();
}