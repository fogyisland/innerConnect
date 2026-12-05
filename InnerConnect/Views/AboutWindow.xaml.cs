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
/// 版本号与产品名从程序集元数据读取（见 csproj 的 Version / Product / Description），
/// 不在代码里另写一份——否则改了 csproj 忘了改代码，两处会不一致。
/// 作者与联系方式统一取自 <see cref="Core.ProductInfo"/>。
/// </summary>
public partial class AboutWindow : Window
{
    private const string Features =
        "终端扫描 · 端口扫描 · 远程连接（内置远程桌面与 SSH 终端）· 分组管理\n"
        + "命令审计 · AD 体检 · 安全检测 · 漏洞比对 · 密码与合规 · 安全报告 · 网络查询";

    public AboutWindow()
    {
        InitializeComponent();

        Assembly assembly = typeof(AboutWindow).Assembly;

        TbProduct.Text = ReadAttribute<AssemblyProductAttribute>(assembly)?.Product
            ?? Core.ProductInfo.DisplayName;

        TbVersion.Text = "版本 " + (assembly.GetName().Version?.ToString(3) ?? "1.0.0");

        TbDescription.Text = ReadAttribute<AssemblyDescriptionAttribute>(assembly)?.Description
            ?? string.Empty;

        TbFeatures.Text = Features;
        TbAuthor.Text = Core.ProductInfo.Author;

        TbEmail.Text = Core.ProductInfo.AuthorEmail;
        TbRepository.Text = Core.ProductInfo.RepositoryUrl;
    }

    private static T? ReadAttribute<T>(Assembly assembly) where T : Attribute =>
        assembly.GetCustomAttribute<T>();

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
        CopyToClipboard(Core.ProductInfo.AuthorEmail, "邮箱地址");

    private void BtnCopyRepo_Click(object sender, RoutedEventArgs e) =>
        CopyToClipboard(Core.ProductInfo.RepositoryUrl, "仓库地址");

    /// <summary>
    /// 复制到剪贴板。剪贴板可能被其它程序占用，失败时要如实提示而不是静默。
    /// </summary>
    private void CopyToClipboard(string text, string what)
    {
        try
        {
            WpfClipboard.SetText(text);
            MessageBox.Show(this, $"{what}已复制：\r\n{text}", "已复制",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception exception)
        {
            MessageBox.Show(this,
                $"无法写入剪贴板（可能被其它程序占用）：{exception.Message}\r\n\r\n"
                + $"请手动复制：{text}",
                "复制失败", MessageBoxButton.OK, MessageBoxImage.Warning);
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
                $"无法打开链接：{exception.Message}\r\n\r\n请手动访问：{target}",
                "打开失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnClose_Click(object sender, RoutedEventArgs e) => Close();
}