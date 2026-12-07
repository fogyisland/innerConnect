using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using InnerConnect.Services;
using Microsoft.Web.WebView2.Core;

namespace InnerConnect.Views;

/// <summary>
/// 内置帮助浏览器。
///
/// ## 为什么不用系统默认程序打开
///
/// 原来点「使用说明」是 <c>Process.Start</c> 打开 .md 文件——具体用什么程序取决于
/// 机器上装了什么（记事本、VS Code、Typora…），很多机器甚至没有能渲染 Markdown 的程序，
/// 用户看到的是一堆原始符号。改用内置 WebView2 后展示效果一致。
///
/// ## HTML 从哪来
///
/// 源文件仍是随程序发布的 Markdown（docs 目录），本窗口打开时转成 HTML
/// 并写到程序目录的 <c>help</c> 目录，然后用虚拟主机映射加载。
/// 好处：Markdown 便于维护，HTML 便于直接查看与分发。
///
/// ## 虚拟主机映射
///
/// 用 <c>SetVirtualHostNameToFolderMapping</c> 而不是 <c>file://</c>：
/// 后者会被 WebView2 的安全策略限制（跨文件访问、脚本来源等），
/// 映射成 <c>https://ichelp.local</c> 后与普通网页行为一致，样式与锚点链接都能正常工作。
/// </summary>
public partial class HelpWindow : Window
{
    /// <summary>虚拟主机名。任意名字都行，用一个不会与真实域名冲突的。</summary>
    private const string VirtualHost = "ichelp.local";

    /// <summary>帮助文档源（Markdown）与产物（HTML）的目录名。</summary>
    private const string HelpFolderName = "help";
    private const string DocsFolderName = "docs";

    private bool _initialized;

    public HelpWindow()
        : this(0)
    {
    }

    /// <summary>
    /// 打开帮助窗口并定位到指定文档。
    ///
    /// 菜单里的「使用说明 / NTDS 离线审计说明 / 弱口令字典说明」共用同一个窗口，
    /// 只是初始选中的文档不同。
    /// </summary>
    public HelpWindow(int documentIndex)
    {
        InitializeComponent();

        List<HelpDocument> documents = BuildDocuments();
        CmbDocument.ItemsSource = documents;

        // 索引越界时回落到第一项，不抛异常——文档清单可能随版本变化。
        CmbDocument.SelectedIndex = documentIndex >= 0 && documentIndex < documents.Count
            ? documentIndex
            : 0;

        Loaded += async (_, _) => await InitializeAsync();
    }

    /// <summary>一份帮助文档：Markdown 源 → HTML 产物。</summary>
    public sealed class HelpDocument
    {
        public string Title { get; init; } = string.Empty;

        /// <summary>
        /// 文档基名（不带语言后缀与扩展名）。
        ///
        /// 实际源文件路径按当前语言解析，见 <see cref="ResolveSourcePath"/>。
        /// </summary>
        public string BaseName { get; init; } = string.Empty;

        /// <summary>生成的 HTML 文件名（位于 help 目录）。</summary>
        public string HtmlFileName { get; init; } = string.Empty;

        /// <summary>
        /// 源文件缺失时的兜底 Markdown 内容。
        ///
        /// 标题用 <see cref="Title"/> 拼，避免把带换行的 Markdown 塞进资源字典
        /// （XAML 属性值里写换行很别扭）。
        /// </summary>
        public string FallbackMarkdown =>
            "# " + Title + "\n\n"
            + Core.LocalizationService.Get("L.Help.Fallback.NotFound");
    }

    /// <summary>
    /// 帮助文档清单。
    ///
    /// 顺序即下拉框顺序：使用说明排第一，其余按主题分组。
    ///
    /// ## 语言
    ///
    /// 每份文档登记一个「不带语言后缀的基名」，实际文件按当前语言解析：
    /// 英文界面读 `<c>{基名}.en-US.md</c>`，中文界面读 `<c>{基名}.md</c>`。
    /// 找不到当前语言的文件时回落到基名文件——宁可显示另一种语言，
    /// 也不要显示「未找到文档」。
    ///
    /// **新增文档必须追加到末尾**：<c>SecurityAuditView</c> 按下标
    /// 打开「离线审计结果说明」，插在中间会让它指向别的文档。
    /// </summary>
    private static List<HelpDocument> BuildDocuments()
    {
        string baseDirectory = AppDomain.CurrentDomain.BaseDirectory;
        string docs = Path.Combine(baseDirectory, DocsFolderName);

        return new List<HelpDocument>
        {
            new()
            {
                Title = Core.LocalizationService.Get("L.Help.Doc.UserGuide"),
                BaseName = "使用说明",
                HtmlFileName = "index.html"
            },
            new()
            {
                Title = Core.LocalizationService.Get("L.Help.Doc.OfflineAudit"),
                BaseName = "离线审计结果说明",
                HtmlFileName = "offline-audit.html"
            },
            new()
            {
                Title = Core.LocalizationService.Get("L.Help.Doc.WeakPasswordList"),
                BaseName = "弱口令清单说明",
                HtmlFileName = "weak-password-list.html"
            }
        };
    }

    /// <summary>
    /// 按当前语言解析文档源文件路径。
    ///
    /// 英文界面优先读 <c>{基名}.en-US.md</c>；缺失时回落到 <c>{基名}.md</c>。
    /// </summary>
    private static string ResolveSourcePath(string docs, string baseName)
    {
        string fallback = Path.Combine(docs, baseName + ".md");
        if (!Core.LocalizationService.IsEnglish)
        {
            return fallback;
        }

        string localized = Path.Combine(docs, baseName + ".en-US.md");
        return File.Exists(localized) ? localized : fallback;
    }

    private async Task InitializeAsync()
    {
        if (_initialized)
        {
            return;
        }

        _initialized = true;

        try
        {
            await HelpBrowser.EnsureCoreWebView2Async();

            string helpFolder = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, HelpFolderName);
            Directory.CreateDirectory(helpFolder);

            // 样式表必须先落盘，否则页面会没有样式。
            EnsureStyleSheet(helpFolder);

            HelpBrowser.CoreWebView2.SetVirtualHostNameToFolderMapping(
                VirtualHost, helpFolder, CoreWebView2HostResourceAccessKind.Allow);

            // 帮助页不需要任何脚本能力：关掉后即使文档里混进脚本也不会执行。
            HelpBrowser.CoreWebView2.Settings.AreDefaultContextMenusEnabled = true;
            HelpBrowser.CoreWebView2.Settings.AreDevToolsEnabled = false;

            TbPlaceholder.Visibility = Visibility.Collapsed;
            ShowDocument(CmbDocument.SelectedItem as HelpDocument);
        }
        catch (Exception exception)
        {
            // WebView2 Runtime 缺失是常见情况（Win10 老版本），要给出可操作的提示。
            TbPlaceholder.Text = string.Join(
                "\r\n\r\n",
                Core.LocalizationService.Get("L.Help.WebViewMissingTitle"),
                Core.LocalizationService.Get("L.Help.WebViewMissingBody"),
                Core.LocalizationService.Format("L.Help.WebViewMissingDetail", exception.Message));
        }
    }

    /// <summary>
    /// 确保样式表在 help 目录里。
    ///
    /// 样式表随程序发布在 docs 目录；help 目录是运行时产物，
    /// 因此每次打开帮助窗口时把样式表复制过去。
    /// 源文件缺失时写一份最小样式兜底，至少保证可读。
    /// </summary>
    private static void EnsureStyleSheet(string helpFolder)
    {
        string stylePath = Path.Combine(helpFolder, "style.css");
        string source = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, DocsFolderName, "style.css");

        try
        {
            if (File.Exists(source))
            {
                File.Copy(source, stylePath, overwrite: true);
                return;
            }
        }
        catch (IOException)
        {
            // 目标被占用或目录只读：走下面的兜底。
        }

        if (File.Exists(stylePath) && new FileInfo(stylePath).Length > 0)
        {
            return;
        }

        try
        {
            File.WriteAllText(stylePath, MinimalStyleSheet, new UTF8Encoding(false));
        }
        catch (IOException)
        {
            // 写不进去也无所谓：页面仍可读，只是没有样式。
        }
    }

    /// <summary>样式表缺失时的兜底样式（与 help/style.css 的关键部分一致）。</summary>
    private const string MinimalStyleSheet = """
        body { margin:0; font-family:"Segoe UI","Microsoft YaHei UI",sans-serif; font-size:14px;
               line-height:1.7; color:#0F172A; background:#F4F6FA; display:flex; }
        .toc { width:260px; flex:0 0 260px; padding:20px 16px; background:#FFF;
               border-right:1px solid #E2E8F0; max-height:100vh; overflow-y:auto; }
        .toc-title { font-size:12px; font-weight:600; color:#64748B; margin-bottom:10px; }
        .toc-list { list-style:none; margin:0; padding:0; }
        .toc-list a { display:block; padding:5px 8px; color:#64748B; text-decoration:none;
                      font-size:13px; border-radius:4px; }
        .toc-list a:hover { background:#E4ECF5; color:#1E3A5F; }
        .content { flex:1 1 auto; max-width:920px; padding:28px 36px 60px; }
        .content h1 { font-size:24px; color:#1E3A5F; border-bottom:2px solid #E2E8F0;
                      padding-bottom:12px; margin:0 0 8px; }
        .content h2 { font-size:18px; margin:32px 0 12px; padding-left:10px;
                      border-left:3px solid #2B4E7A; }
        .content h3 { font-size:15px; margin:22px 0 8px; color:#2B4E7A; }
        .content code { font-family:Consolas,monospace; font-size:13px; padding:1px 5px;
                        background:#F8FAFD; border:1px solid #E2E8F0; border-radius:3px; }
        .content pre.code { padding:12px 14px; background:#0B1220; border-radius:6px;
                            overflow-x:auto; margin:0 0 16px; }
        .content pre.code code { background:transparent; border:none; padding:0; color:#E2E8F0; }
        .content table { width:100%; border-collapse:collapse; margin:0 0 18px; background:#FFF;
                         border:1px solid #E2E8F0; font-size:13px; }
        .content th { background:#F8FAFD; color:#64748B; text-align:left; padding:9px 12px;
                      border-bottom:1px solid #E2E8F0; }
        .content td { padding:9px 12px; border-bottom:1px solid #E2E8F0; vertical-align:top; }
        .content blockquote { margin:0 0 16px; padding:10px 14px; background:#FFF7E6;
                              border-left:3px solid #A8712A; color:#7A4E00; font-size:13px; }
        """;

    /// <summary>
    /// 显示指定文档：读 Markdown → 转 HTML → 写 help 目录 → 导航。
    ///
    /// 每次打开都重新生成：源文件改动后不需要手工重新构建，
    /// 用户改完 docs 里的 md 直接重新打开就能看到。
    /// </summary>
    private void ShowDocument(HelpDocument? document)
    {
        if (document is null)
        {
            return;
        }

        string helpFolder = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, HelpFolderName);
        Directory.CreateDirectory(helpFolder);

        string sourcePath = ResolveSourcePath(
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, DocsFolderName),
            document.BaseName);

        string markdown;
        if (File.Exists(sourcePath))
        {
            markdown = File.ReadAllText(sourcePath, Encoding.UTF8);
        }
        else
        {
            markdown = document.FallbackMarkdown;
        }

        string html;
        try
        {
            html = MarkdownToHtmlConverter.Convert(markdown, document.Title);
        }
        catch (Exception exception)
        {
            // 转换失败不该让窗口崩掉：给出可见的错误页。
            html = MarkdownToHtmlConverter.Convert(
                "# " + Core.LocalizationService.Get("L.Help.ConvertFailedTitle")
                + "\n\n"
                + Core.LocalizationService.Format("L.Help.ConvertFailedBody", exception.Message),
                Core.LocalizationService.Get("L.Help.ConvertFailedTitle"));
        }

        string target = Path.Combine(helpFolder, document.HtmlFileName);

        try
        {
            File.WriteAllText(target, html, new UTF8Encoding(false));
        }
        catch (IOException exception)
        {
            // 目录只读时仍要能看：直接用内存里的内容导航。
            TbStatus.Text = exception.Message;
            HelpBrowser.NavigateToString(html);
            return;
        }

        TbStatus.Text = string.Empty;

        HelpBrowser.CoreWebView2?.Navigate($"https://{VirtualHost}/{document.HtmlFileName}");
    }

    private void CmbDocument_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_initialized || HelpBrowser.CoreWebView2 is null)
        {
            return;
        }

        ShowDocument(CmbDocument.SelectedItem as HelpDocument);
    }

    private void BtnClose_Click(object sender, RoutedEventArgs e) => Close();
}