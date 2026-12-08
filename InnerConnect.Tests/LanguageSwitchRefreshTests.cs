using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 切换语言后，代码拼出来的文案必须重算。
///
/// ## 背景
///
/// <c>LocalizationService</c> 的约定：<c>DynamicResource</c> 绑定的界面会自动刷新，
/// **用代码算出来的文案必须自己订阅 <c>LanguageChanged</c> 重算**。
/// 漏订阅的后果是静默的——不报错，只是切换语言后那处文案停留在旧语言
/// （主窗口标题就出过这个问题）。
///
/// 这里从源码层面钉住订阅与退订，并钉住分组页那处最容易出错的换算：
/// 筛选值同时是显示文本，语言变了必须把选中项换成新语言的文本，
/// 否则会拿旧语言的「全部系统」去匹配系统类型，列表直接空掉。
/// </summary>
public sealed class LanguageSwitchRefreshTests
{
    /// <summary>必须订阅语言变更的 ViewModel（文件相对路径）。</summary>
    private static readonly string[] MustSubscribe =
    {
        Path.Combine("ViewModels", "MainViewModel.cs"),
        Path.Combine("ViewModels", "DashboardViewModel.cs"),
        Path.Combine("ViewModels", "ScanViewModel.cs"),
        Path.Combine("ViewModels", "PortScanViewModel.cs"),
        Path.Combine("ViewModels", "RemoteViewModel.cs"),
        Path.Combine("ViewModels", "ReportViewModel.cs"),
        Path.Combine("ViewModels", "SecurityAuditViewModel.cs"),
        Path.Combine("ViewModels", "GroupsViewModel.cs"),
        Path.Combine("ViewModels", "AuditViewModel.cs"),
        Path.Combine("ViewModels", "SecurityScanViewModel.cs"),
        Path.Combine("ViewModels", "VulnDatabaseViewModel.cs")
    };

    /// <summary>有 Detach 的必须同时退订，否则静态事件会一直持有 ViewModel。</summary>
    private static readonly string[] MustUnsubscribe =
    {
        Path.Combine("ViewModels", "MainViewModel.cs"),
        Path.Combine("ViewModels", "DashboardViewModel.cs"),
        Path.Combine("ViewModels", "ScanViewModel.cs"),
        Path.Combine("ViewModels", "PortScanViewModel.cs"),
        Path.Combine("ViewModels", "RemoteViewModel.cs"),
        Path.Combine("ViewModels", "GroupsViewModel.cs"),
        Path.Combine("ViewModels", "AuditViewModel.cs"),
        Path.Combine("ViewModels", "SecurityScanViewModel.cs"),
        Path.Combine("ViewModels", "VulnDatabaseViewModel.cs")
    };

    [Fact]
    public void 各页都订阅语言变更()
    {
        List<string> missing = new();

        foreach (string relative in MustSubscribe)
        {
            string source = ReadViewModel(relative);

            if (!source.Contains("LanguageChanged += OnLanguageChanged", StringComparison.Ordinal))
            {
                missing.Add(relative);
            }
        }

        Assert.True(
            missing.Count == 0,
            "以下 ViewModel 没有订阅 LanguageChanged，切换语言后代码文案会停留在旧语言：\n"
            + string.Join("\n", missing));
    }

    [Fact]
    public void 有Detach的页面同时退订()
    {
        List<string> missing = new();

        foreach (string relative in MustUnsubscribe)
        {
            string source = ReadViewModel(relative);

            if (!source.Contains("LanguageChanged -= OnLanguageChanged", StringComparison.Ordinal))
            {
                missing.Add(relative);
            }
        }

        Assert.True(
            missing.Count == 0,
            "以下 ViewModel 订阅了 LanguageChanged 却没在 Detach 里退订：\n"
            + string.Join("\n", missing));
    }

    /// <summary>
    /// 主窗口标题是代码算的，切换语言后必须通知界面重新读取。
    /// </summary>
    [Fact]
    public void 主窗口标题在切换语言后重算()
    {
        string source = ReadViewModel(Path.Combine("ViewModels", "MainViewModel.cs"));

        Assert.Contains("public string Title => Core.ProductInfo.DisplayName", source, StringComparison.Ordinal);
        Assert.Contains("OnPropertyChanged(nameof(Title))", source, StringComparison.Ordinal);
    }

    /// <summary>
    /// 分组页的筛选值同时是显示文本，切换语言时必须换算选中值。
    ///
    /// 只重建下拉框选项是不够的：旧语言的「全部系统」不再等于新的「全部」，
    /// 筛选会拿它去匹配系统类型，列表直接空掉。
    /// </summary>
    [Fact]
    public void 分组筛选选中值在切换语言时换算()
    {
        string main = ReadViewModel(Path.Combine("ViewModels", "GroupsViewModel.cs"));
        string hosts = ReadViewModel(Path.Combine("ViewModels", "GroupsViewModel.hosts.cs"));

        // 语义状态必须记在字段上（重建集合期间绑定会把选中项写回 null）。
        Assert.Contains("_systemFilterIsAll", main, StringComparison.Ordinal);
        Assert.Contains("_expiryFilterIndex", main, StringComparison.Ordinal);

        // 切换时按语义换算，而不是原样保留旧文本。
        Assert.Contains("_systemFilter = wasAllSystems ? AllSystems : previousSystem", main, StringComparison.Ordinal);
        Assert.Contains("_expiryFilter = ExpiryText(expiryIndex)", main, StringComparison.Ordinal);

        // setter 要记录语义状态，否则切换时无从得知原来选的是哪一项。
        Assert.Contains("_systemFilterIsAll = string.Equals(value, AllSystems", hosts, StringComparison.Ordinal);
        Assert.Contains("_expiryFilterIndex = ResolveExpiryIndex(value)", hosts, StringComparison.Ordinal);
    }

    private static string ReadViewModel(string relative)
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, "InnerConnect", relative);
            if (File.Exists(candidate))
            {
                return File.ReadAllText(candidate);
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到源文件：{relative}");
    }
}
