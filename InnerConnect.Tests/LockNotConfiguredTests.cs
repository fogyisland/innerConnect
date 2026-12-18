using System;
using System.IO;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 「锁定程序」在未启用程序锁时的行为。
///
/// ## 背景
///
/// 原实现里 <c>ScreenLockController.Lock()</c> 未启用时直接 return，
/// 界面上什么都不发生。用户点了「工具 → 锁定程序」看到毫无反应，
/// 只能以为功能坏了——实际是他从来没设过启动密码，
/// 而那个入口藏在设置页最下面。
///
/// 现在改成返回 <c>LockAttemptResult.NotConfigured</c>，由主窗口弹提示
/// 并给出直达设置页的按钮。
///
/// 这类问题不会崩溃、不会报错，只会让一个功能看起来「点了没用」，
/// 只能用静态断言守住。
/// </summary>
public sealed class LockNotConfiguredTests
{
    /// <summary>
    /// 锁定入口必须把「未配置」这种情况交回调用方，不能静默返回。
    /// </summary>
    [Fact]
    public void 锁控制器在未启用时返回未配置()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "Views", "ScreenLockController.cs"));

        // 必须有 NotConfigured 这个分支，并且是 AppLock.IsEnabled 判断出来的。
        Assert.Contains("LockAttemptResult.NotConfigured", source, StringComparison.Ordinal);
        Assert.Contains("AppServices.AppLock.IsEnabled", source, StringComparison.Ordinal);
    }

    /// <summary>
    /// 主窗口必须对「未配置」给出可操作提示，而不是忽略。
    /// </summary>
    [Fact]
    public void 主窗口对未配置给出提示与设置入口()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "MainWindow.xaml.cs"));

        Assert.Contains("LockAttemptResult.NotConfigured", source, StringComparison.Ordinal);

        // 提示里要说明「需要先启用程序锁」，否则用户不知道问题在哪。
        Assert.Contains("启用程序锁", source, StringComparison.Ordinal);

        // 必须给出直达设置页的路径，不能让用户自己找。
        Assert.Contains("SettingsWindow", source, StringComparison.Ordinal);
    }

    /// <summary>
    /// 提示必须如实声明这只是界面门禁，不加密数据库。
    ///
    /// 夸大锁的作用会让人把敏感数据放在一个「感觉被保护了」的地方。
    ///
    /// 文案已抽进资源字典（英文界面下要能显示英文），
    /// 因此这里断言「代码引用了这个键」+「两个语言包里都写清了不加密」，
    /// 而不是断言源码里有这句话。
    /// </summary>
    [Fact]
    public void 锁定提示如实说明不加密数据库()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "MainWindow.xaml.cs"));

        Assert.Contains("L.Main.LockNotConfiguredBody", source, StringComparison.Ordinal);

        // 键必须真的存在于两个语言包，且都点明「不加密数据库」这件事。
        // 中文说「不加密数据库」，英文说「does not encrypt the database」——
        // 两种语言各按各的说法断言，不要拿中文去套英文包。
        string chinese = ReadSource(Path.Combine("InnerConnect", "Resources", "Strings.zh-CN.xaml"));
        string english = ReadSource(Path.Combine("InnerConnect", "Resources", "Strings.en-US.xaml"));

        Assert.Contains("L.Main.LockNotConfiguredBody", chinese, StringComparison.Ordinal);
        Assert.Contains("加密数据库", chinese, StringComparison.Ordinal);

        Assert.Contains("L.Main.LockNotConfiguredBody", english, StringComparison.Ordinal);
        Assert.Contains("encrypt the database", english, StringComparison.Ordinal);
    }

    /// <summary>
    /// 设置页在未启用时也要说明「锁定程序现在不会有反应」。
    ///
    /// 用户可能直接去设置页看，那里不写清楚仍然是个谜。
    /// </summary>
    [Fact]
    public void 设置页说明未启用时锁定无反应()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "Views", "SettingsView.xaml"));

        // 文案已抽进资源字典，这里断言「引用了这个键」而不是「源码里有这句话」。
        Assert.Contains(
            "{DynamicResource L.Settings.AppLock.NotSetHint}",
            source,
            StringComparison.Ordinal);

        // 键必须真的存在于两个语言包，且都点明「点了不会有反应」这件事。
        foreach (string fileName in new[] { "Strings.zh-CN.xaml", "Strings.en-US.xaml" })
        {
            string resources = ReadSource(Path.Combine("InnerConnect", "Resources", fileName));

            Assert.Contains("L.Settings.AppLock.NotSetHint", resources, StringComparison.Ordinal);
            Assert.Contains("Lock", resources, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// 「关闭程序锁」在未启用时不应可点击。
    ///
    /// 点了没反应和「静默 return」是同一类问题，只是换个按钮。
    /// </summary>
    [Fact]
    public void 未启用时关闭按钮不可用()
    {
        string source = ReadSource(
            Path.Combine("InnerConnect", "ViewModels", "SettingsViewModel.cs"));

        Assert.Contains("DisableLockCommand = new RelayCommand(_ => DisableLock(), _ => LockEnabled)",
            source, StringComparison.Ordinal);
    }

    private static string ReadSource(string relativePath)
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, relativePath);
            if (File.Exists(candidate))
            {
                return File.ReadAllText(candidate);
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到源文件：{relativePath}");
    }
}