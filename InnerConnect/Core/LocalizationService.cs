using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Windows;

namespace InnerConnect.Core;

/// <summary>
/// 支持的语言。
/// </summary>
public enum AppLanguage
{
    /// <summary>简体中文（默认）。</summary>
    ChineseSimplified,

    /// <summary>English。</summary>
    English
}

/// <summary>
/// 界面语言服务：切换资源字典、持久化选择、通知界面刷新。
///
/// ## 为什么用资源字典而不是 .resx
///
/// WPF 的 <c>{StaticResource Key}</c> 与 <c>{DynamicResource Key}</c> 直接吃
/// 资源字典，XAML 里改起来最省事；而 .resx 需要额外的强类型包装与
/// x:Static 绑定，XAML 侧的写法会变复杂。
///
/// 这里用 <c>DynamicResource</c>：切换语言时不需要重建窗口，
/// 已打开的界面会立即刷新。StaticResource 只在加载时解析一次，
/// 必须重启程序才能生效——那对用户体验来说等于没做。
///
/// ## 键名规范
///
/// <c>L.区域.名称</c>，例如：
///   L.Menu.File
///   L.Tab.Dashboard
///   L.Button.Save
///
/// 统一的 <c>L.</c> 前缀便于在 XAML 里一眼分辨「这是要翻译的文字」，
/// 也便于用脚本扫描漏翻的地方。
/// </summary>
public static class LocalizationService
{
    private const string LanguageSection = "App";
    private const string LanguageKey = "Language";

    /// <summary>
    /// 语言包的资源地址。
    ///
    /// ## 为什么用 Uri 而不是字符串
    ///
    /// WPF 的 pack URI 必须是绝对 Uri，直接给字符串会在
    /// <c>ResourceDictionary.Source</c> 上抛异常。
    ///
    /// ## 为什么是惰性的
    ///
    /// 静态字段初始化时构造 Uri 会在测试宿主进程里抛
    /// <c>UriFormatException</c>（测试程序集不是名为 InnerConnect 的
    /// WPF 应用，pack:// 路径解析不了）。那会让整个类型不可用，
    /// 所有用到它的测试一起崩。
    ///
    /// 所以改成方法里构造，并容错：拿不到资源时退回中文默认值，
    /// 而不是让整个类型崩掉。
    /// </summary>
    private static Uri? BuildResourceUri(AppLanguage language)
    {
        string path = language == AppLanguage.English
            ? "pack://application:,,,/InnerConnect;component/Resources/Strings.en-US.xaml"
            : "pack://application:,,,/InnerConnect;component/Resources/Strings.zh-CN.xaml";

        try
        {
            return new Uri(path, UriKind.Absolute);
        }
        catch (UriFormatException exception)
        {
            System.Diagnostics.Debug.WriteLine("构造语言包地址失败：" + exception.Message);
            return null;
        }
    }

    /// <summary>
    /// 按语言新建一份语言字典。地址不可用时返回 null。
    /// </summary>
    private static ResourceDictionary? CreateDictionary(AppLanguage language)
    {
        Uri? uri = BuildResourceUri(language);
        if (uri is null)
        {
            return null;
        }

        try
        {
            return new ResourceDictionary { Source = uri };
        }
        catch (Exception exception)
        {
            System.Diagnostics.Debug.WriteLine("加载语言包失败：" + exception.Message);
            return null;
        }
    }

    private static Application? App => Application.Current;

    private static ResourceDictionary? _currentDictionary;

    /// <summary>当前语言。</summary>
    public static AppLanguage Current { get; private set; } = AppLanguage.ChineseSimplified;

    /// <summary>语言变更事件（供需要重新生成文案的 ViewModel 订阅）。</summary>
    public static event Action? LanguageChanged;

    /// <summary>
    /// 从设置里读取上次选择的语言并应用。
    ///
    /// 必须在创建主窗口之前调用，否则窗口会用默认语言加载后再被切走，
    /// 用户会看到一闪而过的中文界面。
    /// </summary>
    public static void InitializeFromSettings()
    {
        AppLanguage language = AppLanguage.ChineseSimplified;

        try
        {
            string? stored = AppServices.Config.Get(LanguageSection, LanguageKey);
            if (!string.IsNullOrWhiteSpace(stored)
                && Enum.TryParse(stored, ignoreCase: true, out AppLanguage parsed))
            {
                language = parsed;
            }
        }
        catch (Exception exception)
        {
            // 读设置失败不该阻止程序启动，回落到中文即可。
            System.Diagnostics.Debug.WriteLine("读取语言设置失败：" + exception.Message);
        }

        Apply(language, persist: false);
    }

    /// <summary>
    /// 确保语言字典已加载。没有加载时按当前语言装一次。
    ///
    /// ## 为什么需要这个兜底
    ///
    /// <see cref="InitializeFromSettings"/> 只在程序启动时调用。
    /// 但界面也可能在其它场景下被创建（设计器、单元测试、诊断工具），
    /// 那时字典还没装，所有 DynamicResource 都会解析失败、
    /// 界面显示成一堆 <c>L.Tab.Dashboard</c> 这样的键名。
    ///
    /// 这里做一个幂等的兜底：已加载就什么都不做。
    /// </summary>
    public static void EnsureLoaded()
    {
        if (_currentDictionary is not null && App is not null
            && App.Resources.MergedDictionaries.Contains(_currentDictionary))
        {
            return;
        }

        Apply(Current, persist: false);
    }

    /// <summary>
    /// 装入语言字典到指定 Application（测试环境用）。
    ///
    /// 单元测试里没有真正的 App 启动流程，字典不会自动加载，
    /// 此时 <see cref="Get"/> 只会返回键名——断言「文案包含某个词」
    /// 就会失败。这里让测试显式装一次。
    /// </summary>
    public static void LoadInto(Application application)
    {
        if (application is null)
        {
            return;
        }

        ResourceDictionary? dictionary = CreateDictionary(Current);
        if (dictionary is null)
        {
            return;
        }

        application.Resources.MergedDictionaries.Add(dictionary);

        // 记为「本服务管理的字典」：Get() 优先从这里取，
        // 保证 C# 侧取到的文案与界面显示的始终一致。
        lock (DictionaryGate)
        {
            _managedDictionary = dictionary;
        }
    }

    /// <summary>
    /// 切换语言并立即生效。
    ///
    /// 资源字典替换后，所有用 <c>DynamicResource</c> 绑定的界面会自动刷新；
    /// 用代码拼出来的文案（如报告正文、提示语）需要订阅
    /// <see cref="LanguageChanged"/> 自行重算。
    /// </summary>
    public static void SetLanguage(AppLanguage language)
    {
        if (Current == language && _currentDictionary is not null)
        {
            return;
        }

        Apply(language, persist: true);
    }

    private static void Apply(AppLanguage language, bool persist)
    {
        try
        {
            ResourceDictionary? dictionary = CreateDictionary(language);
            if (dictionary is null)
            {
                System.Diagnostics.Debug.WriteLine("语言包不可用，保留当前语言。");
                return;
            }

            if (App is not null)
            {
                if (_currentDictionary is not null)
                {
                    App.Resources.MergedDictionaries.Remove(_currentDictionary);
                }

                App.Resources.MergedDictionaries.Add(dictionary);

                lock (DictionaryGate)
                {
                    _currentDictionary = dictionary;

                    // 同步「本服务管理的字典」：Get() 优先从这里取，
                    // 保证 C# 侧拼出的文案与界面显示的一致。
                    _managedDictionary = dictionary;
                }
            }

            Current = language;

            // 让 .NET 的日期/数字格式也跟着变，避免「2026-12-07」配英文界面。
            CultureInfo culture = language == AppLanguage.English
                ? new CultureInfo("en-US")
                : new CultureInfo("zh-CN");

            CultureInfo.DefaultThreadCurrentCulture = culture;
            CultureInfo.DefaultThreadCurrentUICulture = culture;
            System.Threading.Thread.CurrentThread.CurrentCulture = culture;
            System.Threading.Thread.CurrentThread.CurrentUICulture = culture;

            if (persist)
            {
                AppServices.Config.Set(LanguageSection, LanguageKey, language.ToString());
            }

            if (persist)
            {
                LanguageChanged?.Invoke();
            }

            // DataGrid 列头不在可视化树里，DynamicResource 不会刷新它们。
            // 这里统一重设一次，各视图只要在构造时登记过列头即可。
            LocalizedColumns.RefreshAll();
        }
        catch (Exception exception)
        {
            System.Diagnostics.Debug.WriteLine("应用语言失败：" + exception.Message);
        }
    }

    /// <summary>本服务管理的字典：界面实际使用的就是这份。</summary>
    private static ResourceDictionary? _managedDictionary;

    private static ResourceDictionary? _standaloneDictionary;

    /// <summary>
    /// 保护静态字典状态。
    ///
    /// ## 为什么需要锁
    ///
    /// 测试是并行执行的：UI 类在 STA 线程上调用 LoadInto，
    /// 逻辑类在别的线程上调 Get()。两边同时读写
    /// <see cref="_managedDictionary"/> 会出现竞态——
    /// 表现是断言时好时坏（同一个测试单跑通过、全量跑偶发失败），
    /// 极难排查。
    ///
    /// 锁的粒度是「取一个值」，很短，不会影响界面响应。
    /// </summary>
    private static readonly object DictionaryGate = new();

    /// <summary>
    /// 取一条本地化文本（供 C# 代码使用）。
    ///
    /// XAML 里用 <c>{DynamicResource L.Key}</c>；C# 里用 <c>L.Get("L.Key")</c>。
    /// 找不到时返回 <paramref name="fallback"/>（默认为键名本身），
    /// 便于在界面上直接看出漏翻的位置，而不是显示一片空白。
    ///
    /// ## 取值来源的优先级
    ///
    /// 1. 本服务自己管理的字典（<see cref="LoadInto"/> 装上的那份）——
    ///    它与界面实际显示的始终一致。
    /// 2. Application 的资源字典。
    /// 3. 自行加载的字典（没有 Application 时）。
    ///
    /// ## 为什么不直接用 Application.TryFindResource
    ///
    /// WPF 的 Application 是进程级单例。在单元测试里，
    /// STA 线程创建的 Application 可能带着另一种语言的字典
    /// （某个测试切过语言后没切回来），此时 Get() 返回的文案
    /// 与界面显示的不一致，断言就会莫名其妙地失败。
    /// </summary>
    public static string Get(string key, string? fallback = null)
    {
        if (string.IsNullOrEmpty(key))
        {
            return string.Empty;
        }

        lock (DictionaryGate)
        {
            // 1. 本服务管理的字典（界面用的就是这份）。
            string? managed = TryGetFrom(_managedDictionary, key);
            if (managed is not null)
            {
                return managed;
            }

            // 2. Application 的资源字典。
            try
            {
                object? value = App?.TryFindResource(key);
                if (value is string text && text.Length > 0)
                {
                    return text;
                }
            }
            catch (Exception exception)
            {
                System.Diagnostics.Debug.WriteLine($"读取资源 {key} 失败：" + exception.Message);
            }

            // 3. 自行加载（没有 Application 时）。
            string? standalone = TryGetStandalone(key);
            if (standalone is not null)
            {
                return standalone;
            }
        }

        return fallback ?? key;
    }

    /// <summary>从指定字典里取值，取不到返回 null。</summary>
    private static string? TryGetFrom(ResourceDictionary? dictionary, string key)
    {
        if (dictionary is null)
        {
            return null;
        }

        try
        {
            return dictionary[key] as string;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// 从独立加载的字典里取值。加载失败时返回 null。
    /// </summary>
    private static string? TryGetStandalone(string key)
    {
        ResourceDictionary? dictionary = _standaloneDictionary;
        if (dictionary is null)
        {
            dictionary = CreateDictionary(Current);
            _standaloneDictionary = dictionary;
        }

        return TryGetFrom(dictionary, key);
    }

    /// <summary>
    /// 取模块名的显示文本（随语言变化）。
    ///
    /// ## 为什么需要单独的映射
    ///
    /// 安全检测的模块名（"基线"、"证书"、"暴露面"…）是**中文业务数据**：
    /// 它们直接进入 PDF 报告的表格，也用于界面筛选。
    /// 翻译它们会让两处同时失效——
    /// 报告里的模块列变成英文、筛选按中文匹配却匹配不到英文结果。
    ///
    /// 所以：模块名保持中文原值，界面显示时用这个映射转换。
    /// 报告里也用这个映射显示，但**筛选与分组仍按原值**。
    /// </summary>
    public static string GetModuleDisplayText(string module) =>
        Services.LocalizationModules.DisplayText(module);

    /// <summary>
    /// 带格式参数的本地化文本。
    ///
    /// 资源里的写法：<c>共 {0} 台主机</c> / <c>{0} hosts in total</c>。
    /// 参数顺序必须一致，否则英文语序会导致占位错位。
    /// </summary>
    public static string Format(string key, params object?[] args)
    {
        string template = Get(key);

        try
        {
            return string.Format(template, args);
        }
        catch (FormatException)
        {
            // 资源文件里占位符写错时不要崩，返回原文让人能看出问题。
            return template;
        }
    }

    /// <summary>
    /// 当前语言是否是英文。供确实需要分支的地方使用（例如报告排版）。
    /// </summary>
    public static bool IsEnglish => Current == AppLanguage.English;
}

/// <summary>
/// 语言显示名（设置页下拉框用）。
/// </summary>
public static class AppLanguageNames
{
    /// <summary>
    /// 语言名**不用翻译**：中文用户看到「English」才知道那是英文选项，
    /// 英文用户看到「中文」才知道那是中文选项。用当前语言翻译语言名
    /// 反而会让人找不到自己要的那一项。
    /// </summary>
    public static IReadOnlyList<LanguageOption> All { get; } = new List<LanguageOption>
    {
        new() { Language = AppLanguage.ChineseSimplified, DisplayName = "中文（简体）" },
        new() { Language = AppLanguage.English, DisplayName = "English" }
    };

    public static string DisplayNameOf(AppLanguage language) =>
        All.FirstOrDefault(item => item.Language == language)?.DisplayName ?? "中文（简体）";
}

/// <summary>一个语言选项。</summary>
public sealed class LanguageOption
{
    public AppLanguage Language { get; init; }

    public string DisplayName { get; init; } = string.Empty;

    public override string ToString() => DisplayName;
}