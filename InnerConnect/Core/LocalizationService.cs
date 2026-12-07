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
    private const string LanguageSettingKey = "AppLanguage";

    private static readonly Uri ChineseUri =
        new("pack://application:,,,/InnerConnect;component/Resources/Strings.zh-CN.xaml");

    private static readonly Uri EnglishUri =
        new("pack://application:,,,/InnerConnect;component/Resources/Strings.en-US.xaml");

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
            string? stored = AppServices.Database.GetSetting(LanguageSettingKey);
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

        ResourceDictionary dictionary = new()
        {
            Source = Current == AppLanguage.English ? EnglishUri : ChineseUri
        };

        application.Resources.MergedDictionaries.Add(dictionary);
        _currentDictionary = dictionary;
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
            ResourceDictionary dictionary = new() { Source = language == AppLanguage.English ? EnglishUri : ChineseUri };

            if (App is not null)
            {
                if (_currentDictionary is not null)
                {
                    App.Resources.MergedDictionaries.Remove(_currentDictionary);
                }

                App.Resources.MergedDictionaries.Add(dictionary);
                _currentDictionary = dictionary;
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
                AppServices.Database.SetSetting(LanguageSettingKey, language.ToString());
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

    /// <summary>
    /// 取一条本地化文本（供 C# 代码使用）。
    ///
    /// XAML 里用 <c>{DynamicResource L.Key}</c>；C# 里用 <c>L.Get("L.Key")</c>。
    /// 找不到时返回 <paramref name="fallback"/>（默认为键名本身），
    /// 便于在界面上直接看出漏翻的位置，而不是显示一片空白。
    /// </summary>
    public static string Get(string key, string? fallback = null)
    {
        if (string.IsNullOrEmpty(key))
        {
            return string.Empty;
        }

        // 优先走 Application 的资源字典：那是界面实际在用的那份，
        // 切换语言时也由它统一替换。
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

        // 没有 Application 时（纯逻辑测试、后台线程）退回自行加载的字典。
        // 否则 Get() 只会返回键名，断言文案的测试会集体失败，
        // 而代码里用它拼出来的提示也会变成「L.AdAudit.Status.InvalidPort」。
        string? standalone = TryGetStandalone(key);
        if (standalone is not null)
        {
            return standalone;
        }

        return fallback ?? key;
    }

    /// <summary>
    /// 从独立加载的字典里取值。加载失败时返回 null。
    /// </summary>
    private static string? TryGetStandalone(string key)
    {
        ResourceDictionary? dictionary = _standaloneDictionary;
        if (dictionary is null)
        {
            dictionary = new ResourceDictionary
            {
                Source = Current == AppLanguage.English ? EnglishUri : ChineseUri
            };

            _standaloneDictionary = dictionary;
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

    private static ResourceDictionary? _standaloneDictionary;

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