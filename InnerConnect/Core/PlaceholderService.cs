using System.Windows;

namespace InnerConnect.Core;

/// <summary>
/// 附加属性：输入框的占位提示文字。
///
/// ## 为什么自己定义而不用现成的
///
/// WPF 的 <see cref="System.Windows.Controls.TextBox"/> 在 .NET 8 上**没有**
/// <c>PlaceholderText</c> 属性（要到更晚的版本才有）。
/// 空搜索框和「没有匹配结果」看起来一模一样，
/// 用户分不清是「还没输入」还是「输入了但没结果」。
///
/// 用附加属性实现的好处：任何输入框都能用，不止搜索框；
/// 文字由各视图按当前语言传进来，切换语言时跟着变。
///
/// 用法：
/// <code>
/// &lt;TextBox Core:PlaceholderService.Placeholder="{DynamicResource L.Groups.Filter.SearchHint}"
///          Text="{Binding SearchText, UpdateSourceTrigger=PropertyChanged}"/&gt;
/// </code>
/// </summary>
public static class PlaceholderService
{
    /// <summary>占位提示文字。</summary>
    public static readonly DependencyProperty PlaceholderProperty = DependencyProperty.RegisterAttached(
        "Placeholder",
        typeof(string),
        typeof(PlaceholderService),
        new PropertyMetadata(string.Empty));

    public static string GetPlaceholder(DependencyObject element) =>
        (string)element.GetValue(PlaceholderProperty);

    public static void SetPlaceholder(DependencyObject element, string value) =>
        element.SetValue(PlaceholderProperty, value);

    /// <summary>
    /// 标记「这是一个搜索框」。
    ///
    /// 由主题里的 SearchBox 样式统一置位，因此**所有**搜索框自动支持
    /// Ctrl+F 定位，不用在每个视图里手工登记一遍。
    /// </summary>
    public static readonly DependencyProperty IsSearchBoxProperty = DependencyProperty.RegisterAttached(
        "IsSearchBox",
        typeof(bool),
        typeof(PlaceholderService),
        new PropertyMetadata(false));

    public static bool GetIsSearchBox(DependencyObject element) =>
        (bool)element.GetValue(IsSearchBoxProperty);

    public static void SetIsSearchBox(DependencyObject element, bool value) =>
        element.SetValue(IsSearchBoxProperty, value);
}
