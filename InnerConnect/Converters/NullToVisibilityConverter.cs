using System;
using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace InnerConnect.Converters;

/// <summary>
/// 对象 → Visibility。有值显示，null（或空字符串）折叠。
///
/// 传入 ConverterParameter="Invert"（或 "!"）可反转。
///
/// ## 为什么不能直接用 BoolToVisibility
///
/// <c>BoolToVisibility</c> 判的是 <c>value is true</c>，
/// 传进去一个引用类型（报告记录、选中的主机……）恒为 false，
/// 于是绑定的那一块**永远折叠**，看起来像功能没做。
///
/// 这类「有没有选中东西」的判断与「是真是假」不是一回事，
/// 硬套 bool 转换器是「界面某块永远不出现」这类故障的常见来源。
/// </summary>
public sealed class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool visible = value switch
        {
            null => false,
            string text => !string.IsNullOrEmpty(text),
            _ => true
        };

        if (BoolToVisibilityConverter.IsInvert(parameter))
        {
            visible = !visible;
        }

        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool result = value is Visibility.Visible;
        return BoolToVisibilityConverter.IsInvert(parameter) ? !result : result;
    }
}
