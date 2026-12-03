using System;
using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace InnerConnect.Converters;

/// <summary>
/// int 索引 → Visibility：索引为 0 时显示，其余隐藏。
/// 用于“选择自定义输入”时才展示提示文本。
/// </summary>
public sealed class IndexToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is int index && index == 0 ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}