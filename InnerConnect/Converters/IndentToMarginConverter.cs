using System;
using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace InnerConnect.Converters;

/// <summary>
/// 把缩进宽度（像素）转换为左边距 Thickness，用于多级分组列表。
/// 输入 0 → 无边距；输入 16 → 左侧缩进 16 像素。
/// </summary>
public sealed class IndentToMarginConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        double indent = value switch
        {
            double number => number,
            int integer => integer,
            _ => 0
        };

        return new Thickness(indent, 0, 0, 0);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}