using System;
using System.Collections;
using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace InnerConnect.Converters;

/// <summary>
/// 集合计数 → Visibility。默认 COUNT=0 时显示（用于空状态提示）。
/// 传 ConverterParameter="HasItems" 则反向：有数据时显示。
/// </summary>
public sealed class CountToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        int count = value switch
        {
            null => 0,
            ICollection collection => collection.Count,
            int number => number,
            _ => 0
        };

        bool showWhenEmpty = parameter is not string text
            || !text.Equals("HasItems", StringComparison.OrdinalIgnoreCase);

        bool visible = showWhenEmpty ? count == 0 : count > 0;
        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
