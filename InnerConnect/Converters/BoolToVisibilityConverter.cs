using System;
using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace InnerConnect.Converters;

/// <summary>
/// bool → Visibility。true 显示，false 折叠。
/// 传入 ConverterParameter="Invert"（或 "!"）可反转，用于忙碌时隐藏按钮等场景。
/// </summary>
public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool visible = value is true;
        if (IsInvert(parameter))
        {
            visible = !visible;
        }

        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool result = value is Visibility.Visible;
        return IsInvert(parameter) ? !result : result;
    }

    internal static bool IsInvert(object? parameter) =>
        parameter is string text && (text.Equals("Invert", StringComparison.OrdinalIgnoreCase) || text == "!");
}
