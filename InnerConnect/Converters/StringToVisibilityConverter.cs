using System;
using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace InnerConnect.Converters;

/// <summary>非空字符串 → Visible，空字符串 → Collapsed。</summary>
public sealed class StringToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is string text && text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}