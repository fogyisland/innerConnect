using System;
using System.Globalization;
using System.Windows.Data;

namespace InnerConnect.Converters;

/// <summary>bool 取反。用于忙碌时禁用按钮：IsEnabled="{Binding IsBusy, Converter={StaticResource InverseBool}}"</summary>
public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is not true;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is not true;
}
