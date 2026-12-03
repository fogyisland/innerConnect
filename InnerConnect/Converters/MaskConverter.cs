using System;
using System.Globalization;
using System.Windows.Data;

namespace InnerConnect.Converters;

/// <summary>
/// 把密码掩码显示为固定长度的圆点，避免明文出现在表格中。
/// </summary>
public sealed class MaskConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        string text = value as string ?? string.Empty;
        if (text.Length == 0)
        {
            return string.Empty;
        }

        // 固定返回 8 个圆点，不暴露真实长度。
        return new string('●', 8);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}