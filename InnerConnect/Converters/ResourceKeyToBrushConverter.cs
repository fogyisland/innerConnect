using System;
using System.Globalization;
using System.Windows;
using System.Windows.Data;

// UseWindowsForms 会引入 System.Drawing 的同名类型，这里显式消歧。
using MediaBrush = System.Windows.Media.Brush;
using MediaBrushes = System.Windows.Media.Brushes;

namespace InnerConnect.Converters;

/// <summary>
/// 资源键名 → 画刷。
///
/// 让 ViewModel 只携带一个字符串键（如 "BrushDanger"），
/// 实际颜色仍由 Themes/Tokens.xaml 统一管理：换主题时不需要改 ViewModel。
/// 查不到时返回中性灰，不抛异常——一个配色键写错不该让整页崩掉。
/// </summary>
public sealed class ResourceKeyToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not string key || string.IsNullOrWhiteSpace(key))
        {
            return MediaBrushes.Transparent;
        }

        // FrameworkElement 才有 FindResource；转换器拿不到元素时退回 Application 资源。
        object? resource = Application.Current?.TryFindResource(key);
        if (resource is MediaBrush brush)
        {
            return brush;
        }

        // 键写错时给一个显眼的灰，而不是静默透明——否则色条会凭空消失，
        // 排查时看不出是"没数据"还是"资源名拼错了"。
        return MediaBrushes.Gray;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
