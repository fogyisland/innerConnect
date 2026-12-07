using System;
using System.Globalization;
using System.Windows.Data;

namespace InnerConnect.Converters;

/// <summary>
/// 扫描类型原值 → 当前语言的显示文本。
///
/// 用于「安全报告」页的类型列与类型下拉框：数据是落库的中文原值
/// （筛选必须按原值匹配），显示要走 <see cref="Services.LocalizationScanTypes"/>。
///
/// 未登记的值原样返回，因此下拉框里那个已经是本地化文案的
/// 「全部类型」项不会被二次处理。
/// </summary>
public sealed class ScanTypeDisplayConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        Services.LocalizationScanTypes.DisplayText(value as string);

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

/// <summary>
/// 系统类型原值 → 当前语言的显示文本。
///
/// 用于主机列表的系统列、系统筛选下拉框与「设置系统类型」右键菜单：
/// <c>HostInfo.SystemType</c> 是会落库的固定取值，不能翻译，
/// 显示要走 <see cref="Services.LocalizationSystemTypes"/>。
///
/// 未登记的值原样返回，因此下拉框里已经是本地化文案的
/// 「全部系统」项不会被二次处理。
/// </summary>
public sealed class SystemTypeDisplayConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        Services.LocalizationSystemTypes.DisplayText(value as string);

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
