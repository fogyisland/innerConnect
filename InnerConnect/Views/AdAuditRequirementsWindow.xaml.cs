using System.Windows;
using System.Windows.Input;

namespace InnerConnect.Views;

/// <summary>
/// AD 活动目录问题审计的配置与权限要求说明窗口。
/// </summary>
public partial class AdAuditRequirementsWindow : Window
{
    public AdAuditRequirementsWindow()
    {
        InitializeComponent();
    }

    private void BtnClose_OnClick(object sender, RoutedEventArgs e) => Close();

    private void Window_OnKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            Close();
        }
    }
}
