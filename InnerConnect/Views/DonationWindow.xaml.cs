using System.Windows;
using InnerConnect.Core;

namespace InnerConnect.Views;

/// <summary>
/// 捐赠窗口：展示收款码与金额提示。
///
/// ## 关于「大额打赏会报警」这类文案
///
/// 个人无法通过「报警」处理打赏，也无法执行任何形式的惩罚，
/// 写在界面上属于**无法履行的承诺**，法律上站不住脚，
/// 还可能被理解为恐吓性表述。因此这里改成如实说明：
/// 只接受小额、大额请先联系确认、谨防冒充。
///
/// 这样既挡住了大额转账，也不会留下把柄。
/// </summary>
public partial class DonationWindow : Window
{
    public DonationWindow()
    {
        InitializeComponent();

        // 联系方式从统一的产品信息取，避免与关于窗口出现两个不同的邮箱。
        TbContact.Text = ProductInfo.AuthorEmail;
    }

    private void BtnClose_Click(object sender, RoutedEventArgs e) => Close();
}