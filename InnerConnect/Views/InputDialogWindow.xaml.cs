using System.Windows;

namespace InnerConnect.Views;

/// <summary>
/// 通用单行文本输入对话框（用于新增/重命名分组）。
/// </summary>
public partial class InputDialogWindow : Window
{
    public InputDialogWindow(string title, string prompt, string initialValue)
    {
        InitializeComponent();
        Title = title;
        TbPrompt.Text = prompt;
        TbValue.Text = initialValue;
        TbValue.SelectAll();
    }

    public string ResultText { get; private set; } = string.Empty;

    private void BtnOk_Click(object sender, RoutedEventArgs e)
    {
        ResultText = TbValue.Text.Trim();
        DialogResult = true;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }
}
