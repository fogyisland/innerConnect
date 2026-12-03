using System;
using System.Globalization;
using System.Windows;

namespace RdpEmbedDemo;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        RdpPanel.StatusChanged += message => StatusText.Text = message;
    }

    private void BtnConnect_Click(object sender, RoutedEventArgs e)
    {
        string address = HostBox.Text.Trim();
        if (address.Length == 0)
        {
            MessageBox.Show("请输入主机地址。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(PortBox.Text, NumberStyles.None, CultureInfo.InvariantCulture, out int port)
            || port is < 1 or > 65535)
        {
            MessageBox.Show("端口无效。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        try
        {
            int sessionWidth = Math.Clamp((int)RdpPanel.ActualWidth, 640, 1920);
            int sessionHeight = Math.Clamp((int)RdpPanel.ActualHeight, 360, 1200);
            RdpPanel.Connect(address, port, PathBox.Text, sessionWidth, sessionHeight);
        }
        catch (Exception exception)
        {
            StatusText.Text = "嵌入失败：" + exception.Message;
            MessageBox.Show(exception.Message, "嵌入失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void BtnDisconnect_Click(object sender, RoutedEventArgs e)
    {
        RdpPanel.Disconnect();
    }

    protected override void OnClosed(EventArgs e)
    {
        RdpPanel.Disconnect();
        base.OnClosed(e);
    }
}
