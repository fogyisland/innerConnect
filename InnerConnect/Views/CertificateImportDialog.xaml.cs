using System;
using System.Windows;
using InnerConnect.Services;

namespace InnerConnect.Views;

/// <summary>
/// 证书导入确认窗口。
///
/// 从 <see cref="RdpCredentialWindow"/> 打开，只做两件事：
/// 显示证书信息让用户确认，然后导入「当前用户 → 受信任的根」。
///
/// 安全约束：
/// - 必须用户点「确认导入」才动手，不允许静默信任；
/// - 只写入 CurrentUser 存储，不碰 LocalMachine（后者影响全机所有用户且需管理员）；
/// - 自签证书额外提示风险。
/// </summary>
public partial class CertificateImportDialog : Window
{
    private readonly CertificateImportService _service = new();
    private readonly string _path;
    private CertificateInfo? _info;

    public CertificateImportDialog(string certificatePath)
    {
        InitializeComponent();

        _path = certificatePath;

        Title = Core.LocalizationService.Get("L.CertImport.Title");
        TbFile.Text = certificatePath;

        LoadInfo();
    }

    /// <summary>导入结果；用户取消时为 null。</summary>
    public CertificateImportOutcome? Outcome { get; private set; }

    private void LoadInfo()
    {
        _info = _service.Read(_path, null);

        if (_info is null)
        {
            // PFX 需要密码，第一次读失败时提示用户填密码。
            ShowPfxPasswordHint();
            return;
        }

        RenderInfo(_info);
    }

    private void ShowPfxPasswordHint()
    {
        TbSubject.Text = Core.LocalizationService.Get("L.CertImport.Unreadable");
        TbIssuer.Text = "—";
        TbValid.Text = "—";
        TbThumbprint.Text = "—";
        TbRisk.Text = Core.LocalizationService.Get("L.CertImport.PfxHint");
        TbRisk.Visibility = Visibility.Visible;
        BtnImport.IsEnabled = false;
        PfxPanel.Visibility = Visibility.Visible;
    }

    private void RenderInfo(CertificateInfo info)
    {
        TbSubject.Text = info.Subject;
        TbIssuer.Text = info.Issuer;
        TbThumbprint.Text = info.Thumbprint;

        string validity = Core.LocalizationService.Format(
            "L.CertImport.ValidityRange",
            info.NotBefore.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
            info.NotAfter.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture));

        if (info.IsExpired)
        {
            validity += Core.LocalizationService.Get("L.CertImport.Expired");
        }
        else if (info.IsNotYetValid)
        {
            validity += Core.LocalizationService.Get("L.CertImport.NotYetValid");
        }

        TbValid.Text = validity;

        // 风险提示要具体，不能只是"注意安全"。
        string risk = string.Empty;

        if (info.IsExpired)
        {
            risk = Core.LocalizationService.Get("L.CertImport.RiskExpired");
        }
        else if (CertificateImportService.IsSelfSigned(info))
        {
            risk = Core.LocalizationService.Get("L.CertImport.RiskSelfSigned");
        }
        else if (info.AlreadyTrusted)
        {
            risk = Core.LocalizationService.Get("L.CertImport.RiskAlreadyTrusted");
        }

        TbRisk.Text = risk;
        TbRisk.Visibility = risk.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        TbRiskBorder.Visibility = TbRisk.Visibility;

        BtnImport.IsEnabled = !info.IsExpired && !info.AlreadyTrusted;
        BtnImport.Content = Core.LocalizationService.Get(info.AlreadyTrusted
            ? "L.CertImport.AlreadyTrusted"
            : "L.CertImport.ConfirmImport");
        PfxPanel.Visibility = Visibility.Collapsed;
    }

    private void BtnReadPfx_Click(object sender, RoutedEventArgs e)
    {
        CertificateInfo? info = _service.Read(_path, PbPfxPassword.Password);

        if (info is null)
        {
            MessageBox.Show(this,
                Core.LocalizationService.Get("L.CertImport.ReadFailed"),
                Core.LocalizationService.Get("L.CertImport.ReadFailedTitle"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _info = info;
        RenderInfo(info);
    }

    private void BtnImport_Click(object sender, RoutedEventArgs e)
    {
        string? password = PfxPanel.Visibility == Visibility.Visible
            ? PbPfxPassword.Password
            : null;

        Outcome = _service.ImportToTrustedRoot(_path, password);
        PbPfxPassword.Clear();

        DialogResult = true;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        PbPfxPassword.Clear();
        DialogResult = false;
    }
}