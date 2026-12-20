using System.Windows.Input;
using InnerConnect.Core;

namespace InnerConnect.ViewModels;

/// <summary>
/// GroupsViewModel 分片 —— 凭据抽屉的开关。
///
/// 凭据的增删改查在 <see cref="CredentialsViewModel"/>（全局共享的一份），
/// 界面在 <see cref="Views.CredentialsPanel"/>；
/// 这里只负责「抽屉开不开」这一件事。
/// </summary>
public sealed partial class GroupsViewModel : ObservableObject
{
    /// <summary>
    /// 凭据面板的数据源。
    ///
    /// 与「工具 → 凭据管理」窗口共用同一个实例，
    /// 所以两处看到的是同一份内容。
    /// </summary>
    public CredentialsViewModel Credentials => CredentialsViewModel.Shared;

    /// <summary>凭据面板是否展开。</summary>
    public bool IsCredentialPanelVisible
    {
        get => _isCredentialPanelVisible;
        set => Set(ref _isCredentialPanelVisible, value);
    }

    public RelayCommand ShowCredentialPanelCommand { get; }

    public RelayCommand HideCredentialPanelCommand { get; }
}
