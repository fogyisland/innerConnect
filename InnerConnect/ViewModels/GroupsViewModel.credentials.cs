using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Views;

namespace InnerConnect.ViewModels;

/// <summary>
/// 功能四：固定分组管理 + 系统类型过滤 + 分页浏览 + 批量连接入口。

/// </summary>
/// <summary>
/// GroupsViewModel 分片 —— 凭据管理：属性、命令与增删改查。
/// </summary>
public sealed partial class GroupsViewModel : ObservableObject
{
    public ObservableCollection<CredentialEntry> Credentials => _credentials;

    public CredentialEntry? SelectedCredential
    {
        get => _selectedCredential;
        set
        {
            if (Set(ref _selectedCredential, value))
            {
                EditCredentialCommand.RaiseCanExecuteChanged();
                DeleteCredentialCommand.RaiseCanExecuteChanged();
            }
        }
    }

    /// <summary>凭据面板是否展开。</summary>
    public bool IsCredentialPanelVisible
    {
        get => _isCredentialPanelVisible;
        set => Set(ref _isCredentialPanelVisible, value);
    }

    public RelayCommand AddCredentialCommand { get; }

    public RelayCommand EditCredentialCommand { get; }

    public RelayCommand DeleteCredentialCommand { get; }

    public RelayCommand ShowCredentialPanelCommand { get; }

    public RelayCommand HideCredentialPanelCommand { get; }

    private void LoadCredentials()
    {
        _credentials.Clear();
        foreach (CredentialEntry entry in AppServices.Credentials.GetAll())
        {
            _credentials.Add(entry);
        }

        SelectedCredential = _credentials.FirstOrDefault();
    }

    private void AddCredential()
    {
        CredentialEditorWindow window = new(null) { Owner = Application.Current.MainWindow };
        if (window.ShowDialog() != true || window.Result is null)
        {
            return;
        }

        if (AppServices.Credentials.Save(window.Result, out string error))
        {
            StatusMessage = $"已保存凭据：{window.Result.Name}";
            LoadCredentials();
        }
        else
        {
            MessageBox.Show(error, "保存失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void EditCredential()
    {
        if (SelectedCredential is null)
        {
            return;
        }

        CredentialEditorWindow window = new(SelectedCredentialForEdit())
        {
            Owner = Application.Current.MainWindow
        };
        if (window.ShowDialog() != true || window.Result is null)
        {
            return;
        }

        if (AppServices.Credentials.Save(window.Result, out string error))
        {
            StatusMessage = $"已更新凭据：{window.Result.Name}";
            LoadCredentials();
        }
        else
        {
            MessageBox.Show(error, "保存失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    /// <summary>
    /// 打开编辑框前按需解密密码。
    /// 列表加载不解密（避免把所有明文都拉进内存），编辑才是真正需要明文的时刻。
    /// </summary>
    private CredentialEntry? SelectedCredentialForEdit()
    {
        if (SelectedCredential is null)
        {
            return null;
        }

        AppServices.Credentials.EnsurePassword(SelectedCredential);
        return SelectedCredential.Clone();
    }

    private void DeleteCredential()
    {
        if (SelectedCredential is null)
        {
            return;
        }

        MessageBoxResult confirm = MessageBox.Show(
            $"确定删除凭据“{SelectedCredential.Name}”吗？此操作不可撤销。",
            "确认删除", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            AppServices.Credentials.Delete(SelectedCredential.Id);
            StatusMessage = "凭据已删除。";
            LoadCredentials();
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, "删除失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

}
