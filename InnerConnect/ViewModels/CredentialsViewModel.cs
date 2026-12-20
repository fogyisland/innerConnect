using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Models;
using InnerConnect.Views;

namespace InnerConnect.ViewModels;

/// <summary>
/// 凭据管理：列表、增删改、状态提示。
///
/// 这个 ViewModel 是**全局共享**的一份：
/// 分组管理页右侧的凭据抽屉，和「工具 → 凭据管理」弹出的窗口，
/// 引用的是同一个实例——两处看到的是同一份内容，
/// 在一处改了，另一处立刻同步（不用手动刷新）。
///
/// 界面部分在 <see cref="CredentialsPanel"/>，两处都嵌它，
/// 因此「同一份内容」不只是数据相同，界面也是同一套。
/// </summary>
public sealed class CredentialsViewModel : ObservableObject
{
    /// <summary>全局共享实例。</summary>
    public static CredentialsViewModel Shared { get; } = new();

    private readonly ObservableCollection<CredentialEntry> _credentials = new();

    private CredentialEntry? _selectedCredential;

    private string _statusMessage = string.Empty;

    public CredentialsViewModel()
    {
        AddCredentialCommand = new RelayCommand(_ => AddCredential());
        EditCredentialCommand = new RelayCommand(_ => EditCredential(), _ => SelectedCredential is not null);
        DeleteCredentialCommand = new RelayCommand(_ => DeleteCredential(), _ => SelectedCredential is not null);
        Load();
    }

    /// <summary>凭据列表（不包含明文密码）。</summary>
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

    /// <summary>操作结果提示（保存、更新、删除）。</summary>
    public string StatusMessage
    {
        get => _statusMessage;
        set => Set(ref _statusMessage, value);
    }

    public RelayCommand AddCredentialCommand { get; }

    public RelayCommand EditCredentialCommand { get; }

    public RelayCommand DeleteCredentialCommand { get; }

    /// <summary>从数据库重新读取凭据列表。</summary>
    public void Load()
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
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.CredentialSaved", window.Result.Name);
            Load();
        }
        else
        {
            MessageBox.Show(error, Core.LocalizationService.Get("L.Groups.SaveFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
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
            StatusMessage = Core.LocalizationService.Format("L.Groups.Status.CredentialUpdated", window.Result.Name);
            Load();
        }
        else
        {
            MessageBox.Show(error, Core.LocalizationService.Get("L.Groups.SaveFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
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
            Core.LocalizationService.Format("L.Groups.DeleteCredentialConfirm", SelectedCredential.Name),
            Core.LocalizationService.Get("L.Groups.DeleteConfirm.Title"), MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            AppServices.Credentials.Delete(SelectedCredential.Id);
            StatusMessage = Core.LocalizationService.Get("L.Groups.Status.CredentialDeleted");
            Load();
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, Core.LocalizationService.Get("L.Groups.DeleteFailed.Title"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}
