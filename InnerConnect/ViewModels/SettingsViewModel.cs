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
/// 设置页 ViewModel：工具路径/地址、默认端口、扫描参数、自定义工具。
/// </summary>
public sealed class SettingsViewModel : ObservableObject
{
    private readonly ObservableCollection<CustomTool> _tools = new();
    private CustomTool? _selectedTool;

    public SettingsViewModel()
    {
        Editing = AppServices.Settings.Current.Clone();
        foreach (CustomTool tool in AppServices.Settings.Tools)
        {
            _tools.Add(tool.Clone());
        }

        AddToolCommand = new RelayCommand(_ => AddTool());
        RemoveToolCommand = new RelayCommand(_ => RemoveTool(), _ => SelectedTool is not null);
        SaveCommand = new RelayCommand(_ => Save());
        CancelCommand = new RelayCommand(_ => CloseRequested?.Invoke(false));
        SetLockCommand = new RelayCommand(_ => SetLock());
        DisableLockCommand = new RelayCommand(_ => DisableLock());
        LockEnabled = AppServices.AppLock.IsEnabled;
    }

    private bool _lockEnabled;

    /// <summary>当前是否已启用程序锁。</summary>
    public bool LockEnabled
    {
        get => _lockEnabled;
        private set
        {
            if (Set(ref _lockEnabled, value))
            {
                OnPropertyChanged(nameof(LockStatusText));
            }
        }
    }

    public string LockStatusText => LockEnabled
        ? "已启用：下次启动需输入密码"
        : "未启用：任何人都能直接打开本程序";

    public RelayCommand SetLockCommand { get; }

    public RelayCommand DisableLockCommand { get; }

    private void SetLock()
    {
        bool alreadyEnabled = AppServices.AppLock.IsEnabled;

        // 已启用时改密码必须先验证旧密码，否则任何人碰到这台机器都能把锁换成自己的。
        LockPasswordWindow dialog = new(requireCurrent: alreadyEnabled)
        {
            Owner = Application.Current.MainWindow
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        if (AppServices.AppLock.SetPassword(dialog.Password, dialog.CurrentPassword, out string error))
        {
            LockEnabled = true;
            MessageBox.Show(
                alreadyEnabled ? "启动密码已修改。请牢记，忘记后无法通过程序找回。" : "启动密码已设置。请牢记，忘记后无法通过程序找回。",
                "设置成功", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        else
        {
            MessageBox.Show(error, "设置失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void DisableLock()
    {
        if (!AppServices.AppLock.IsEnabled)
        {
            MessageBox.Show("当前未启用程序锁。", "提示", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        LockPasswordWindow dialog = new(confirmMode: true) { Owner = Application.Current.MainWindow };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        if (AppServices.AppLock.Disable(dialog.Password, out string error))
        {
            LockEnabled = false;
            MessageBox.Show("程序锁已关闭。", "已关闭", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        else
        {
            MessageBox.Show(error, "关闭失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    public AppSettings Editing { get; }

    public ObservableCollection<CustomTool> Tools => _tools;

    public CustomTool? SelectedTool
    {
        get => _selectedTool;
        set
        {
            if (Set(ref _selectedTool, value))
            {
                RemoveToolCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public ICommand AddToolCommand { get; }

    public RelayCommand RemoveToolCommand { get; }

    public ICommand SaveCommand { get; }

    public ICommand CancelCommand { get; }

    /// <summary>参数为是否保存成功。</summary>
    public event Action<bool>? CloseRequested;

    private void AddTool()
    {
        CustomTool tool = new() { Name = $"自定义工具{_tools.Count + 1}", Command = string.Empty, Arguments = "{host}:{port}" };
        _tools.Add(tool);
        SelectedTool = tool;
    }

    private void RemoveTool()
    {
        if (SelectedTool is null)
        {
            return;
        }

        CustomTool tool = SelectedTool;
        _tools.Remove(tool);
        SelectedTool = _tools.FirstOrDefault();
    }

    private void Save()
    {
        List<string> names = _tools.Select(item => item.Name.Trim()).Where(name => name.Length > 0).ToList();
        if (names.Count != names.Distinct(StringComparer.OrdinalIgnoreCase).Count())
        {
            MessageBox.Show("自定义工具名称不能重复。", "设置无效", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        foreach (CustomTool tool in _tools)
        {
            if (string.IsNullOrWhiteSpace(tool.Name) || string.IsNullOrWhiteSpace(tool.Command))
            {
                MessageBox.Show("每个自定义工具都必须填写名称与命令/地址。", "设置无效", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
        }

        try
        {
            AppServices.Settings.Apply(Editing, _tools);
            AppEvents.RaiseSettingsChanged();
            CloseRequested?.Invoke(true);
        }
        catch (Exception exception)
        {
            MessageBox.Show(exception.Message, "保存设置失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}
