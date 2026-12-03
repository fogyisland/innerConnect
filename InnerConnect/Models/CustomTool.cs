using InnerConnect.Core;

namespace InnerConnect.Models;

/// <summary>
/// 用户自定义的外部工具（可执行文件或 URL）。
/// 参数模板支持 {host} 与 {port} 占位符。
/// </summary>
public sealed class CustomTool : ObservableObject
{
    private int _id;
    private string _name = string.Empty;
    private string _command = string.Empty;
    private string _arguments = "{host}:{port}";
    private bool _isEnabled = true;

    public int Id
    {
        get => _id;
        set => Set(ref _id, value);
    }

    public string Name
    {
        get => _name;
        set => Set(ref _name, value);
    }

    public string Command
    {
        get => _command;
        set => Set(ref _command, value);
    }

    public string Arguments
    {
        get => _arguments;
        set => Set(ref _arguments, value);
    }

    public bool IsEnabled
    {
        get => _isEnabled;
        set => Set(ref _isEnabled, value);
    }

    public CustomTool Clone() => new()
    {
        Id = Id,
        Name = Name,
        Command = Command,
        Arguments = Arguments,
        IsEnabled = IsEnabled
    };
}
