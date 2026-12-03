using System;
using InnerConnect.Core;

namespace InnerConnect.Models;

/// <summary>
/// 一条远程连接凭据。
/// 密码字段以 Windows DPAPI（当前用户范围）加密后存入数据库，明文只在内存中短暂存在。
/// </summary>
public sealed class CredentialEntry : ObservableObject
{
    private int _id;
    private string _name = string.Empty;
    private string _userName = string.Empty;
    private string _domain = string.Empty;
    private string _password = string.Empty;
    private string _protocol = "RDP";
    private string _note = string.Empty;

    public int Id
    {
        get => _id;
        set => Set(ref _id, value);
    }

    /// <summary>凭据名称，例如“核心域管理员”。</summary>
    public string Name
    {
        get => _name;
        set => Set(ref _name, value);
    }

    public string UserName
    {
        get => _userName;
        set => Set(ref _userName, value);
    }

    public string Domain
    {
        get => _domain;
        set => Set(ref _domain, value);
    }

    /// <summary>明文密码，仅在内存中使用；持久化时由 CredentialService 加密。</summary>
    public string Password
    {
        get => _password;
        set => Set(ref _password, value);
    }

    /// <summary>适用协议：RDP / SSH / TELNET。</summary>
    public string Protocol
    {
        get => _protocol;
        set => Set(ref _protocol, value);
    }

    public string Note
    {
        get => _note;
        set => Set(ref _note, value);
    }

    /// <summary>
    /// 密文存在但无法解密（换机器 / 硬件变更 / 历史数据来自其他环境）。
    /// 此时 Password 为空，界面必须提示重新录入，不能当作“空密码”直接拿去连接。
    /// </summary>
    public bool IsPasswordUnavailable { get; set; }

    /// <summary>是否已保存密码。区分“本来就没设密码”和“密码解不开”。</summary>
    public bool HasPassword => !string.IsNullOrEmpty(_password);

    /// <summary>界面展示用，不含密码。</summary>
    public string Display => string.IsNullOrWhiteSpace(Domain)
        ? $"{Name}（{Protocol}  {UserName}）"
        : $"{Name}（{Protocol}  {Domain}\\{UserName}）";

    /// <summary>带状态的展示文案，用于下拉框等需要提示密码不可用的位置。</summary>
    public string DisplayWithStatus => IsPasswordUnavailable
        ? Display + "  ⚠ 密码需重新录入"
        : Display;

    public CredentialEntry Clone() => new()
    {
        Id = Id,
        Name = Name,
        UserName = UserName,
        Domain = Domain,
        Password = Password,
        Protocol = Protocol,
        Note = Note,
        IsPasswordUnavailable = IsPasswordUnavailable
    };
}