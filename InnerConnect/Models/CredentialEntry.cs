using System;
using InnerConnect.Core;

namespace InnerConnect.Models;

/// <summary>
/// 一条远程连接凭据。
/// 密码字段以 Windows DPAPI（LocalMachine + 机器指纹熵）加密后存入数据库，
/// 明文只在内存中短暂存在；列表场景默认不预解密，按需调用 CredentialService.EnsurePassword。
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
    private bool _hasStoredPassword;
    private bool _isPasswordUnavailable;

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
    /// 注意：未调用 EnsurePassword 时该值不代表最终结论。
    /// </summary>
    public bool IsPasswordUnavailable
    {
        get => _isPasswordUnavailable;
        set
        {
            if (Set(ref _isPasswordUnavailable, value))
            {
                OnPropertyChanged(nameof(DisplayWithStatus));
                OnPropertyChanged(nameof(StatusHint));
            }
        }
    }

    /// <summary>
    /// 数据库中是否存有密码密文。用于不解密时判断“本来就没设密码”还是“存过但还没解密”，
    /// 因此界面可以据此决定要不要提示用户输入。
    /// </summary>
    public bool HasStoredPassword
    {
        get => _hasStoredPassword;
        set
        {
            if (Set(ref _hasStoredPassword, value))
            {
                OnPropertyChanged(nameof(StatusHint));
            }
        }
    }

    /// <summary>
    /// 本期对象是否已经尝试过解密。
    /// 不能用 Password 是否为空代替：密码解不开时它恒为空，
    /// 会导致每次 EnsurePassword 都重复查库 + 走一遍失败的 DPAPI 调用。
    /// </summary>
    public bool PasswordResolved { get; set; }

    /// <summary>是否已保存密码。区分“本来就没设密码”和“密码解不开”。</summary>
    public bool HasPassword => !string.IsNullOrEmpty(_password);

    /// <summary>
    /// 保存时是否应沿用数据库里的原密文（而不是用当前的空密码覆盖）。
    ///
    /// 判据：已有记录 + 库里存过密文 + 当前明文为空 + 密码未能成功解密。
    /// 第四项是关键——若密码解开了、用户又把框清空，那是明确的“改为无密码”操作，
    /// 必须尊重；只有“解不开”时出现的空框才代表用户没动过它。
    /// 不加这个区分，换机器后编辑任意一条凭据（哪怕只改备注）都会把原密文覆盖成空，
    /// 而那通常是唯一一份密文，等于不可恢复的数据丢失。
    /// </summary>
    public bool ShouldKeepStoredPassword() =>
        Id > 0
        && HasStoredPassword
        && IsPasswordUnavailable
        && string.IsNullOrEmpty(Password);

    /// <summary>列表里显示的密码状态提示，不解密也能给出有意义的信息。</summary>
    public string StatusHint => Core.LocalizationService.Get(IsPasswordUnavailable
        ? "L.Credential.PasswordUnavailable"
        : HasPassword
            ? "L.Credential.Saved"
            : HasStoredPassword
                ? "L.Credential.SavedDecryptOnView"
                : "L.Credential.NoPassword");

    /// <summary>界面展示用，不含密码。</summary>
    public string Display => string.IsNullOrWhiteSpace(Domain)
        ? $"{Name}（{Protocol}  {UserName}）"
        : $"{Name}（{Protocol}  {Domain}\\{UserName}）";

    /// <summary>带状态的展示文案，用于下拉框等需要提示密码不可用的位置。</summary>
    public string DisplayWithStatus => IsPasswordUnavailable
        ? Display + "  " + Core.LocalizationService.Get("L.Credential.PasswordUnavailable")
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
        IsPasswordUnavailable = IsPasswordUnavailable,
        HasStoredPassword = HasStoredPassword,
        PasswordResolved = PasswordResolved
    };
}