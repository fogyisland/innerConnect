namespace InnerConnect.Models;

/// <summary>
/// 程序锁配置。只保存 PBKDF2 派生出的哈希与盐，永不保存明文密码。
/// </summary>
public sealed class LockConfiguration
{
    public bool Enabled { get; set; }

    /// <summary>Base64 编码的随机盐。</summary>
    public string Salt { get; set; } = string.Empty;

    /// <summary>Base64 编码的 PBKDF2 派生密钥。</summary>
    public string PasswordHash { get; set; } = string.Empty;

    /// <summary>PBKDF2 迭代次数，随配置保存以便将来升级。</summary>
    public int Iterations { get; set; } = 210_000;

    /// <summary>
    /// 设置密码时的机器标识。为空表示旧配置，不做机器校验。
    /// 非空且与当前机器不符时拒绝解锁，防止拷库到其他机器绕过。
    /// </summary>
    public string MachineTag { get; set; } = string.Empty;
}