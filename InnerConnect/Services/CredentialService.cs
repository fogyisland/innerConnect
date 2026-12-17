using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using System.Security.Cryptography;
using System.Text;
using InnerConnect.Data;
using InnerConnect.Models;

namespace InnerConnect.Services;

/// <summary>
/// 凭据服务：负责密码的加密与增删改查。
///
/// 安全设计：
/// 1. 使用 DPAPI + LocalMachine 作用域，并叠加机器指纹作为额外熵。
///    这样同一台机器上任何用户都能用，但**换机器就无法解密**——
///    数据（数据库文件）可以随程序搬迁，凭据密码不能。
/// 2. 明文只在内存与界面中使用，不写入数据库、日志或审计记录。
/// 3. 界面以密码框掩码显示，默认不回显。
/// </summary>
public sealed class CredentialService
{
    private readonly DatabaseService _database;
    private readonly byte[] _entropy;

    public CredentialService(DatabaseService database)
    {
        _database = database;
        _entropy = BuildMachineEntropy();
    }

    /// <summary>
    /// 机器指纹熵：用主板/BIOS 序列号等硬件标识派生，
    /// 使得密文只能在本机解开。
    /// </summary>
    private static byte[] BuildMachineEntropy()
    {
        const string purpose = "InnerConnect.Credentials.v2";
        string fingerprint = ReadMachineFingerprint();
        return SHA256.HashData(Encoding.UTF8.GetBytes(purpose + "|" + fingerprint));
    }

    /// <summary>读取硬件指纹。取不到时退化为固定值（此时仅 DPAPI LocalMachine 保护）。</summary>
    private static string ReadMachineFingerprint()
    {
        List<string> parts = new();

        // 只用实测可用的属性：Win32_ComputerSystemProduct.SerialNumber
        // 在部分 WMI 版本上会返回“无效查询”。
        TryCollect("SELECT SerialNumber FROM Win32_BaseBoard", "SerialNumber", parts);
        TryCollect("SELECT SerialNumber FROM Win32_BIOS", "SerialNumber", parts);
        TryCollect("SELECT UUID FROM Win32_ComputerSystemProduct", "UUID", parts);

        string combined = string.Join("|", parts.Where(value => !string.IsNullOrWhiteSpace(value)));
        return combined.Length == 0 ? "no-hardware-fingerprint" : combined;
    }

    /// <summary>执行单条 WMI 查询并收集指定属性；失败时只记录日志。</summary>
    private static void TryCollect(string query, string property, List<string> parts)
    {
        try
        {
            using ManagementObjectSearcher searcher = new(query);
            foreach (ManagementObject item in searcher.Get().Cast<ManagementObject>())
            {
                string value = Convert.ToString(item[property]) ?? string.Empty;
                if (!string.IsNullOrWhiteSpace(value))
                {
                    parts.Add(value);
                }
            }
        }
        catch (Exception exception) when (exception is ManagementException
            or UnauthorizedAccessException
            or System.Runtime.InteropServices.COMException
            or PlatformNotSupportedException)
        {
            System.Diagnostics.Debug.WriteLine($"WMI 查询失败（{query}）：{exception.Message}");
        }
    }

    /// <summary>
    /// 读取全部凭据。
    ///
    /// 默认**不解密**密码：凭据列表、下拉框只需要名称/账号/协议，
    /// 把每条密文都解一遍（DPAPI 调用 + 明文进内存）纯属浪费，
    /// 也让明文在内存里停留的时间无谓变长。
    /// 需要密码（选中某条凭据准备连接、打开编辑框）时再调用 <see cref="EnsurePassword"/>。
    /// </summary>
    /// <param name="includePasswords">true 时立即解密全部密码（旧行为，慎用）。</param>
    public List<CredentialEntry> GetAll(bool includePasswords = false)
    {
        List<CredentialEntry> entries = new();
        foreach ((int id, string name, string userName, string domain, string cipher, string protocol, string note)
                 in _database.GetCredentials())
        {
            CredentialEntry entry = new()
            {
                Id = id,
                Name = name,
                UserName = userName,
                Domain = domain,
                Protocol = protocol,
                Note = note,
                Password = string.Empty
            };

            if (includePasswords)
            {
                ApplyPassword(entry, cipher);
            }
            else
            {
                // 不解密时先只标记"库里是否存过密码"，
                // 是否解得开要等真正解密后才能确定（见 IsPasswordUnavailable 的说明）。
                entry.HasStoredPassword = !string.IsNullOrWhiteSpace(cipher);
                entry.IsPasswordUnavailable = false;
            }

            entries.Add(entry);
        }

        return entries;
    }

    /// <summary>
    /// 解密单条凭据的密码并写回对象。
    ///
    /// 注意这里**不能**用 Password 是否为空来判断"已解过"：
    /// 密码解不开时 Password 一直是空，每次都重新解密纯属浪费。
    /// 用一个独立的"是否尝试过"标记，避免同一对象反复走 DPAPI + 查库。
    /// </summary>
    /// <returns>密码是否可用。false 表示密文存在但解不开（换机器 / 硬件变更）。</returns>
    public bool EnsurePassword(CredentialEntry entry)
    {
        if (!entry.PasswordResolved && entry.Id > 0)
        {
            string? cipher = _database.GetCredentialCipher(entry.Id);
            ApplyPassword(entry, cipher ?? string.Empty);
        }

        return !entry.IsPasswordUnavailable;
    }

    /// <summary>
    /// 解密并把结果（含"解不开"状态）写回对象。
    /// 密文非空但解不开：多为换了机器 / 换过硬件 / 历史数据来自其他环境。
    /// 明确标记出来，让界面提示重新录入，而不是静默显示空密码。
    /// </summary>
    private void ApplyPassword(CredentialEntry entry, string cipher)
    {
        string password = Unprotect(cipher);
        entry.Password = password;
        entry.HasStoredPassword = !string.IsNullOrWhiteSpace(cipher);
        entry.IsPasswordUnavailable = !string.IsNullOrWhiteSpace(cipher) && password.Length == 0;
        entry.PasswordResolved = true;
    }

    public bool Save(CredentialEntry entry, out string error)
    {
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(entry.Name))
        {
            error = Core.LocalizationService.Get("L.Credential.NeedName");
            return false;
        }

        if (string.IsNullOrWhiteSpace(entry.UserName))
        {
            error = Core.LocalizationService.Get("L.Credential.NeedUserName");
            return false;
        }

        try
        {
            // 密码解不开时编辑框是空的，用户往往只改名称/备注就保存。
            // 此时必须沿用库里原密文，否则会用空密码覆盖掉唯一一份密文。
            string cipher;
            if (entry.ShouldKeepStoredPassword())
            {
                cipher = _database.GetCredentialCipher(entry.Id) ?? string.Empty;
            }
            else
            {
                cipher = Protect(entry.Password ?? string.Empty);
            }

            if (entry.Id > 0)
            {
                _database.UpdateCredential(
                    entry.Id, entry.Name.Trim(), entry.UserName.Trim(),
                    entry.Domain?.Trim() ?? string.Empty, cipher,
                    entry.Protocol ?? "RDP", entry.Note?.Trim() ?? string.Empty);
            }
            else
            {
                entry.Id = _database.InsertCredential(
                    entry.Name.Trim(), entry.UserName.Trim(),
                    entry.Domain?.Trim() ?? string.Empty, cipher,
                    entry.Protocol ?? "RDP", entry.Note?.Trim() ?? string.Empty);
            }

            return true;
        }
        catch (CryptographicException exception)
        {
            error = Core.LocalizationService.Format("L.Credential.EncryptFailed", exception.Message);
            return false;
        }
        catch (Exception exception)
        {
            error = Core.LocalizationService.Format("L.Credential.SaveFailed", exception.Message);
            return false;
        }
    }

    public void Delete(int id) => _database.DeleteCredential(id);

    /// <summary>
    /// 用 DPAPI LocalMachine 作用域加密，熵中混入机器指纹。
    /// 换机器后指纹不同，解密会失败，从而保证密码不随数据迁移。
    /// </summary>
    private string Protect(string plainText)
    {
        if (string.IsNullOrEmpty(plainText))
        {
            return string.Empty;
        }

        byte[] cipher = ProtectedData.Protect(
            Encoding.UTF8.GetBytes(plainText), _entropy, DataProtectionScope.LocalMachine);
        return Convert.ToBase64String(cipher);
    }

    /// <summary>
    /// 解密。若返回空且密文非空，说明是换了机器或硬件变更导致无法解密。
    /// </summary>
    private string Unprotect(string cipherText)
    {
        if (string.IsNullOrWhiteSpace(cipherText))
        {
            return string.Empty;
        }

        try
        {
            byte[] data = Convert.FromBase64String(cipherText);
            byte[] plain = ProtectedData.Unprotect(data, _entropy, DataProtectionScope.LocalMachine);
            return Encoding.UTF8.GetString(plain);
        }
        catch (FormatException)
        {
            return string.Empty;
        }
        catch (CryptographicException)
        {
            // 换了机器或硬件变更：无法解密，需要重新录入。
            return string.Empty;
        }
    }
}