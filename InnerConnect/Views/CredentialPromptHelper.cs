using System;
using InnerConnect.Core;
using InnerConnect.Models;

namespace InnerConnect.Views;

/// <summary>
/// 凭据窗口共用逻辑：把用户刚输入的密码回写到已保存的凭据。
///
/// 使用场景：凭据是用 DPAPI + 硬件指纹加密的，换机器后旧密文无法解密。
/// 此时不强迫用户去「凭据管理」页手动改密码，而是在连接窗口里输一次密码，
/// 顺手就能把它重新保存下来，下次直接可用。
/// </summary>
internal static class CredentialPromptHelper
{
    /// <summary>
    /// 把密码保存回指定凭据。
    /// 用户名与域以界面上当前填写的内容为准（用户可能顺手改成了别的账号）。
    /// </summary>
    public static bool TrySavePassword(
        CredentialEntry entry,
        string userName,
        string domain,
        string password,
        out string error)
    {
        error = string.Empty;

        if (entry.Id <= 0)
        {
            error = Core.LocalizationService.Get("L.CredentialPrompt.NotSavedYet");
            return false;
        }

        if (userName.Length == 0)
        {
            error = Core.LocalizationService.Get("L.CredentialPrompt.EmptyUserName");
            return false;
        }

        // 空密码没有保存价值：下次还是解不开，反而掩盖了问题。
        if (password.Length == 0)
        {
            error = Core.LocalizationService.Get("L.CredentialPrompt.EmptyPassword");
            return false;
        }

        CredentialEntry updated = entry.Clone();
        updated.UserName = userName;
        updated.Domain = domain;
        updated.Password = password;

        if (!AppServices.Credentials.Save(updated, out error))
        {
            return false;
        }

        // 内存中的对象同步状态，避免同一窗口内继续显示"需重新录入"。
        entry.UserName = updated.UserName;
        entry.Domain = updated.Domain;
        entry.Password = updated.Password;
        entry.IsPasswordUnavailable = false;
        return true;
    }
}