using System;
using System.Reflection;
using InnerConnect.Views;
using MSTSCLib;

namespace InnerConnect.Services;

/// <summary>
/// 把 <see cref="Models.RdpGatewaySettings"/> 写入 RDP 控件。
///
/// ## 关键：网关属性在 TransportSettings 上，不在 AdvancedSettings 上
///
/// 与 AGENTS.md 第 4 条同源——OCX 对象本身不是这些接口，直接转型永远返回 null。
/// 必须走 <c>client.TransportSettings</c>，且它返回的是旧接口，
/// 需要按版本逐个尝试（网关凭据只在 3 及以上版本才有）。
///
/// 写错的表现是「网关看着配了但连接走直连」，不报错、不提示，
/// 安全边界被静默绕过——因此这里每一步失败都要留下诊断日志。
/// </summary>
public static class RdpGatewayConfigurator
{
    /// <summary>
    /// 应用网关配置。
    /// </summary>
    /// <param name="client">RDP 客户端。</param>
    /// <param name="gateway">网关配置；未启用时会把网关关掉。</param>
    /// <param name="hostUserName">目标机账号（共用凭据时使用）。</param>
    /// <param name="hostPassword">目标机密码（共用凭据时使用）。</param>
    /// <param name="hostDomain">目标机域（共用凭据时使用）。</param>
    /// <param name="useDetectMode">
    /// 是否使用「按服务器设置自动判断」。为 false 时强制「始终使用网关」。
    /// </param>
    /// <returns>实际生效的说明文本，供界面与日志展示。</returns>
    public static string Apply(
        IMsRdpClient client,
        Models.RdpGatewaySettings gateway,
        string hostUserName,
        string hostPassword,
        string hostDomain,
        bool useDetectMode = false)
    {
        if (client is null)
        {
            return Core.LocalizationService.Get("L.RdpGateway.NotInitialised");
        }

        object? transport = GetTransportSettings(client);
        if (transport is not IMsRdpClientTransportSettings basic)
        {
            return gateway.IsEnabled
                ? Core.LocalizationService.Get("L.RdpGateway.NotSupported")
                : string.Empty;
        }

        // 未启用时明确置为「直连」：不能只是"不设置"，
        // 否则重连同一控件时会沿用上一次的网关配置。
        if (!gateway.IsEnabled)
        {
            try
            {
                basic.GatewayUsageMethod = Models.RdpGatewayConstants.UsageMethodDirect;
                basic.GatewayHostname = string.Empty;
                return Core.LocalizationService.Get("L.RdpGateway.Direct");
            }
            catch (Exception exception)
            {
                RdpDiagnostics.Log("关闭网关失败：" + exception.Message);
                return Core.LocalizationService.Get("L.RdpGateway.DisableFailed");
            }
        }

        string hostname = gateway.NormalizedHostname;
        if (hostname.Length == 0)
        {
            return Core.LocalizationService.Get("L.RdpGateway.EnabledButNoHost");
        }

        try
        {
            // 先检查目标是否支持网关：不支持时置为 Always 会连接失败且提示含糊。
            // GatewayIsSupported 是 int（0=不支持，非 0=支持），不是 bool。
            int supported;
            try
            {
                supported = basic.GatewayIsSupported;
            }
            catch (Exception)
            {
                // 个别版本该属性会抛异常，按「支持」处理并继续尝试。
                supported = 1;
            }

            if (supported == 0)
            {
                return Core.LocalizationService.Get("L.RdpGateway.SystemNotSupported");
            }

            basic.GatewayUsageMethod = useDetectMode
                ? Models.RdpGatewayConstants.UsageMethodDetect
                : Models.RdpGatewayConstants.UsageMethodAlways;
            basic.GatewayProfileUsageMethod = useDetectMode
                ? Models.RdpGatewayConstants.ProfileUsageDetect
                : Models.RdpGatewayConstants.ProfileUsageExplicit;
            basic.GatewayHostname = hostname;

            // 凭据只在 TransportSettings3 及以上版本存在。
            if (transport is not IMsRdpClientTransportSettings3 withCreds)
            {
                RdpDiagnostics.Log(
                    "网关凭据接口不可用（仅到 TransportSettings2），网关将使用当前登录凭据。");
                return Core.LocalizationService.Format(
                    "L.RdpGateway.UsingCurrentLogin", hostname);
            }

            withCreds.GatewayCredsSource = Models.RdpGatewayConstants.CredsSourceExplicit;
            withCreds.GatewayUserSelectedCredsSource = Models.RdpGatewayConstants.CredsSourceExplicit;

            string userName = gateway.UseSameCredentialAsHost
                ? hostUserName
                : gateway.UserName;

            string password = gateway.UseSameCredentialAsHost
                ? hostPassword
                : gateway.Password;

            string domain = gateway.UseSameCredentialAsHost
                ? hostDomain
                : gateway.Domain;

            withCreds.GatewayUsername = userName ?? string.Empty;
            withCreds.GatewayDomain = domain ?? string.Empty;

            // GatewayPassword 是只写属性，写不进去会抛异常——必须实际写一次再验证。
            withCreds.GatewayPassword = password ?? string.Empty;

            string credentialNote = gateway.UseSameCredentialAsHost
                ? Core.LocalizationService.Get("L.RdpGateway.CredentialSameAsHost")
                : Core.LocalizationService.Format("L.RdpGateway.CredentialAccount", userName);

            RdpDiagnostics.Log($"已应用网关：{hostname}，{credentialNote}");
            return Core.LocalizationService.Format(
                "L.RdpGateway.Applied", hostname, credentialNote);
        }
        catch (Exception exception)
        {
            // 网关配置失败不能静默：用户以为走了网关、实际直连是最危险的情况。
            RdpDiagnostics.Log($"应用网关配置失败：{exception.GetType().Name} {exception.Message}");
            return Core.LocalizationService.Format(
                "L.RdpGateway.ApplyFailed", exception.Message);
        }
    }

    /// <summary>
    /// 取 TransportSettings。
    ///
    /// **属性不在 <c>IMsRdpClient</c> 上**：它从 <c>IMsRdpClient5</c> 才开始有
    /// （更早的版本是 <c>IMsRdpClientTransportSettings</c> 由 <c>IMsRdpClient4</c> 之下的接口提供）。
    /// 因此必须按版本逐个尝试转型，不能假设拿到了 <c>IMsRdpClient</c> 就有这个属性。
    /// </summary>
    private static object? GetTransportSettings(IMsRdpClient client)
    {
        // 从高版本往低版本试：高版本功能更全（凭据在 3 以上）。
        for (int version = 12; version >= 5; version--)
        {
            try
            {
                PropertyInfo? property = client.GetType().GetProperty($"TransportSettings");
                if (property is null)
                {
                    continue;
                }

                // IMsRdpClient5 起的 TransportSettings 返回 IMsRdpClientTransportSettings。
                object? value = property.GetValue(client);
                if (value is IMsRdpClientTransportSettings)
                {
                    return value;
                }
            }
            catch (Exception exception)
            {
                RdpDiagnostics.Log($"取 TransportSettings（v{version}）失败：{exception.Message}");
            }

            break;
        }

        // 回退：直接按接口名找带版本号的属性。
        foreach (string name in new[] { "TransportSettings", "TransportSettings2", "TransportSettings3", "TransportSettings4" })
        {
            try
            {
                PropertyInfo? property = client.GetType().GetProperty(name);
                if (property?.GetValue(client) is object value)
                {
                    return value;
                }
            }
            catch (Exception exception)
            {
                RdpDiagnostics.Log($"取 {name} 失败：{exception.Message}");
            }
        }

        return null;
    }
}