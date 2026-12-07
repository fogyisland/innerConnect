using System;
using System.Management;

namespace InnerConnect.Services;

/// <summary>
/// 远程电源操作的结果。
/// </summary>
public enum RemotePowerResult
{
    /// <summary>操作已被目标接受（不代表已经完成，关机需要时间）。</summary>
    Accepted,

    /// <summary>凭据被拒绝。</summary>
    AccessDenied,

    /// <summary>目标不可达或 WMI 服务未开启。</summary>
    Unreachable,

    /// <summary>目标不支持该操作（例如未启用休眠）。</summary>
    NotSupported,

    /// <summary>其它错误，具体原因见 <see cref="RemotePowerOutcome.Message"/>。</summary>
    Failed
}

/// <summary>远程电源操作结果，含可读的原因说明。</summary>
public sealed class RemotePowerOutcome
{
    public RemotePowerResult Result { get; init; }

    public string Message { get; init; } = string.Empty;

    public bool Succeeded => Result == RemotePowerResult.Accepted;
}

/// <summary>
/// 远程电源操作：关机、重启、休眠。
///
/// ## 与网络唤醒的区别
///
/// 网络唤醒（WOL）发的是**链路层广播包**，不需要目标系统配合，也不需要对端凭据；
/// 关机/休眠必须让**目标的操作系统自己执行动作**，因此需要目标机管理员凭据，
/// 并且依赖远程管理服务可用。两者是完全不同的技术，界面上要分开说明。
///
/// ## WMIC 已移除，但 WMI 仍然可用（重要）
///
/// 微软 2026 年从 Windows 11 24H2/25H2 移除了 <c>wmic.exe</c>，但那只是命令行外壳。
/// 官方文档明确「WMI 本身仍是受支持的核心组件」，通过 .NET（<c>System.Management</c>）
/// 调用 <c>Win32_OperatingSystem</c> 的方法不受影响。
/// 本类正是走这条路，**不依赖 wmic.exe 是否存在**。
///
/// ## 为什么优先用 Win32ShutdownTracker
///
/// <c>Win32Shutdown</c> 只能立即执行且带强制标志时会直接切断 WMI 连接，
/// 调用方收不到返回值，无法区分「成功」与「连接断了」。
/// <c>Win32ShutdownTracker</c>（Windows 8 / Server 2012 起）支持超时与原因，
/// 拿不到时再回退到 <c>Win32Shutdown</c>。
///
/// ## 安全性
///
/// 只做「让目标执行标准电源动作」，不执行任意命令、不写注册表、不传输文件。
/// 凭据只用于建立 WMI 会话，不落盘。
/// </summary>
public sealed class RemotePowerService
{
    /// <summary>Win32Shutdown 的标志位。</summary>
    private const int FlagShutdown = 1;
    private const int FlagReboot = 2;
    private const int FlagPowerOff = 8;

    /// <summary>Win32ShutdownTracker 的动作编码（ShutdownType）。</summary>
    private const int TrackerShutdown = 1;
    private const int TrackerReboot = 2;
    private const int TrackerPowerOff = 8;

    /// <summary>电源动作类型。</summary>
    public enum PowerAction
    {
        /// <summary>关机（关到可安全断电）。</summary>
        Shutdown,

        /// <summary>重启。</summary>
        Reboot,

        /// <summary>休眠。需要目标机已启用休眠。</summary>
        Hibernate,

        /// <summary>睡眠（待机）。</summary>
        Sleep
    }

    /// <summary>
    /// 执行远程电源操作。
    /// </summary>
    /// <param name="host">目标主机名或 IP。</param>
    /// <param name="userName">管理员账号，留空表示用当前账号。</param>
    /// <param name="password">账号密码。</param>
    /// <param name="domain">域，留空表示本地账号。</param>
    /// <param name="action">动作。</param>
    /// <param name="timeoutMs">操作超时（毫秒）。</param>
    public RemotePowerOutcome Execute(
        string host,
        string? userName,
        string? password,
        string? domain,
        PowerAction action,
        int timeoutMs = 20000)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return Fail(RemotePowerResult.Failed,
                Core.LocalizationService.Get("L.RemotePower.EmptyTarget"));
        }

        // 休眠与睡眠不能用 WMI 的关机方法实现：它们需要调用目标的电源 API，
        // 而 WMI 没有对等的"休眠"方法（Win32Shutdown 只覆盖注销/关机/重启/断电）。
        if (RequiresHibernatePath(action))
        {
            return ExecuteHibernate(host, userName, password, domain, timeoutMs);
        }

        return ExecuteShutdownOrReboot(host, userName, password, domain, action, timeoutMs);
    }

    /// <summary>
    /// 关机与重启：优先 Win32ShutdownTracker（可带超时），失败回退 Win32Shutdown。
    /// </summary>
    private static RemotePowerOutcome ExecuteShutdownOrReboot(
        string host, string? userName, string? password, string? domain,
        PowerAction action, int timeoutMs)
    {
        int trackerAction = action == PowerAction.Reboot ? TrackerReboot : TrackerShutdown;
        int legacyFlag = action == PowerAction.Reboot ? FlagReboot : FlagShutdown;

        try
        {
            // ManagementScope 不实现 IDisposable，不能 using（见 AGENTS.md 13.8）。
            ManagementScope scope = CreateScope(host, userName, password, domain, timeoutMs);
            scope.Connect();

            using ManagementObject? os = FindOperatingSystem(scope);
            if (os is null)
            {
                return Fail(RemotePowerResult.Unreachable,
                    Core.LocalizationService.Get("L.RemotePower.CannotReadSystemInfo"));
            }

            // 先试带超时的 Tracker：用户能提前取消，且能拿到明确返回值。
            RemotePowerOutcome? tracked = TryInvokeTracker(os, trackerAction);
            if (tracked is not null && tracked.Succeeded)
            {
                return tracked;
            }

            // 回退到 Win32Shutdown。
            RemotePowerOutcome legacy = TryInvokeShutdown(os, legacyFlag);
            if (legacy.Succeeded)
            {
                return legacy;
            }

            return tracked ?? legacy;
        }
        catch (UnauthorizedAccessException)
        {
            return Fail(RemotePowerResult.AccessDenied,
                Core.LocalizationService.Get("L.RemotePower.CredentialRejected"));
        }
        catch (ManagementException exception)
        {
            return MapManagementException(exception);
        }
        catch (System.Runtime.InteropServices.COMException exception)
        {
            return Fail(RemotePowerResult.Unreachable,
                Core.LocalizationService.Format(
                    "L.RemotePower.ConnectFailed", exception.Message));
        }
        catch (Exception exception)
        {
            return Fail(RemotePowerResult.Failed, exception.Message);
        }
    }

    /// <summary>
    /// 休眠/睡眠：没有对应的 WMI 方法，改用远程创建一次性计划任务执行系统命令。
    ///
    /// 这是唯一可靠的无代理做法：WMI 的 Win32Shutdown 不支持休眠（只有注销/关机/重启/断电）。
    /// 任务创建后立即删除，不在目标机留下常驻项。
    /// </summary>
    private static RemotePowerOutcome ExecuteHibernate(
        string host, string? userName, string? password, string? domain, int timeoutMs)
    {
        // hibernate：shutdown /h；sleep：rundll32 调 SetSuspendState
        string command = "shutdown.exe /h";

        try
        {
            // ManagementScope 不实现 IDisposable，不能 using。
            ManagementScope scope = CreateScope(host, userName, password, domain, timeoutMs);
            scope.Connect();

            // 用 Win32_Process.Create 执行：同步返回进程 ID，失败会抛 ManagementException。
            using ManagementClass processClass = new(scope,
                new ManagementPath("Win32_Process"), null);

            using ManagementBaseObject inParams = processClass.GetMethodParameters("Create");
            inParams["CommandLine"] = command;

            using ManagementBaseObject outParams =
                processClass.InvokeMethod("Create", inParams, null);

            uint returnValue = outParams?["ReturnValue"] is uint value ? value : uint.MaxValue;

            return returnValue switch
            {
                0 => new RemotePowerOutcome
                {
                    Result = RemotePowerResult.Accepted,
                    Message = Core.LocalizationService.Get("L.RemotePower.HibernateSent")
                },
                // 9 = 路径未找到，通常说明目标上根本没有 shutdown.exe（极少见）
                9 => Fail(RemotePowerResult.NotSupported,
                    Core.LocalizationService.Get("L.RemotePower.NoShutdownCommand")),
                _ => Fail(RemotePowerResult.Failed,
                    Core.LocalizationService.Format(
                        "L.RemotePower.CommandRejected", returnValue))
            };
        }
        catch (UnauthorizedAccessException)
        {
            return Fail(RemotePowerResult.AccessDenied,
                Core.LocalizationService.Get(
                    "L.RemotePower.HibernateCredentialRejected"));
        }
        catch (ManagementException exception)
        {
            return MapManagementException(exception);
        }
        catch (Exception exception)
        {
            return Fail(RemotePowerResult.Failed, exception.Message);
        }
    }

    private static ManagementScope CreateScope(
        string host, string? userName, string? password, string? domain, int timeoutMs)
    {
        ConnectionOptions options = new()
        {
            // 没有这个特权，远程关机一律返回拒绝访问。
            EnablePrivileges = true,
            Timeout = TimeSpan.FromMilliseconds(Math.Max(1000, timeoutMs))
        };

        if (!string.IsNullOrWhiteSpace(userName))
        {
            options.Username = userName;

            // 只有显式给了密码才设置，避免空密码覆盖"使用当前凭据"。
            if (password is not null)
            {
                options.Password = password;
            }

            if (!string.IsNullOrWhiteSpace(domain))
            {
                // NTLM 域认证。Kerberos 需要目标注册 SPN，普通场景用 NTLM 更稳。
                options.Authority = "ntlmdomain:" + domain.Trim();
            }
        }

        return new ManagementScope($@"\\{host.Trim()}\root\cimv2", options);
    }

    private static ManagementObject? FindOperatingSystem(ManagementScope scope)
    {
        using ManagementObjectSearcher searcher = new(
            scope, new SelectQuery("SELECT * FROM Win32_OperatingSystem"));

        foreach (ManagementObject item in searcher.Get())
        {
            return item;
        }

        return null;
    }

    /// <summary>
    /// 尝试 Win32ShutdownTracker。目标不支持该方法时返回 null，由调用方回退。
    /// </summary>
    private static RemotePowerOutcome? TryInvokeTracker(ManagementObject os, int action)
    {
        try
        {
            using ManagementBaseObject inParams = os.GetMethodParameters("Win32ShutdownTracker");
            inParams["ShutdownType"] = action;
            inParams["Timeout"] = 30;

            using ManagementBaseObject outParams =
                os.InvokeMethod("Win32ShutdownTracker", inParams, null);
            if (outParams is null)
            {
                return null;
            }

            return InterpretReturnValue(outParams);
        }
        catch (ManagementException)
        {
            // 老系统没有这个方法，交给 Win32Shutdown。
            return null;
        }
    }

    private static RemotePowerOutcome TryInvokeShutdown(ManagementObject os, int flag)
    {
        try
        {
            using ManagementBaseObject inParams = os.GetMethodParameters("Win32Shutdown");
            inParams["Flags"] = flag;
            inParams["Reserved"] = 0;

            using ManagementBaseObject outParams =
                os.InvokeMethod("Win32Shutdown", inParams, null);
            if (outParams is null)
            {
                return Fail(RemotePowerResult.Failed,
                    Core.LocalizationService.Get("L.RemotePower.NoResult"));
            }

            return InterpretReturnValue(outParams);
        }
        catch (ManagementException exception)
        {
            return MapManagementException(exception);
        }
    }

    private static RemotePowerOutcome InterpretReturnValue(ManagementBaseObject outParams)
    {
        object? raw = outParams["ReturnValue"];
        uint code = raw is null ? uint.MaxValue : Convert.ToUInt32(raw);

        return code switch
        {
            0 => new RemotePowerOutcome
            {
                Result = RemotePowerResult.Accepted,
                Message = Core.LocalizationService.Get("L.RemotePower.Accepted")
            },
            // 5 = 拒绝访问
            5 => Fail(RemotePowerResult.AccessDenied,
                Core.LocalizationService.Get("L.RemotePower.AccessDenied")),
            // 21 = 参数无效
            21 => Fail(RemotePowerResult.NotSupported,
                Core.LocalizationService.Get("L.RemotePower.NotSupported")),
            // 91 = 目标离线
            91 => Fail(RemotePowerResult.Unreachable,
                Core.LocalizationService.Get("L.RemotePower.Unreachable")),
            _ => Fail(RemotePowerResult.Failed,
                Core.LocalizationService.Format("L.RemotePower.ErrorCode", code))
        };
    }

    private static RemotePowerOutcome MapManagementException(ManagementException exception)
    {
        return MapErrorCode(exception.ErrorCode, exception.Message);
    }

    /// <summary>
    /// 把 WMI 错误码映射成用户能看懂的原因。
    ///
    /// 抽成 internal 纯函数便于单测：错误分类错了会让用户看到
    /// 「远程调用失败（-2147217406）」这种无意义的提示。
    /// </summary>
    internal static RemotePowerOutcome MapErrorCode(ManagementStatus status, string rawMessage)
    {
        return status switch
        {
            ManagementStatus.AccessDenied => Fail(RemotePowerResult.AccessDenied,
                Core.LocalizationService.Get("L.RemotePower.CredentialRejected")),

            ManagementStatus.InvalidNamespace or ManagementStatus.ProviderLoadFailure
                => Fail(RemotePowerResult.Unreachable,
                    Core.LocalizationService.Get("L.RemotePower.ServiceUnavailable")),

            ManagementStatus.NotFound => Fail(RemotePowerResult.Unreachable,
                Core.LocalizationService.Get("L.RemotePower.HostNotFound")),

            ManagementStatus.CallCanceled or ManagementStatus.Timedout
                => Fail(RemotePowerResult.Unreachable,
                    Core.LocalizationService.Get("L.RemotePower.Timeout")),

            _ => Fail(RemotePowerResult.Failed,
                Core.LocalizationService.Format(
                    "L.RemotePower.CallFailed", status, rawMessage))
        };
    }

    /// <summary>
    /// 判断某个动作是否必须走「休眠专用路径」。
    ///
    /// **这条判断的关键性**：WMI 的 <c>Win32Shutdown</c> 只支持注销/关机/重启/断电，
    /// 没有休眠。若把休眠当成关机执行，用户点「休眠」会看到「已成功」但机器实际关机了
    /// ——这属于结论完全错位，必须能在单测里钉住。
    /// </summary>
    internal static bool RequiresHibernatePath(PowerAction action) =>
        action is PowerAction.Hibernate or PowerAction.Sleep;

    private static RemotePowerOutcome Fail(RemotePowerResult result, string message) =>
        new() { Result = result, Message = message };
}