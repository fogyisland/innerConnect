using System;
using System.Net;
using System.Threading;
using Renci.SshNet;

namespace InnerConnect.Services;

/// <summary>
/// SSH 跳板配置。
///
/// ## 与 RDP 网关的区别
///
/// | | RDP 网关 | SSH 跳板 |
/// |---|---|---|
/// | 协议层 | RDP 协议内的 TLS 隧道（443） | 独立的 SSH 连接 + 端口转发 |
/// | 谁建立 | RDP 客户端原生支持 | 需要先建跳板会话，再经它转发 |
/// | 认证 | 网关账号（可复用目标凭据） | 跳板账号（通常与目标不同） |
///
/// 两者都解决「目标在内网、我在外网」，但实现路径完全不同，不能混用。
///
/// ## 密码处理
///
/// <see cref="Password"/> 只在内存中使用，绝不落盘。
/// 跳板密码与目标密码分开保存——它们是两套完全不同的凭据。
/// </summary>
public sealed class SshJumpSettings
{
    /// <summary>是否启用跳板。</summary>
    public bool IsEnabled { get; set; }

    /// <summary>跳板机地址（主机名或 IP）。</summary>
    public string Host { get; set; } = string.Empty;

    /// <summary>跳板机 SSH 端口，默认 22。</summary>
    public int Port { get; set; } = 22;

    /// <summary>跳板机账号。</summary>
    public string UserName { get; set; } = string.Empty;

    /// <summary>跳板机密码，仅内存使用。</summary>
    public string Password { get; set; } = string.Empty;

    /// <summary>
    /// 跳板机与目标机是否使用同一套凭据。
    ///
    /// 少数环境里跳板与目标共用同一组账号（同一台机器的不同网段），
    /// 勾选后可以少填一组。
    /// </summary>
    public bool UseSameCredentialAsTarget { get; set; }

    /// <summary>配置是否可用于连接。</summary>
    public bool IsValid => !IsEnabled
        || (!string.IsNullOrWhiteSpace(Host) && !string.IsNullOrWhiteSpace(UserName));

    /// <summary>创建副本。</summary>
    public SshJumpSettings Clone() => new()
    {
        IsEnabled = IsEnabled,
        Host = Host,
        Port = Port,
        UserName = UserName,
        Password = Password,
        UseSameCredentialAsTarget = UseSameCredentialAsTarget
    };

    /// <summary>清空密码。</summary>
    public void ClearPassword() => Password = string.Empty;
}

/// <summary>
/// 经 SSH 跳板建立到目标机的 SSH 会话。
///
/// ## 实现方式：本地端口转发（等价于 ssh -L）
///
/// 1. 先连上跳板机，建立 <see cref="SshClient"/>；
/// 2. 在跳板上开一个 <see cref="ForwardedPortLocal"/>，
///    把 <c>127.0.0.1:随机端口</c> 转发到 <c>目标:目标端口</c>；
/// 3. 再用第二个 <see cref="SshClient"/> 连 <c>127.0.0.1:随机端口</c>。
///
/// 这样目标机看到的连接来自跳板机，而我们在本地拿到一个完整的 SSH 会话
/// （可执行命令、可开 shell 流），与直连体验一致。
///
/// ## 为什么不用 <c>ProxyJump</c>
///
/// SSH.NET 没有实现 OpenSSH 的 <c>-J/ProxyJump</c> 选项（那是 OpenSSH 客户端的语法糖），
/// 但 <c>ForwardedPortLocal</c> 提供的是同一套底层机制，效果等价。
///
/// ## 必须保留跳板会话的引用
///
/// 本地转发依附于跳板连接：跳板的 <see cref="SshClient"/> 一旦释放，
/// 转发端口立即失效，目标会话会突兀断开。
/// 因此这里把两者打包成 <see cref="JumpSession"/>，由调用方一起持有、一起释放。
/// </summary>
public sealed class SshJumpService
{
    /// <summary>建立超时（秒）。跳板多一跳，给得比直连宽一些。</summary>
    private const int ConnectTimeoutSeconds = 20;

    /// <summary>
    /// 结果：可用时持有两个客户端与转发端口，必须在使用完后 <see cref="Dispose"/>。
    /// </summary>
    public sealed class JumpSession : IDisposable
    {
        internal JumpSession(
            SshClient jumpClient,
            ForwardedPortLocal port,
            SshClient targetClient,
            string localHost,
            uint localPort)
        {
            JumpClient = jumpClient;
            ForwardedPort = port;
            TargetClient = targetClient;
            LocalHost = localHost;
            LocalPort = localPort;
        }

        /// <summary>跳板连接。转发依赖它，不能提前释放。</summary>
        public SshClient JumpClient { get; }

        public ForwardedPortLocal ForwardedPort { get; }

        /// <summary>到目标机的连接（实际连的是本地转发端口）。</summary>
        public SshClient TargetClient { get; }

        public string LocalHost { get; }

        public uint LocalPort { get; }

        public bool IsConnected =>
            JumpClient.IsConnected && TargetClient.IsConnected && ForwardedPort.IsStarted;

        public void Dispose()
        {
            // 顺序很重要：先断目标（本地端口），再停转发，最后断跳板。
            // 反过来会让目标连接的读取线程拿到「连接被重置」的异常。
            try
            {
                if (TargetClient.IsConnected)
                {
                    TargetClient.Disconnect();
                }
            }
            catch (Exception)
            {
                // 已断开或底层已失效：忽略，继续清理后续资源。
            }

            TargetClient.Dispose();

            try
            {
                if (ForwardedPort.IsStarted)
                {
                    ForwardedPort.Stop();
                }
            }
            catch (Exception)
            {
                // 跳板已断开时停止转发会抛异常，忽略即可。
            }

            ForwardedPort.Dispose();

            try
            {
                if (JumpClient.IsConnected)
                {
                    JumpClient.Disconnect();
                }
            }
            catch (Exception)
            {
                // 同上。
            }

            JumpClient.Dispose();
        }
    }

    /// <summary>
    /// 建立经跳板的 SSH 会话。
    /// </summary>
    /// <param name="targetHost">目标机地址（从跳板机视角可达）。</param>
    /// <param name="targetPort">目标机 SSH 端口。</param>
    /// <param name="targetUserName">目标机账号。</param>
    /// <param name="targetPassword">目标机密码。</param>
    /// <param name="jump">跳板配置。</param>
    /// <param name="error">失败原因（成功时为空）。</param>
    public JumpSession? Connect(
        string targetHost,
        int targetPort,
        string targetUserName,
        string targetPassword,
        SshJumpSettings jump,
        out string error)
    {
        error = string.Empty;

        if (jump is null || !jump.IsEnabled)
        {
            error = Core.LocalizationService.Get("L.SshJump.NotEnabled");
            return null;
        }

        if (!jump.IsValid)
        {
            error = Core.LocalizationService.Get("L.SshJump.NeedHostAndUser");
            return null;
        }

        SshClient? jumpClient = null;
        ForwardedPortLocal? forwarded = null;

        try
        {
            // ===== 第一步：连跳板 =====
            string jumpUser = jump.UseSameCredentialAsTarget ? targetUserName : jump.UserName;
            string jumpPassword = jump.UseSameCredentialAsTarget ? targetPassword : jump.Password;

            ConnectionInfo jumpInfo = new PasswordConnectionInfo(
                jump.Host,
                jump.Port is >= 1 and <= 65535 ? jump.Port : 22,
                jumpUser,
                jumpPassword)
            {
                Timeout = TimeSpan.FromSeconds(ConnectTimeoutSeconds)
            };

            jumpClient = new SshClient(jumpInfo);
            jumpClient.Connect();

            if (!jumpClient.IsConnected)
            {
                error = Core.LocalizationService.Format(
                    "L.SshJump.CannotConnectJump", jump.Host, jump.Port);
                DisposeQuietly(forwarded, jumpClient);
                return null;
            }

            // ===== 第二步：在跳板上开本地端口转发 =====
            // 绑定 127.0.0.1 且端口传 0，由系统分配空闲端口，
            // 避免固定端口被占用或多会话互相冲突。
            forwarded = new ForwardedPortLocal("127.0.0.1", 0, targetHost, (uint)targetPort);
            jumpClient.AddForwardedPort(forwarded);
            forwarded.Start();

            string localHost = forwarded.BoundHost;
            uint localPort = forwarded.BoundPort;

            // ===== 第三步：经本地转发端口连目标 =====
            ConnectionInfo targetInfo = new PasswordConnectionInfo(
                localHost,
                (int)localPort,
                targetUserName,
                targetPassword)
            {
                Timeout = TimeSpan.FromSeconds(ConnectTimeoutSeconds)
            };

            SshClient targetClient = new(targetInfo);
            targetClient.Connect();

            if (!targetClient.IsConnected)
            {
                targetClient.Dispose();
                error = Core.LocalizationService.Format(
                    "L.SshJump.ConnectTargetFailed", targetHost, targetPort);
                // 目标连不上时也必须释放跳板连接与转发端口，否则每次重试都会在
                // 跳板机上留下一份悬挂连接，最终把跳板机的会话数打满。
                DisposeQuietly(forwarded, jumpClient);
                return null;
            }

            return new JumpSession(jumpClient, forwarded, targetClient, localHost, localPort);
        }
        catch (Exception exception)
        {
            error = DescribeException(exception, jump.Host, targetHost);

            // 清理已创建的资源：任一步失败都不能留下悬挂的连接。
            DisposeQuietly(forwarded, jumpClient);
            return null;
        }
    }

    /// <summary>失败路径统一释放转发端口与跳板连接，任何清理异常都不覆盖原始错误。</summary>
    private static void DisposeQuietly(ForwardedPortLocal? forwarded, SshClient? jumpClient)
    {
        try
        {
            forwarded?.Dispose();
        }
        catch (Exception)
        {
            // 初始化阶段失败，转发端口可能未真正启动。
        }

        try
        {
            if (jumpClient is not null && jumpClient.IsConnected)
            {
                jumpClient.Disconnect();
            }
        }
        catch (Exception)
        {
            // 同上。
        }

        jumpClient?.Dispose();
    }

    /// <summary>
    /// 把底层异常翻译成人能看懂的原因。
    ///
    /// SSH.NET 的异常信息经常是英文原文（"Permission denied"、"No such host is known"），
    /// 直接弹给用户很难判断该改什么。
    /// </summary>
    private static string DescribeException(Exception exception, string jumpHost, string targetHost)
    {
        string message = exception.Message ?? string.Empty;

        if (exception is Renci.SshNet.Common.SshAuthenticationException)
        {
            return Core.LocalizationService.Format("L.SshJump.JumpAuthFailed", jumpHost);
        }

        if (exception is System.Net.Sockets.SocketException socket)
        {
            return socket.SocketErrorCode switch
            {
                System.Net.Sockets.SocketError.ConnectionRefused
                    => Core.LocalizationService.Format("L.SshJump.JumpRefused", jumpHost),
                System.Net.Sockets.SocketError.TimedOut
                    => Core.LocalizationService.Format("L.SshJump.JumpTimeout", jumpHost),
                System.Net.Sockets.SocketError.HostNotFound
                    => Core.LocalizationService.Format("L.SshJump.JumpNotFound", jumpHost),
                _ => Core.LocalizationService.Format(
                    "L.SshJump.JumpFailed", jumpHost, socket.Message)
            };
        }

        if (message.Contains("Permission denied", StringComparison.OrdinalIgnoreCase))
        {
            return Core.LocalizationService.Format(
                "L.SshJump.CredentialRejected", jumpHost, targetHost);
        }

        if (message.Contains("No such host", StringComparison.OrdinalIgnoreCase))
        {
            return Core.LocalizationService.Format(
                "L.SshJump.CannotResolve", jumpHost, targetHost);
        }

        if (exception is Renci.SshNet.Common.SshConnectionException)
        {
            return Core.LocalizationService.Format(
                "L.SshJump.ConnectionDropped", jumpHost, message);
        }

        if (exception is TimeoutException || exception is OperationCanceledException)
        {
            return Core.LocalizationService.Format("L.SshJump.Timeout", jumpHost, targetHost);
        }

        return Core.LocalizationService.Format("L.SshJump.GenericFailed", message);
    }

    /// <summary>
    /// 校验目标地址是否是「跳板机视角」可达的。
    ///
    /// 这是个常见误配：用户在本地填了 <c>127.0.0.1</c> 或本机内网名，
    /// 但那个地址在跳板机上是它自己 / 不存在，连接必然失败且报错含糊。
    /// 这里提前拦下来并说明原因。
    /// </summary>
    public static bool IsLikelyWrongTargetForJump(string targetHost, out string hint)
    {
        hint = string.Empty;

        if (string.IsNullOrWhiteSpace(targetHost))
        {
            return false;
        }

        string trimmed = targetHost.Trim();

        if (trimmed.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("127.", StringComparison.Ordinal))
        {
            hint = Core.LocalizationService.Get("L.SshJump.LoopbackHint");
            return true;
        }

        return false;
    }
}