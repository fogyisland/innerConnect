using System;

namespace InnerConnect.Models;

/// <summary>
/// 远程连接审计记录。只包含连接元数据，不含任何口令或会话内容。
/// </summary>
public sealed class ConnectionLog
{
    public int Id { get; set; }

    public DateTime ConnectedAt { get; set; }

    /// <summary>RDP / SSH / TELNET / 自定义工具名。</summary>
    public string Protocol { get; set; } = string.Empty;

    public string Host { get; set; } = string.Empty;

    public int Port { get; set; }

    /// <summary>会话使用的目标账号（嵌入会话凭据窗口输入的用户名）。外部工具连接时为空。</summary>
    public string UserName { get; set; } = string.Empty;

    /// <summary>操作者：发起连接的本机 Windows 账号，用于外部工具连接时追溯是谁操作的。</summary>
    public string Operator { get; set; } = string.Empty;

    /// <summary>
    /// 连接方式原值，会落库。
    ///
    /// 写入方一律写 <c>LocalizationConnectionAudit</c> 里的稳定常量，
    /// 显示走 <see cref="ModeText"/>。
    /// </summary>
    public string Mode { get; set; } = string.Empty;

    /// <summary>
    /// 连接结果原值，会落库。
    ///
    /// 默认值与数据库列默认值一致（<c>已发起</c>），不随语言变化。
    /// </summary>
    public string Result { get; set; } = Services.LocalizationConnectionAudit.ResultStarted;

    public string Note { get; set; } = string.Empty;

    /// <summary>连接方式的显示文本（随语言变化）。</summary>
    public string ModeText => Services.LocalizationConnectionAudit.DisplayMode(Mode);

    /// <summary>连接结果的显示文本（随语言变化）。</summary>
    public string ResultText => Services.LocalizationConnectionAudit.DisplayResult(Result);

    public string ProtocolText => Protocol.ToUpperInvariant();

    public string TargetText => Port > 0 ? $"{Host}:{Port}" : Host;

    /// <summary>展示用账号：优先目标账号，外部连接回退到操作者。</summary>
    public string UserText => !string.IsNullOrWhiteSpace(UserName)
        ? UserName
        : Operator;

    public string ConnectedAtText => ConnectedAt.ToString("yyyy-MM-dd HH:mm:ss");
}