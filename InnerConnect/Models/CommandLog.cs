using System;

namespace InnerConnect.Models;

/// <summary>
/// 命令审计记录。只记录命令文本，不记录命令输出，避免敏感信息落库。
/// </summary>
public sealed class CommandLog
{
    public int Id { get; set; }

    public string Host { get; set; } = string.Empty;

    public string UserName { get; set; } = string.Empty;

    public string Command { get; set; } = string.Empty;

    public DateTime ExecutedAt { get; set; }

    /// <summary>
    /// 状态原值，会落库。
    ///
    /// 写入方一律写稳定的中文值（内嵌 SSH 写「已执行」，MCP 写「MCP 已执行」等），
    /// 审计记录才能跨语言环境长期保持一致；显示走 <see cref="StatusText"/>。
    /// </summary>
    public string Status { get; set; } = "已执行";

    /// <summary>状态的显示文本（随语言变化）。</summary>
    public string StatusText => Services.LocalizationCommandStatuses.DisplayText(Status);
}
