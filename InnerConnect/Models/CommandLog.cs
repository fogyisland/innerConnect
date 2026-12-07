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

    public string Status { get; set; } = Core.LocalizationService.Get("L.CommandLog.Executed");
}
