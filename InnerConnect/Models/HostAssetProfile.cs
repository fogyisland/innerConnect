using System;
using System.Collections.Generic;

namespace InnerConnect.Models;

/// <summary>
/// 一台主机的详细资产（硬件 / 系统 / 软件）。
///
/// 资产扫描要登录目标机器才能读到，属于「查出来的事实」，
/// 所以落在数据库里（data\innerconnect.db），不走配置文件。
/// </summary>
public sealed class HostAssetProfile
{
    /// <summary>所属主机 Id。</summary>
    public int HostId { get; set; }

    /// <summary>扫描时间。</summary>
    public DateTime ScannedAt { get; set; }

    /// <summary>扫描用的账号（域名\用户名）。密码不记录。</summary>
    public string Scanner { get; set; } = string.Empty;

    /// <summary>硬件资产：CPU、内存、磁盘、主板、BIOS、显卡等。</summary>
    public List<HostAssetItem> Hardware { get; set; } = new();

    /// <summary>系统信息：系统版本、补丁、开机时间、域等。</summary>
    public List<HostAssetItem> System { get; set; } = new();

    /// <summary>软件资产：已安装程序。</summary>
    public List<HostAssetItem> Software { get; set; } = new();

    /// <summary>读不到的项（每项说明原因，不静默丢弃）。</summary>
    public List<string> Warnings { get; set; } = new();

    /// <summary>是否扫到过任何内容。</summary>
    public bool HasContent =>
        Hardware.Count > 0 || System.Count > 0 || Software.Count > 0;
}

/// <summary>
/// 一条资产记录。
///
/// ## 为什么是「Key + 原值」而不是「中文标签 + 值」
///
/// 标签要随语言变化，值不能变（CPU 型号、系统版本是原样读到的事实）。
/// 所以落库时存**稳定的 Key**（如 <c>cpu.model</c>），显示时再把 Key
/// 映射成中文/英文标签——和项目里「数据保持原值、显示走映射」的约定一致。
/// </summary>
public sealed class HostAssetItem
{
    /// <summary>稳定标识（落库用），显示时映射为本地化标签。</summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>读到的原值，不翻译。</summary>
    public string Value { get; set; } = string.Empty;

    /// <summary>补充说明（可空），例如内存条的逐条容量。</summary>
    public string? Detail { get; set; }
}
