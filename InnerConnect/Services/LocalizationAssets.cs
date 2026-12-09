using System;
using System.Collections.Generic;

namespace InnerConnect.Services;

/// <summary>
/// 资产条目的**显示层**标签映射。
///
/// ## 为什么是「Key → 标签」而不是把中文写进库里
///
/// 资产值（CPU 型号、系统版本、程序名）是**原样读到的事实**，不能翻译——
/// 翻译了就没法跟别的系统比对，也没法拿去查漏洞。
/// 而标签（"CPU"、"内存"、"已安装程序"）要随语言变化。
///
/// 所以库里存稳定的 Key，显示时再把 Key 映射成中文/英文标签：
/// 这就是项目里「数据保持原值、显示走映射」的约定。
///
/// 认不出的 Key 原样返回——不猜、不丢。
/// </summary>
public static class LocalizationAssets
{
    private static readonly Dictionary<string, string> Labels = new(StringComparer.OrdinalIgnoreCase)
    {
        // 硬件
        ["computer.manufacturer"] = "L.Asset.Hardware.Manufacturer",
        ["computer.model"] = "L.Asset.Hardware.Model",
        ["computer.name"] = "L.Asset.Hardware.ComputerName",
        ["computer.serial"] = "L.Asset.Hardware.Serial",
        ["computer.uuid"] = "L.Asset.Hardware.Uuid",
        ["board.manufacturer"] = "L.Asset.Hardware.BoardManufacturer",
        ["board.model"] = "L.Asset.Hardware.BoardModel",
        ["board.serial"] = "L.Asset.Hardware.BoardSerial",
        ["bios.vendor"] = "L.Asset.Hardware.BiosVendor",
        ["bios.version"] = "L.Asset.Hardware.BiosVersion",
        ["bios.serial"] = "L.Asset.Hardware.BiosSerial",
        ["bios.date"] = "L.Asset.Hardware.BiosDate",
        ["cpu.model"] = "L.Asset.Hardware.Cpu",
        ["cpu.cores"] = "L.Asset.Hardware.CpuCores",
        ["cpu.clock"] = "L.Asset.Hardware.CpuClock",
        ["memory.total"] = "L.Asset.Hardware.Memory",
        ["memory.speed"] = "L.Asset.Hardware.MemorySpeed",
        ["disk"] = "L.Asset.Hardware.Disk",
        ["gpu"] = "L.Asset.Hardware.Gpu",

        // 系统
        ["os.name"] = "L.Asset.System.OsName",
        ["os.version"] = "L.Asset.System.OsVersion",
        ["os.build"] = "L.Asset.System.OsBuild",
        ["os.arch"] = "L.Asset.System.OsArch",
        ["os.installed"] = "L.Asset.System.OsInstalled",
        ["os.lastboot"] = "L.Asset.System.OsLastBoot",
        ["system.hostname"] = "L.Asset.System.Hostname",
        ["system.domain"] = "L.Asset.System.Domain",
        ["patch.count"] = "L.Asset.System.Patches",

        // 软件
        ["software"] = "L.Asset.Software.Program"
    };

    /// <summary>取条目的显示标签；认不出时原样返回 Key。</summary>
    public static string Label(string key)
    {
        if (string.IsNullOrEmpty(key))
        {
            return string.Empty;
        }

        return Labels.TryGetValue(key, out string? resourceKey)
            ? Core.LocalizationService.Get(resourceKey)
            : key;
    }
}
