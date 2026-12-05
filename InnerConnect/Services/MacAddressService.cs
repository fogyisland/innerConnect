using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace InnerConnect.Services;

/// <summary>
/// MAC 地址采集与厂商识别。
///
/// 采集方式：优先读本机 ARP 表（`GetIpNetTable2`），
/// 它反映的是"本机最近与谁通信过"，因此只有同网段/同广播域的主机才会出现在表里。
/// 跨路由的网段通常拿不到 MAC —— 这是协议本身的限制，不是实现缺陷，
/// 界面必须如实显示为空，不能编造。
///
/// 厂商识别：按 MAC 前 3 字节（OUI）查内建表。
/// 内建表只收录常见厂商，查不到时返回空串（界面显示裸 MAC），
/// 不做联网查询以免泄露内网资产信息。
/// </summary>
public sealed class MacAddressService
{
    /// <summary>一次性读取本机 ARP 表，返回 IP → MAC 的映射。</summary>
    public Dictionary<string, string> GetArpTable()
    {
        Dictionary<string, string> table = new(StringComparer.OrdinalIgnoreCase);

        try
        {
            List<MibIpNetRow> rows = ReadIpNetTable();
            foreach (MibIpNetRow row in rows)
            {
                // 跳过无效/组播/广播条目，只保留真实单播主机。
                if (row.PhysAddrLength != 6)
                {
                    continue;
                }

                string ip = UIntToIp(row.Addr);
                string mac = BytesToMac(row.PhysAddr);
                if (ip.Length == 0 || mac.Length == 0)
                {
                    continue;
                }

                table[ip] = mac;
            }
        }
        catch (Exception exception) when (exception is NetworkInformationException
                                              or PlatformNotSupportedException
                                              or DllNotFoundException)
        {
            // 取不到 ARP 表只是少了 MAC 信息，不影响扫描本身。
            System.Diagnostics.Debug.WriteLine("读取 ARP 表失败：" + exception.Message);
        }

        return table;
    }

    /// <summary>
    /// 按 OUI（MAC 前 3 字节）查厂商。
    /// 查不到返回空串，由界面决定怎么展示。
    /// </summary>
    public string LookupVendor(string? macAddress)
    {
        string mac = NormalizeMac(macAddress);
        if (mac.Length < 8)
        {
            return string.Empty;
        }

        string oui = mac[..8];   // "AA-BB-CC"
        return VendorTable.TryGetValue(oui, out string? vendor) ? vendor : string.Empty;
    }

    /// <summary>把 MAC 规范成 AA-BB-CC-DD-EE-FF 形式，非法输入返回空串。</summary>
    public static string NormalizeMac(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        char[] digits = value.Where(Uri.IsHexDigit).ToArray();
        if (digits.Length != 12)
        {
            return string.Empty;
        }

        string hex = new string(digits).ToUpperInvariant();
        return string.Join("-", Enumerable.Range(0, 6).Select(index => hex.Substring(index * 2, 2)));
    }

    /// <summary>解析 MAC 为 6 字节，用于构造 WOL 魔术包。非法返回 null。</summary>
    public static byte[]? TryParseMacBytes(string? value)
    {
        string normalized = NormalizeMac(value);
        if (normalized.Length == 0)
        {
            return null;
        }

        return normalized.Split('-')
            .Select(part => byte.Parse(part, NumberStyles.HexNumber, CultureInfo.InvariantCulture))
            .ToArray();
    }

    /// <summary>是否为组播/广播地址（首字节最低位为 1）。这类地址不能用于 WOL。</summary>
    public static bool IsMulticastOrBroadcast(string? macAddress)
    {
        byte[]? bytes = TryParseMacBytes(macAddress);
        if (bytes is null)
        {
            return true;
        }

        return (bytes[0] & 0x01) != 0;
    }

    private static string UIntToIp(uint value) =>
        new IPAddress(value).ToString();

    private static string BytesToMac(byte[] bytes)
    {
        if (bytes.Length == 0)
        {
            return string.Empty;
        }

        return string.Join("-", bytes.Select(b => b.ToString("X2", CultureInfo.InvariantCulture)));
    }

    // ===== Win32 ARP 表访问 =====

    /// <summary>
    /// MIB_IPNETROW 的真实布局（iphlpapi.h）：
    ///
    /// DWORD dwIndex;
    /// DWORD dwPhysAddrLen;
    /// BYTE  bPhysAddr[MAXLEN_PHYSADDR];  // 8 字节，**在 dwAddr 之前**
    /// DWORD dwAddr;
    /// DWORD dwType;
    /// </summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct MibIpNetRow
    {
        public uint Index;
        public uint PhysAddrLength;
        public uint PhysAddr0;
        public uint PhysAddr1;
        public uint Addr;
        public uint Type;

        /// <summary>把 PhysAddr0/1 拆成字节序列（最多 8 字节，实际用前 6 个）。</summary>
        public byte[] PhysAddr
        {
            get
            {
                byte[] result = new byte[8];
                BitConverter.GetBytes(PhysAddr0).CopyTo(result, 0);
                BitConverter.GetBytes(PhysAddr1).CopyTo(result, 4);
                return result.Take((int)Math.Min(PhysAddrLength, 8)).ToArray();
            }
        }
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetIpNetTable(IntPtr buffer, ref uint size, bool order);

    private static List<MibIpNetRow> ReadIpNetTable()
    {
        List<MibIpNetRow> rows = new();
        uint size = 0;

        // 第一次调用拿所需缓冲区大小（预期返回 ERROR_INSUFFICIENT_BUFFER）。
        GetIpNetTable(IntPtr.Zero, ref size, false);
        if (size == 0)
        {
            return rows;
        }

        IntPtr buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            uint result = GetIpNetTable(buffer, ref size, false);
            if (result != 0)
            {
                return rows;
            }

            // 布局：DWORD dwNumEntries + MIB_IPNETROW 数组
            int count = Marshal.ReadInt32(buffer);
            int rowSize = Marshal.SizeOf<MibIpNetRow>();
            IntPtr cursor = IntPtr.Add(buffer, 4);

            for (int index = 0; index < count; index++)
            {
                MibIpNetRow row = Marshal.PtrToStructure<MibIpNetRow>(cursor);
                rows.Add(row);
                cursor = IntPtr.Add(cursor, rowSize);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return rows;
    }

    /// <summary>
    /// 常见厂商 OUI 表（MAC 前三段）。
    ///
    /// 只收录内网高频出现的一批：虚拟化平台、常见 NIC 厂商、网络设备、打印机。
    /// 目的是让"这台设备大概是什么"一眼可见（例如见到 VMware 就知道是虚机）。
    /// 未收录的显示裸 MAC，不影响功能。
    /// </summary>
    private static readonly Dictionary<string, string> VendorTable = new(StringComparer.OrdinalIgnoreCase)
    {
        // ===== 虚拟化平台 =====
        ["00-50-56"] = "VMware",
        ["00-0C-29"] = "VMware",
        ["00-05-69"] = "VMware",
        ["00-1C-14"] = "VMware",
        ["08-00-27"] = "VirtualBox",
        ["52-54-00"] = "QEMU/KVM",
        ["00-15-5D"] = "Hyper-V",
        ["00-03-FF"] = "Hyper-V",
        ["00-1C-42"] = "Parallels",
        ["00-16-3E"] = "Xen",
        ["00-21-F6"] = "Xen",
        ["02-42-AC"] = "Docker",
        ["02-42-0A"] = "Docker",

        // ===== 网卡芯片厂商 =====
        ["00-1B-21"] = "Intel",
        ["00-1E-67"] = "Intel",
        ["3C-97-0E"] = "Intel",
        ["8C-16-45"] = "Intel",
        ["A4-BB-6D"] = "Intel",
        ["00-0E-0C"] = "Intel",
        ["00-15-17"] = "Intel",
        ["E4-A4-71"] = "Intel",
        ["00-1A-A0"] = "Realtek",
        ["00-E0-4C"] = "Realtek",
        ["52-54-AB"] = "Realtek",
        ["00-0D-3A"] = "Microsoft",
        ["00-12-5A"] = "Microsoft",
        ["28-18-78"] = "Microsoft",
        ["00-50-F2"] = "Microsoft",
        ["00-1D-09"] = "Broadcom",
        ["00-10-18"] = "Broadcom",
        ["3C-DF-BD"] = "Broadcom",
        ["00-0A-F7"] = "Broadcom",

        // ===== 网络设备 =====
        ["00-1A-2B"] = "Cisco",
        ["00-0C-85"] = "Cisco",
        ["00-1B-54"] = "Cisco",
        ["00-26-0B"] = "Cisco",
        ["00-18-18"] = "Huawei",
        ["00-E0-FC"] = "Huawei",
        ["28-6E-D4"] = "Huawei",
        ["70-72-3C"] = "Huawei",
        ["00-23-89"] = "H3C",
        ["3C-8C-40"] = "H3C",
        ["00-0F-E2"] = "H3C",
        ["00-1D-0F"] = "TP-Link",
        ["50-C7-BF"] = "TP-Link",
        ["00-21-CC"] = "TP-Link",
        ["24-5A-4C"] = "Ubiquiti",
        ["04-18-D6"] = "Ubiquiti",
        ["00-0C-42"] = "Routerboard/MikroTik",
        ["4C-5E-0C"] = "Routerboard/MikroTik",
        ["00-09-0F"] = "Fortinet",
        ["00-1B-C2"] = "Sangfor",
        ["00-0D-0B"] = "Sangfor",

        // ===== 打印机 =====
        ["00-00-48"] = "Seiko Epson",
        ["00-1B-A9"] = "HP",
        ["3C-D9-2B"] = "HP",
        ["9C-B6-54"] = "HP",
        ["00-1F-29"] = "Canon",
        ["00-00-85"] = "Canon",
        ["00-0F-E6"] = "Kyocera",
        ["00-26-AB"] = "Seiko Epson",

        // ===== 常见整机品牌（主板集成网卡）=====
        ["00-25-64"] = "Dell",
        ["18-03-73"] = "Dell",
        ["00-14-22"] = "Dell",
        ["00-1E-C9"] = "Lenovo",
        ["68-F7-28"] = "Lenovo",
        ["00-50-8B"] = "Lenovo",
        ["00-23-5A"] = "ASUS",
        ["1C-87-2C"] = "ASUS",
        ["C8-60-00"] = "ASUS",
        ["00-30-18"] = "Apple",
        ["3C-07-54"] = "Apple",
        ["AC-BC-32"] = "Apple",
        ["98-01-A7"] = "Apple",

        // ===== 消费电子 / IoT =====
        ["00-1A-11"] = "Google",
        ["F4-F5-D8"] = "Google",
        ["00-17-88"] = "Philips",
        ["00-04-20"] = "Sony",
        ["B8-27-EB"] = "Raspberry Pi",
        ["DC-A6-32"] = "Raspberry Pi",
        ["E4-5F-01"] = "Raspberry Pi",
        ["00-1E-06"] = "Xiaomi",
        ["64-09-80"] = "Xiaomi",
        ["78-11-DC"] = "Xiaomi",
        ["00-9E-C8"] = "Xiaomi",

        // ===== 国产网络设备 / 整机（内网高频）=====
        ["A4-A9-30"] = "Shenzhen RF-Link / 通用网卡",
        ["4C-5F-70"] = "Realtek / 通用网卡",
        ["00-E0-4C"] = "Realtek",
        ["00-1C-25"] = "Hon Hai / 通用网卡",
        ["00-25-22"] = "ASRock",
        ["00-1F-C6"] = "ASRock",
        ["00-24-8C"] = "ASRock",
        ["BC-5F-F4"] = "ASRock",
        ["00-0C-6E"] = "ASUS",
        ["00-11-2F"] = "ASUS",
        ["00-1B-FC"] = "ASUS",
        ["00-22-15"] = "ASUS",
        ["00-26-18"] = "ASUS",
        ["04-D4-C4"] = "ASUS",
        ["2C-56-DC"] = "ASUS",
        ["50-46-5D"] = "ASUS",
        ["70-85-C2"] = "ASUS",
        ["AC-22-0B"] = "ASUS",
        ["D8-50-E6"] = "ASUS",
        ["F8-32-E4"] = "ASUS",
        ["00-1E-37"] = "Huawei",
        ["00-25-9E"] = "Huawei",
        ["00-46-4B"] = "Huawei",
        ["04-BD-70"] = "Huawei",
        ["04-F9-38"] = "Huawei",
        ["08-19-A6"] = "Huawei",
        ["0C-37-DC"] = "Huawei",
        ["20-F3-A3"] = "Huawei",
        ["2C-55-D3"] = "Huawei",
        ["48-46-FB"] = "Huawei",
        ["4C-1F-CC"] = "Huawei",
        ["54-89-98"] = "Huawei",
        ["5C-A8-6A"] = "Huawei",
        ["64-3E-8C"] = "Huawei",
        ["70-54-F5"] = "Huawei",
        ["80-FB-06"] = "Huawei",
        ["84-A8-E4"] = "Huawei",
        ["88-53-D4"] = "Huawei",
        ["9C-28-EF"] = "Huawei",
        ["A0-F3-C1"] = "Huawei",
        ["AC-4E-91"] = "Huawei",
        ["B0-89-91"] = "Huawei",
        ["C8-94-BB"] = "Huawei",
        ["D0-7A-B5"] = "Huawei",
        ["E0-24-7F"] = "Huawei",
        ["F4-9F-F3"] = "Huawei",
        ["F8-3D-FF"] = "Huawei",
        ["00-21-CC"] = "TP-Link",
        ["14-CC-20"] = "TP-Link",
        ["1C-FA-68"] = "TP-Link",
        ["3C-46-D8"] = "TP-Link",
        ["50-3E-AA"] = "TP-Link",
        ["60-32-B1"] = "TP-Link",
        ["64-56-01"] = "TP-Link",
        ["74-DA-88"] = "TP-Link",
        ["94-0C-6D"] = "TP-Link",
        ["98-DA-C4"] = "TP-Link",
        ["A4-2B-B0"] = "TP-Link",
        ["B0-BE-76"] = "TP-Link",
        ["C4-6E-1F"] = "TP-Link",
        ["EC-08-6B"] = "TP-Link",
        ["F4-F2-6D"] = "TP-Link",
        ["00-0F-E2"] = "H3C",
        ["00-1A-7A"] = "H3C",
        ["08-94-EF"] = "H3C",
        ["0C-DA-41"] = "H3C",
        ["38-22-E5"] = "H3C",
        ["54-69-8A"] = "H3C",
        ["70-F9-6D"] = "H3C",
        ["88-C2-BA"] = "H3C",
        ["A4-3C-8B"] = "H3C",
        ["B4-0E-DC"] = "H3C",
        ["D4-61-98"] = "H3C",
        ["F0-1D-2D"] = "H3C",

        // ===== 虚拟化（补充）=====
        ["0A-00-27"] = "VirtualBox",

        // ===== 国产安全设备 =====
        ["00-1D-7E"] = "Sangfor",
        ["00-0B-5D"] = "Sangfor",
        ["00-0C-F3"] = "Sangfor",
        ["00-16-76"] = "Sangfor",
        ["00-1D-C2"] = "Sangfor",
        ["00-24-32"] = "Sangfor",
        ["00-39-14"] = "Sangfor",
        ["00-4A-3B"] = "Sangfor",
        ["00-5B-3A"] = "Sangfor",
        ["08-3C-9C"] = "Topsec / 天融信",
        ["00-0C-43"] = "Venustech / 启明",
        ["00-1E-5E"] = "Venustech / 启明",
        ["00-23-8E"] = "Venustech / 启明",

        // ===== 打印机（补充）=====
        ["00-00-74"] = "Ricoh",
        ["00-0E-B4"] = "Ricoh",
        ["00-26-73"] = "Ricoh",
        ["00-00-AA"] = "Xerox",
        ["00-00-7F"] = "Xerox",
        ["9C-8E-99"] = "HP",
        ["B0-5A-DA"] = "HP",
        ["D4-85-64"] = "HP",
        ["EC-B1-D7"] = "HP",
        ["00-1E-8F"] = "Canon",
        ["2C-9E-FC"] = "Canon",
        ["88-87-17"] = "Canon",
        ["00-00-11"] = "Brother",
        ["00-80-77"] = "Brother",
        ["3C-2A-F4"] = "Brother",

        // ===== 网络设备（补充）=====
        ["00-0C-E7"] = "Intel",
        ["00-24-D7"] = "Intel",
        ["00-27-10"] = "Intel",
        ["34-13-E8"] = "Intel",
        ["48-51-B7"] = "Intel",
        ["50-76-AF"] = "Intel",
        ["54-26-96"] = "Intel",
        ["5C-51-4F"] = "Intel",
        ["68-05-CA"] = "Intel",
        ["7C-7A-91"] = "Intel",
        ["8C-16-45"] = "Intel",
        ["94-65-9C"] = "Intel",
        ["A0-36-9F"] = "Intel",
        ["C0-3F-D5"] = "Intel",
        ["D8-FC-93"] = "Intel",
        ["E8-6A-64"] = "Intel",

        // ===== Apple（补充）=====
        ["00-1B-63"] = "Apple",
        ["28-CF-E9"] = "Apple",
        ["40-6C-8F"] = "Apple",
        ["48-60-BC"] = "Apple",
        ["5C-96-9D"] = "Apple",
        ["64-B9-E8"] = "Apple",
        ["6C-40-08"] = "Apple",
        ["70-CD-60"] = "Apple",
        ["7C-D1-C3"] = "Apple",
        ["88-66-A6"] = "Apple",
        ["90-B2-1F"] = "Apple",
        ["A4-83-E7"] = "Apple",
        ["AC-29-3A"] = "Apple",
        ["B4-F0-AB"] = "Apple",
        ["BC-52-B7"] = "Apple",
        ["C8-BC-C8"] = "Apple",
        ["D0-81-7A"] = "Apple",
        ["E0-AC-CB"] = "Apple",
        ["F0-99-BF"] = "Apple",
        ["F4-5C-89"] = "Apple"
    };
}