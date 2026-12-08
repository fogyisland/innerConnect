using System.Text.RegularExpressions;

namespace InnerConnect.Services;

/// <summary>
/// 服务指纹文案的**显示层**映射。
///
/// ## 为什么只在显示层做
///
/// <c>ServiceFingerprint.Product</c> / <c>Detail</c> 会拼进
/// <c>Hosts.Fingerprint</c> 摘要并落库，而 <c>VulnMatcher.ExtractIdentities</c>
/// 正是解析这两个字段：
/// - 结构化明细：HTTP 走 <c>FromHttpServerHeader(Product)</c>，SSH 走 <c>FromSshBanner(RawBanner)</c>；
/// - 只有摘要时：把摘要按 <c>" | "</c> 拆开，非 SSH 段**全部**喂给 <c>FromHttpServerHeader</c>。
///
/// 也就是说这些中文字符串是**漏洞比对的输入**。翻译写入层会改变比对结果，
/// 而且方向不可控——可能凭空多出（或少掉）一批命中，且不报错。
/// 项目对漏洞比对的约定是「宁可漏报不可误报」，所以写入层一个字都不能动。
///
/// ## 做法
///
/// 原值保持中文（数据与比对输入都不变），界面显示时用这里的映射转换：
/// - <b>整段精确匹配</b>：设备/产品/安全层等固定标签；
/// - <b>前缀 + 后缀模式</b>：<c>标题「…」</c>、<c>协议 0x…</c>、<c>… N 字节</c>
///   这类中间夹着真实数据的文案，只替换外壳、保留数据；
/// - <b>按 <c>" / "</c> 分段</b>后再匹配：摘要就是用这个分隔符拼的。
///
/// 认不出的段原样返回——不猜、不丢。原始 banner、页面标题、Telnet 提示等
/// 本来就是目标主机返回的数据，永远不翻译。
/// </summary>
public static class LocalizationFingerprints
{
    /// <summary>摘要的分段分隔符（与写入层一致，不能改）。</summary>
    private const string SegmentSeparator = " / ";

    /// <summary>整段精确匹配的标签。</summary>
    private static readonly (string Value, string ResourceKey)[] ExactMap =
    {
        // 产品名
        ("远程桌面服务", "L.Fingerprint.Product.Rdp"),
        ("SMB 文件共享", "L.Fingerprint.Product.Smb"),
        ("Telnet 服务", "L.Fingerprint.Product.Telnet"),
        ("HTTP 服务", "L.Fingerprint.Http.Service"),

        // RDP 安全层
        ("标准 RDP 安全层", "L.Fingerprint.Rdp.Standard"),
        ("RDP 标准安全层", "L.Fingerprint.Rdp.StandardSecurity"),
        ("CredSSP 混合", "L.Fingerprint.Rdp.CredSspMixed"),

        // 协商结果
        ("SMB 协商成功", "L.Fingerprint.Smb.Negotiated"),
        ("Telnet（明文协议）", "L.Fingerprint.Telnet.Plaintext"),

        // 设备 / 厂商（来自 DetectDistro 与 IdentifyWebProduct）
        ("海康设备", "L.Fingerprint.Vendor.Hikvision"),
        ("大华设备", "L.Fingerprint.Vendor.Dahua"),
        ("嵌入式（Dropbear）", "L.Fingerprint.Vendor.Embedded"),
        ("华为设备", "L.Fingerprint.Vendor.Huawei"),
        ("H3C 设备", "L.Fingerprint.Vendor.H3c"),
        ("深信服设备", "L.Fingerprint.Vendor.Sangfor"),
        ("Cisco 设备", "L.Fingerprint.Vendor.Cisco"),
        ("Padavan 路由", "L.Fingerprint.Vendor.Padavan"),
        ("HP 打印机", "L.Fingerprint.Printer.Hp"),
        ("Epson 打印机", "L.Fingerprint.Printer.Epson"),
        ("Canon 打印机", "L.Fingerprint.Printer.Canon"),
        ("Brother 打印机", "L.Fingerprint.Printer.Brother"),
        ("Kyocera 打印机", "L.Fingerprint.Printer.Kyocera")
    };

    /// <summary>
    /// 前缀 + 后缀模式：中间夹的是目标主机返回的真实数据，只替换外壳。
    /// 后缀为空表示「前缀之后全是数据」。
    /// </summary>
    private static readonly (string Prefix, string Suffix, string ResourceKey)[] PatternMap =
    {
        ("标题「", "」", "L.Fingerprint.Http.Title"),
        ("提示「", "」", "L.Fingerprint.Telnet.Hint"),
        ("协议 0x", string.Empty, "L.Fingerprint.Rdp.ProtocolHex"),
        ("SMB2 协商响应 ", " 字节", "L.Fingerprint.Smb.ResponseBytes"),
        ("IAC 协商 ", " 字节", "L.Fingerprint.Telnet.NegotiationBytes")
    };

    /// <summary>
    /// 取指纹文案的显示文本。
    ///
    /// 先对整串套一遍外壳模式（页面标题里可能自带 <c>" / "</c>，
    /// 先分段会把标题切碎），再按分隔符分段做精确匹配。
    /// </summary>
    public static string DisplayText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return string.Empty;
        }

        string whole = ApplyPatterns(text);

        if (!whole.Contains(SegmentSeparator, StringComparison.Ordinal))
        {
            return Translate(whole);
        }

        return string.Join(
            SegmentSeparator,
            whole.Split(SegmentSeparator, StringSplitOptions.None)
                .Select(Translate));
    }

    /// <summary>
    /// 某一段是否已被映射覆盖（精确标签或外壳模式）。
    ///
    /// 供测试使用：扫描器里每出现一个新的中文标签都必须登记，
    /// 否则英文界面会露出中文——不报错，只是混排。
    /// </summary>
    public static bool IsCovered(string? segment)
    {
        if (string.IsNullOrEmpty(segment))
        {
            return true;
        }

        foreach ((string value, _) in ExactMap)
        {
            if (string.Equals(value, segment, StringComparison.Ordinal))
            {
                return true;
            }
        }

        foreach ((string prefix, string suffix, _) in PatternMap)
        {
            if (MatchesPattern(segment, prefix, suffix))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>全部已登记的精确标签。用于校验映射是否覆盖完整。</summary>
    public static IReadOnlyList<string> KnownLabels { get; } =
        ExactMap.Select(item => item.Value).ToList();

    /// <summary>精确标签及其资源键。测试用它核对中英资源值。</summary>
    public static IReadOnlyList<(string Value, string ResourceKey)> KnownEntries { get; } =
        ExactMap.ToList();

    /// <summary>外壳模式及其资源键。测试用它核对占位符。</summary>
    public static IReadOnlyList<(string Prefix, string Suffix, string ResourceKey)> KnownPatterns { get; } =
        PatternMap.ToList();

    private static string ApplyPatterns(string text)
    {
        foreach ((string prefix, string suffix, string resourceKey) in PatternMap)
        {
            if (MatchesPattern(text, prefix, suffix))
            {
                string inner = suffix.Length == 0
                    ? text[prefix.Length..]
                    : text[prefix.Length..^suffix.Length];

                return Core.LocalizationService.Format(resourceKey, inner);
            }
        }

        return text;
    }

    /// <summary>
    /// 翻译单个分段：先精确标签，再外壳模式。
    ///
    /// 外壳模式必须在这里也走一遍——摘要用 <c>" / "</c> 拼接，
    /// <c>协议 0x1F</c>、<c>提示「login:」</c> 这类文案只会以**分段**形式出现，
    /// 只在整串上套模式会漏译。
    /// </summary>
    private static string Translate(string segment)
    {
        foreach ((string value, string resourceKey) in ExactMap)
        {
            if (string.Equals(value, segment, StringComparison.Ordinal))
            {
                return Core.LocalizationService.Get(resourceKey, value);
            }
        }

        return ApplyPatterns(segment);
    }

    private static bool MatchesPattern(string text, string prefix, string suffix)
    {
        if (!text.StartsWith(prefix, StringComparison.Ordinal))
        {
            return false;
        }

        if (suffix.Length == 0)
        {
            return text.Length > prefix.Length;
        }

        return text.Length > prefix.Length + suffix.Length
            && text.EndsWith(suffix, StringComparison.Ordinal);
    }
}
