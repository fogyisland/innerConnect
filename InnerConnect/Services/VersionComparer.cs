using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace InnerConnect.Services;

/// <summary>
/// 版本区间比较结果。
///
/// 三态而不是布尔：无法可靠比较时必须能表达"不确定"，
/// 否则会把「拿不准」当成「命中」，产生大量误报。
/// </summary>
public enum VersionMatchResult
{
    /// <summary>版本落在区间内。</summary>
    Match,

    /// <summary>版本确定不在区间内。</summary>
    NoMatch,

    /// <summary>
    /// 无法可靠比较（版本串形态不认识、区间端点缺失等）。
    ///
    /// 调用方应当把它当作"不命中"，并在需要时提示人工核实——
    /// 宁可漏报也不要误报：误报会让用户去修不存在的问题。
    /// </summary>
    Inconclusive
}

/// <summary>
/// 版本号比较与区间判定。
///
/// ## 为什么不用字符串比较
///
/// `10.0.0.9` 按字符串会排在 `10.0.0.10` 前面（`'9' > '1'`），
/// 区间判断会完全错乱。
///
/// ## 比较规则
///
/// 1. 按 `.` 分段，逐段比较；
/// 2. 段内前缀数字按数值比（`9` < `10`）；
/// 3. 数字相同则比较后续字母部分（`8.9p1` > `8.9`，因为补丁号更高）；
/// 4. 缺失的段按 0 处理（`1.2` 等价于 `1.2.0`）；
/// 5. 遇到无法解析的形态返回 <see cref="VersionMatchResult.Inconclusive"/>。
///
/// ## 已知的准确性边界
///
/// - 不处理语义化版本的 pre-release 优先级（`1.0.0-alpha` vs `1.0.0`）。
///   遇到这类形态一律返回 Inconclusive，避免给出错误结论。
/// - Windows build 的第四段（修订号）扫描拿不到，NVD 的区间却包含它。
///   此时会把"不知道修订号"的主机判为命中，**这是误报来源**，
///   报告必须标注「需确认补丁状态」。
/// </summary>
public static class VersionComparer
{
    /// <summary>
    /// 判断版本是否落在 [start, end] 区间内。
    /// </summary>
    /// <param name="version">待判断的版本（已由 VersionNormalizer 清理）。</param>
    /// <param name="start">区间下界，空串表示不限。</param>
    /// <param name="end">区间上界，空串表示不限。</param>
    /// <param name="startInclusive">下界是否含等号。</param>
    /// <param name="endInclusive">上界是否含等号。</param>
    public static VersionMatchResult IsInRange(
        string version, string start, string end, bool startInclusive, bool endInclusive)
    {
        if (string.IsNullOrWhiteSpace(version))
        {
            // 没有版本就无法判断区间；"全部版本"的条目另由调用方处理。
            return VersionMatchResult.Inconclusive;
        }

        bool hasStart = !string.IsNullOrWhiteSpace(start);
        bool hasEnd = !string.IsNullOrWhiteSpace(end);

        if (!hasStart && !hasEnd)
        {
            // 区间两端都为空：NVD 表示"全部版本受影响"。
            // 这类条目命中与否不依赖版本，可以直接判命中。
            return VersionMatchResult.Match;
        }

        if (hasStart)
        {
            int lower = Compare(version, start);
            if (lower == int.MinValue)
            {
                return VersionMatchResult.Inconclusive;
            }

            if (startInclusive ? lower < 0 : lower <= 0)
            {
                return VersionMatchResult.NoMatch;
            }
        }

        if (hasEnd)
        {
            int upper = Compare(version, end);
            if (upper == int.MinValue)
            {
                return VersionMatchResult.Inconclusive;
            }

            if (endInclusive ? upper > 0 : upper >= 0)
            {
                return VersionMatchResult.NoMatch;
            }
        }

        return VersionMatchResult.Match;
    }

    /// <summary>
    /// 比较两个版本号。
    ///
    /// 返回负数表示 left 更旧、正数表示 left 更新、0 表示相同。
    /// 无法可靠比较时返回 <see cref="int.MinValue"/>。
    /// </summary>
    public static int Compare(string left, string right)
    {
        if (string.IsNullOrWhiteSpace(left) || string.IsNullOrWhiteSpace(right))
        {
            return int.MinValue;
        }

        // pre-release 标记（alpha/beta/rc/pre）不做优先级判断：
        // 语义化版本的规则较复杂，判错会给出错误结论。
        if (HasPreReleaseMarker(left) || HasPreReleaseMarker(right))
        {
            return int.MinValue;
        }

        string[] leftParts = left.Split('.');
        string[] rightParts = right.Split('.');
        int length = Math.Max(leftParts.Length, rightParts.Length);

        for (int index = 0; index < length; index++)
        {
            // 缺失的段按 0 处理：1.2 与 1.2.0 视为相同。
            string leftPart = index < leftParts.Length ? leftParts[index] : "0";
            string rightPart = index < rightParts.Length ? rightParts[index] : "0";

            int segmentCompare = CompareSegment(leftPart, rightPart);
            if (segmentCompare == int.MinValue)
            {
                return int.MinValue;
            }

            if (segmentCompare != 0)
            {
                return segmentCompare;
            }
        }

        return 0;
    }

    /// <summary>
    /// 比较单个版本段。
    ///
    /// 段可能是纯数字（`9`）、数字+字母（`9p1`）、纯字母（`sp1`）。
    /// 规则：先比前缀数字，再比剩余字母部分（按文本）。
    /// </summary>
    private static int CompareSegment(string left, string right)
    {
        (long leftNumber, string leftSuffix) = SplitSegment(left);
        (long rightNumber, string rightSuffix) = SplitSegment(right);

        if (leftNumber == long.MinValue || rightNumber == long.MinValue)
        {
            return int.MinValue;
        }

        if (leftNumber != rightNumber)
        {
            return leftNumber.CompareTo(rightNumber);
        }

        // 数字相同：有字母后缀的视为更新（8.9p1 > 8.9）。
        bool leftHasSuffix = leftSuffix.Length > 0;
        bool rightHasSuffix = rightSuffix.Length > 0;

        if (leftHasSuffix && !rightHasSuffix)
        {
            return 1;
        }

        if (!leftHasSuffix && rightHasSuffix)
        {
            return -1;
        }

        if (!leftHasSuffix)
        {
            return 0;
        }

        // 两边都有后缀：按文本比。
        return string.CompareOrdinal(leftSuffix, rightSuffix);
    }

    /// <summary>
    /// 把段拆成（前缀数字, 剩余部分）。
    ///
    /// `9p1` → (9, "p1")；`0` → (0, "")；`sp1` → (0, "sp1")；
    /// 无法解析（空串）返回 long.MinValue。
    /// </summary>
    private static (long Number, string Suffix) SplitSegment(string segment)
    {
        string trimmed = segment.Trim();
        if (trimmed.Length == 0)
        {
            return (long.MinValue, string.Empty);
        }

        int digitEnd = 0;
        while (digitEnd < trimmed.Length && char.IsDigit(trimmed[digitEnd]))
        {
            digitEnd++;
        }

        string numberPart = trimmed[..digitEnd];
        string suffix = trimmed[digitEnd..];

        // 纯字母段（`sp1`、`final`）的数字部分视为 0。
        if (numberPart.Length == 0)
        {
            return (0, suffix);
        }

        if (!long.TryParse(numberPart, NumberStyles.None, CultureInfo.InvariantCulture, out long value))
        {
            // 数字过大溢出：无法可靠比较。
            return (long.MinValue, string.Empty);
        }

        // 后缀里如果还有数字（`p1`、`rc2`），保留原样按文本比。
        return (value, suffix);
    }

    private static bool HasPreReleaseMarker(string version) =>
        version.Contains("alpha", StringComparison.OrdinalIgnoreCase)
        || version.Contains("beta", StringComparison.OrdinalIgnoreCase)
        || version.Contains("-rc", StringComparison.OrdinalIgnoreCase)
        || version.Contains("pre", StringComparison.OrdinalIgnoreCase)
        || version.Contains("snapshot", StringComparison.OrdinalIgnoreCase)
        || version.Contains("dev", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// 判断主机版本是否"可能缺少修订号"。
    ///
    /// NVD 的 Windows 区间用完整版本（如 `10.0.17763.9376`），
    /// 而 WMI 只能拿到 `10.0.17763`。此时判定命中是不可靠的，
    /// 报告必须标注「需确认补丁状态」。
    /// </summary>
    public static bool IsTruncatedAgainst(string hostVersion, string boundary)
    {
        if (string.IsNullOrWhiteSpace(hostVersion) || string.IsNullOrWhiteSpace(boundary))
        {
            return false;
        }

        int hostSegments = hostVersion.Split('.').Length;
        int boundarySegments = boundary.Split('.').Length;

        return hostSegments < boundarySegments;
    }
}
