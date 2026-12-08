namespace InnerConnect.Models;

/// <summary>
/// 「使用方式」下拉框的一项。
///
/// 单独一个类型是为了让下拉框既能显示本地化文字、又能带回枚举值：
/// 直接绑枚举会显示英文名（Always / Detect），用户看不懂。
/// </summary>
public sealed class RdpGatewayModeOption
{
    /// <summary>枚举值。</summary>
    public RdpGatewayMode Mode { get; init; }

    /// <summary>下拉框里显示的文字。</summary>
    public string DisplayName { get; init; } = string.Empty;
}
