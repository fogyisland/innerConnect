using System.Collections.Generic;

namespace InnerConnect.Models;

/// <summary>
/// 连接窗口里网关下拉框的一项。
///
/// ## 为什么不用 <see cref="RdpGatewayProfile"/> 直接当选项
///
/// 下拉框第一项是「不使用网关」，它**不是一个网关**，只是「不选网关」这个选项。
/// 拿一个假的网关对象顶替的话，以后有人遍历下拉项直接入库，
/// 就会多出一条地址为空的垃圾网关。
/// </summary>
public sealed class RdpGatewayChoice
{
    private RdpGatewayChoice(RdpGatewayProfile? profile, string displayName)
    {
        Profile = profile;
        DisplayName = displayName;
    }

    /// <summary>对应的网关条目；「不使用网关」这一项为 null。</summary>
    public RdpGatewayProfile? Profile { get; }

    /// <summary>下拉框里显示的文字。</summary>
    public string DisplayName { get; }

    /// <summary>是否是「不使用网关」这一项。</summary>
    public bool IsNone => Profile is null;

    /// <summary>
    /// 显示用的文字。
    ///
    /// 覆盖 ToString 是为了读屏软件：下拉项的无障碍名称取自 ToString，
    /// 不覆盖的话读出来是「InnerConnect.Models.RdpGatewayChoice」。
    /// </summary>
    public override string ToString() => DisplayName;

    /// <summary>「不使用网关」选项。</summary>
    public static RdpGatewayChoice None(string displayName) => new(null, displayName);

    /// <summary>网关库里的一个条目。</summary>
    public static RdpGatewayChoice Of(RdpGatewayProfile profile) => new(profile, profile.Name);

    /// <summary>把网关库转成下拉框的选项列表，第一项永远是「不使用网关」。</summary>
    public static List<RdpGatewayChoice> BuildList(
        IEnumerable<RdpGatewayProfile> gateways,
        string noneDisplayName)
    {
        List<RdpGatewayChoice> choices = new() { None(noneDisplayName) };

        foreach (RdpGatewayProfile gateway in gateways)
        {
            choices.Add(Of(gateway));
        }

        return choices;
    }
}
