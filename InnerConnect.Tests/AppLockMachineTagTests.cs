using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 程序锁的机器指纹兼容判定。
///
/// 背景：锁配置会绑定机器指纹，防止把数据库拷到别的机器绕过密码。
/// 但硬件指纹来自 WMI，而 WMI 在不少环境里会失败（服务被禁用、权限受限、
/// 组件损坏、精简版系统）。如果只做相等性比较，读不到指纹时得到空串，
/// 空串不等于已存标签 → 输对密码也被判为失败 → 用户被永久锁在门外，
/// 而且重启程序也没用。
///
/// 因此"读不到"必须与"不是同一台机器"区别对待。
/// </summary>
public sealed class AppLockMachineTagTests
{
    [Fact]
    public void 两边标签一致时允许解锁()
    {
        Assert.True(AppLockService.IsMachineTagCompatible("A1B2C3D4E5F60718", "A1B2C3D4E5F60718"));
    }

    [Fact]
    public void 标签不同说明换了机器_必须拒绝()
    {
        Assert.False(AppLockService.IsMachineTagCompatible("A1B2C3D4E5F60718", "0123456789ABCDEF"));
    }

    [Fact]
    public void 当前机器读不到指纹时_不能锁死用户()
    {
        // 空串 = WMI 失败，无法判断是否换机。此时应放行并继续校验密码，
        // 否则一次 WMI 故障就把用户的数据永久锁住了。
        Assert.True(AppLockService.IsMachineTagCompatible("A1B2C3D4E5F60718", string.Empty));
        Assert.True(AppLockService.IsMachineTagCompatible("A1B2C3D4E5F60718", null));
    }

    [Fact]
    public void 配置里没有绑定机器时放行()
    {
        // 历史配置或首次设置没写 MachineTag，不应因此拒绝解锁
        Assert.True(AppLockService.IsMachineTagCompatible(string.Empty, "0123456789ABCDEF"));
        Assert.True(AppLockService.IsMachineTagCompatible(null, "0123456789ABCDEF"));
    }

    [Fact]
    public void 两边都为空时放行()
    {
        Assert.True(AppLockService.IsMachineTagCompatible(null, null));
    }
}
