using System;
using System.Collections.Generic;
using System.Linq;
using InnerConnect.Models;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 列表勾选状态。
///
/// 勾选状态放在 <see cref="HostInfo.IsSelected"/> 上（行内复选框直接绑定），
/// 因此有几条容易写错的地方：
/// - <see cref="HostInfo.Clone"/> 不能把它带上（克隆出来的副本不该继承勾选）；
/// - 勾选变化必须能通知外部（ViewModel 靠订阅 PropertyChanged 更新按钮可用性）；
/// - 落库与比对逻辑不能读它。
/// </summary>
public sealed class HostSelectionTests
{
    [Fact]
    public void IsSelected_变化时触发属性通知()
    {
        HostInfo host = new() { IpAddress = "10.0.0.1" };
        List<string> changed = new();
        host.PropertyChanged += (_, e) => changed.Add(e.PropertyName ?? string.Empty);

        host.IsSelected = true;

        Assert.Contains(nameof(HostInfo.IsSelected), changed);
    }

    [Fact]
    public void IsSelected_默认未勾选()
    {
        Assert.False(new HostInfo().IsSelected);
    }

    [Fact]
    public void Clone_不继承勾选状态()
    {
        // 克隆用于编辑窗口：编辑不该改变原行的勾选，
        // 也不该让保存后的副本带着勾选状态回去。
        HostInfo host = new() { IpAddress = "10.0.0.1", IsSelected = true };

        HostInfo clone = host.Clone();

        Assert.False(clone.IsSelected);
        Assert.True(host.IsSelected);
    }

    [Fact]
    public void Clone_勾选状态不影响任何业务字段()
    {
        HostInfo host = new()
        {
            IpAddress = "10.0.0.1",
            Alias = "web01",
            MacAddress = "AA-BB-CC-DD-EE-FF",
            Fingerprint = "SSH 2.0 / OpenSSH 8.9p1"
        };

        host.IsSelected = true;
        HostInfo clone = host.Clone();

        Assert.Equal(host.IpAddress, clone.IpAddress);
        Assert.Equal(host.Alias, clone.Alias);
        Assert.Equal(host.MacAddress, clone.MacAddress);
        Assert.Equal(host.Fingerprint, clone.Fingerprint);
    }

    [Fact]
    public void 勾选状态与扫描判定互不干扰()
    {
        // IsSelected 是纯界面状态，不参与任何安全判定。
        HostInfo host = new()
        {
            IpAddress = "10.0.0.1",
            IsAlive = true,
            IsPort22Open = true,
            IsSelected = true
        };

        Assert.True(host.HasConnectablePort);
        Assert.True(host.IsAlive);

        host.IsSelected = false;

        Assert.True(host.HasConnectablePort);
        Assert.True(host.IsAlive);
    }

    [Fact]
    public void 多次切换勾选状态保持一致()
    {
        HostInfo host = new() { IpAddress = "10.0.0.1" };

        host.IsSelected = true;
        Assert.True(host.IsSelected);

        host.IsSelected = false;
        Assert.False(host.IsSelected);

        host.IsSelected = true;
        Assert.True(host.IsSelected);
    }

    [Fact]
    public void 重复设置相同值不重复触发通知()
    {
        // ObservableObject.Set 只在值真的变化时通知，
        // 这让「全选当前页」对已勾选行不会产生多余刷新。
        HostInfo host = new() { IpAddress = "10.0.0.1", IsSelected = true };
        int notifications = 0;
        host.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(HostInfo.IsSelected))
            {
                notifications++;
            }
        };

        host.IsSelected = true;

        Assert.Equal(0, notifications);
    }
}