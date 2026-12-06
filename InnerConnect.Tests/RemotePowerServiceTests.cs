using System;
using System.Linq;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 远程电源操作的参数与错误映射。
///
/// 真正执行关机需要真实目标机与管理员凭据，无法在单测里跑；
/// 这里覆盖能在本地验证的部分：输入校验、错误分类、动作分流。
///
/// 最关键的一条：**休眠不能走 WMI 关机方法**——
/// Win32Shutdown 只支持注销/关机/重启/断电，没有休眠。
/// 如果误用关机标志，用户点「休眠」会得到「已成功」但机器其实关机了。
/// </summary>
public sealed class RemotePowerServiceTests
{
    private readonly RemotePowerService _service = new();

    // ===== 输入校验 =====

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void Execute_目标为空时立即失败(string? host)
    {
        RemotePowerOutcome outcome = _service.Execute(
            host!, "admin", "pass", null, RemotePowerService.PowerAction.Shutdown);

        Assert.False(outcome.Succeeded);
        Assert.Equal(RemotePowerResult.Failed, outcome.Result);
        Assert.Contains("为空", outcome.Message);
    }

    // ===== 动作分流：休眠不得走关机路径 =====

    [Theory]
    [InlineData(RemotePowerService.PowerAction.Hibernate, true)]
    [InlineData(RemotePowerService.PowerAction.Sleep, true)]
    [InlineData(RemotePowerService.PowerAction.Shutdown, false)]
    [InlineData(RemotePowerService.PowerAction.Reboot, false)]
    public void RequiresHibernatePath_休眠与睡眠走独立路径(
        RemotePowerService.PowerAction action, bool expected)
    {
        // 关键：Win32Shutdown 没有休眠。若把休眠当成关机执行，
        // 用户点「休眠」会看到「已成功」但机器实际关机了。
        Assert.Equal(expected, RemotePowerService.RequiresHibernatePath(action));
    }

    // ===== 错误分类 =====

    [Theory]
    [InlineData(System.Management.ManagementStatus.AccessDenied, RemotePowerResult.AccessDenied)]
    [InlineData(System.Management.ManagementStatus.InvalidNamespace, RemotePowerResult.Unreachable)]
    [InlineData(System.Management.ManagementStatus.NotFound, RemotePowerResult.Unreachable)]
    [InlineData(System.Management.ManagementStatus.CallCanceled, RemotePowerResult.Unreachable)]
    [InlineData(System.Management.ManagementStatus.Timedout, RemotePowerResult.Unreachable)]
    [InlineData(System.Management.ManagementStatus.Failed, RemotePowerResult.Failed)]
    public void MapErrorCode_把WMI错误映射成可读原因(
        System.Management.ManagementStatus status, RemotePowerResult expected)
    {
        RemotePowerOutcome outcome = RemotePowerService.MapErrorCode(status, "raw");

        Assert.Equal(expected, outcome.Result);
        Assert.False(string.IsNullOrWhiteSpace(outcome.Message));
    }

    [Fact]
    public void MapErrorCode_访问被拒时提示管理员权限()
    {
        RemotePowerOutcome outcome = RemotePowerService.MapErrorCode(
            System.Management.ManagementStatus.AccessDenied, "denied");

        Assert.Contains("管理员", outcome.Message);
    }

    [Fact]
    public void MapErrorCode_超时时提示可能离线或被拦截()
    {
        RemotePowerOutcome outcome = RemotePowerService.MapErrorCode(
            System.Management.ManagementStatus.Timedout, "timeout");

        Assert.Contains("超时", outcome.Message);
        Assert.Contains("防火墙", outcome.Message);
    }

    // ===== 结果模型 =====

    [Fact]
    public void RemotePowerOutcome_Succeeded只在Accepted时为true()
    {
        Assert.True(new RemotePowerOutcome { Result = RemotePowerResult.Accepted }.Succeeded);

        foreach (RemotePowerResult result in Enum.GetValues<RemotePowerResult>())
        {
            if (result == RemotePowerResult.Accepted)
            {
                continue;
            }

            Assert.False(new RemotePowerOutcome { Result = result }.Succeeded);
        }
    }

    [Fact]
    public void 电源动作枚举覆盖四种操作()
    {
        // 少一种就会让界面按钮无对应实现。
        RemotePowerService.PowerAction[] actions = Enum.GetValues<RemotePowerService.PowerAction>();

        Assert.Contains(RemotePowerService.PowerAction.Shutdown, actions);
        Assert.Contains(RemotePowerService.PowerAction.Reboot, actions);
        Assert.Contains(RemotePowerService.PowerAction.Hibernate, actions);
        Assert.Contains(RemotePowerService.PowerAction.Sleep, actions);
    }
}

/// <summary>
/// 详情窗口的电源按钮状态。
///
/// 按钮是否可点直接决定用户会不会点到必然失败的操作，
/// 因此按「有无 MAC」「目标是否在线」逐项断言。
/// </summary>
[Collection(UiCollection.Name)]
public sealed class HostDetailPowerButtonTests
{
    private sealed class Snapshot
    {
        public bool PowerOnEnabled { get; init; }
        public bool PowerOffEnabled { get; init; }
        public bool RebootEnabled { get; init; }
        public bool HibernateEnabled { get; init; }
        public string PowerOnTip { get; init; } = string.Empty;
        public string PowerOffTip { get; init; } = string.Empty;
    }

    private static Snapshot Read(Models.HostInfo host)
    {
        Snapshot? snapshot = null;

        Exception? error = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();
            Views.HostDetailWindow window = new(host, Array.Empty<ServiceFingerprint>());
            window.UpdateLayout();

            System.Windows.Controls.Button on =
                (System.Windows.Controls.Button)window.FindName("BtnPowerOn")!;
            System.Windows.Controls.Button off =
                (System.Windows.Controls.Button)window.FindName("BtnPowerOff")!;
            System.Windows.Controls.Button reboot =
                (System.Windows.Controls.Button)window.FindName("BtnReboot")!;
            System.Windows.Controls.Button hibernate =
                (System.Windows.Controls.Button)window.FindName("BtnHibernate")!;

            snapshot = new Snapshot
            {
                PowerOnEnabled = on.IsEnabled,
                PowerOffEnabled = off.IsEnabled,
                RebootEnabled = reboot.IsEnabled,
                HibernateEnabled = hibernate.IsEnabled,
                PowerOnTip = on.ToolTip?.ToString() ?? string.Empty,
                PowerOffTip = off.ToolTip?.ToString() ?? string.Empty
            };

            window.Close();
        });

        Assert.Null(error);
        Assert.NotNull(snapshot);
        return snapshot!;
    }

    [Fact]
    public void 无MAC时开机按钮禁用并说明原因()
    {
        Snapshot s = Read(new Models.HostInfo
        {
            IpAddress = "10.0.0.1",
            IsAlive = true,
            IsPort3389Open = true
        });

        Assert.False(s.PowerOnEnabled);
        Assert.Contains("没有 MAC", s.PowerOnTip);
    }

    [Fact]
    public void 有MAC时开机按钮可用()
    {
        Snapshot s = Read(new Models.HostInfo
        {
            IpAddress = "10.0.0.1",
            MacAddress = "AA-BB-CC-DD-EE-FF",
            IsAlive = true
        });

        Assert.True(s.PowerOnEnabled);
        Assert.Contains("AA-BB-CC-DD-EE-FF", s.PowerOnTip);
    }

    [Fact]
    public void 在线时关机与休眠可用()
    {
        Snapshot s = Read(new Models.HostInfo
        {
            IpAddress = "10.0.0.1",
            IsAlive = true,
            IsPort3389Open = true
        });

        Assert.True(s.PowerOffEnabled);
        Assert.True(s.RebootEnabled);
        Assert.True(s.HibernateEnabled);
        Assert.Contains("管理员", s.PowerOffTip);
    }

    [Fact]
    public void 仅端口可达时关机仍可用()
    {
        // ICMP 被拦但端口通，说明机器在运行，远程关机应当可用。
        Snapshot s = Read(new Models.HostInfo
        {
            IpAddress = "10.0.0.1",
            IsAlive = false,
            IsPort3389Open = true
        });

        Assert.True(s.PowerOffEnabled);
    }

    [Fact]
    public void 完全离线时关机与休眠禁用()
    {
        // 对已经关机的机器发关机指令没有意义，只会得到误导性错误。
        Snapshot s = Read(new Models.HostInfo
        {
            IpAddress = "10.0.0.1",
            IsAlive = false,
            IsPort22Open = false,
            IsPort3389Open = false,
            IsPort23Open = false
        });

        Assert.False(s.PowerOffEnabled);
        Assert.False(s.RebootEnabled);
        Assert.False(s.HibernateEnabled);
        Assert.Contains("不在线", s.PowerOffTip);
        Assert.Contains("一键开机", s.PowerOffTip);
    }

    [Fact]
    public void 开机按钮不受在线状态影响()
    {
        // 已关机的机器正是「一键开机」的目标场景，不能因为有 MAC 却被在线判断挡住。
        Snapshot s = Read(new Models.HostInfo
        {
            IpAddress = "10.0.0.1",
            MacAddress = "AA-BB-CC-DD-EE-FF",
            IsAlive = false
        });

        Assert.True(s.PowerOnEnabled);
        Assert.False(s.PowerOffEnabled);
    }
}