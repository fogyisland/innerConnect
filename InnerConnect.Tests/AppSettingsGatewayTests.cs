using System;
using System.Collections.Generic;
using InnerConnect.Models;
using InnerConnect.ViewModels;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 设置页的 RDP 网关配置。
///
/// 最重要的约束：**默认必须是「无」**。
/// 没有网关的环境被强制填写网关信息，等于把人挡在门外；
/// 反过来，选了网关却不填地址又会导致静默直连，安全边界被绕过。
/// </summary>
public sealed class AppSettingsGatewayTests
{
    [Fact]
    public void 默认网关模式为无()
    {
        // 全新安装不该要求任何网关配置。
        Assert.Equal(RdpGatewayMode.None, new AppSettings().RdpGatewayMode);
    }

    [Fact]
    public void 默认网关地址为空()
    {
        Assert.Equal(string.Empty, new AppSettings().RdpGatewayHostname);
    }

    [Fact]
    public void 默认与目标机共用凭据()
    {
        Assert.True(new AppSettings().RdpGatewayUseSameCredential);
    }

    [Fact]
    public void Clone_复制网关配置()
    {
        AppSettings settings = new()
        {
            RdpGatewayMode = RdpGatewayMode.Always,
            RdpGatewayHostname = "gw.corp.local:443",
            RdpGatewayUseSameCredential = false,
            RdpGatewayUserName = "gwuser",
            RdpGatewayDomain = "CORP"
        };

        AppSettings clone = settings.Clone();

        Assert.Equal(RdpGatewayMode.Always, clone.RdpGatewayMode);
        Assert.Equal("gw.corp.local:443", clone.RdpGatewayHostname);
        Assert.False(clone.RdpGatewayUseSameCredential);
        Assert.Equal("gwuser", clone.RdpGatewayUserName);
        Assert.Equal("CORP", clone.RdpGatewayDomain);
    }

    [Fact]
    public void Clone_是独立副本()
    {
        AppSettings settings = new() { RdpGatewayHostname = "gw.local" };
        AppSettings clone = settings.Clone();

        clone.RdpGatewayHostname = "changed.local";

        Assert.Equal("gw.local", settings.RdpGatewayHostname);
    }

    // ===== 模式文本 =====

    [Fact]
    public void 模式文本覆盖三种状态()
    {
        // 用枚举而不是布尔：还有「按服务器设置自动判断」这一种，布尔装不下。
        Assert.Equal(3, RdpGatewayModeText.All.Length);
        Assert.Contains(RdpGatewayModeText.None, RdpGatewayModeText.All);
        Assert.Contains(RdpGatewayModeText.Always, RdpGatewayModeText.All);
        Assert.Contains(RdpGatewayModeText.Detect, RdpGatewayModeText.All);
    }

    [Fact]
    public void 默认模式文本说明是直连()
    {
        // 只写「无」不够清楚，要明确告诉用户这是直连。
        Assert.Contains("直连", RdpGatewayModeText.None);
    }

    [Theory]
    [InlineData(RdpGatewayMode.None, "无（直连）")]
    [InlineData(RdpGatewayMode.Always, "使用网关")]
    [InlineData(RdpGatewayMode.Detect, "按服务器设置自动判断")]
    public void 模式与文本互相转换(RdpGatewayMode mode, string text)
    {
        Assert.Equal(text, RdpGatewayModeText.Format(mode));
        Assert.Equal(mode, RdpGatewayModeText.Parse(text));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("不认识的文本")]
    public void 无法识别的文本退回无模式(string? text)
    {
        // 配置被手动改坏时不能崩，退回最安全的直连。
        Assert.Equal(RdpGatewayMode.None, RdpGatewayModeText.Parse(text));
    }

    // ===== 设置 → 连接配置的转换 =====

    [Fact]
    public void ToGatewaySettings_无模式时未启用()
    {
        AppSettings settings = new()
        {
            RdpGatewayMode = RdpGatewayMode.None,
            // 即使残留了地址，也不该被当成启用。
            RdpGatewayHostname = "gw.local"
        };

        RdpGatewaySettings gateway = SettingsViewModel.ToGatewaySettings(settings);

        Assert.False(gateway.IsEnabled);
    }

    [Fact]
    public void ToGatewaySettings_使用网关时传递全部字段()
    {
        AppSettings settings = new()
        {
            RdpGatewayMode = RdpGatewayMode.Always,
            RdpGatewayHostname = "gw.corp.local:443",
            RdpGatewayUseSameCredential = false,
            RdpGatewayUserName = "gwuser",
            RdpGatewayDomain = "CORP"
        };

        RdpGatewaySettings gateway = SettingsViewModel.ToGatewaySettings(settings);

        Assert.True(gateway.IsEnabled);
        Assert.Equal("gw.corp.local:443", gateway.Hostname);
        Assert.False(gateway.UseSameCredentialAsHost);
        Assert.Equal("gwuser", gateway.UserName);
        Assert.Equal("CORP", gateway.Domain);
        Assert.False(gateway.UseDetectMode);
    }

    [Fact]
    public void ToGatewaySettings_自动判断模式设置对应标志()
    {
        AppSettings settings = new()
        {
            RdpGatewayMode = RdpGatewayMode.Detect,
            RdpGatewayHostname = "gw.local"
        };

        RdpGatewaySettings gateway = SettingsViewModel.ToGatewaySettings(settings);

        Assert.True(gateway.IsEnabled);
        Assert.True(gateway.UseDetectMode);
    }

    [Fact]
    public void ToGatewaySettings_密码始终为空()
    {
        // 设置文件是明文 JSON，绝不能存密码。
        AppSettings settings = new()
        {
            RdpGatewayMode = RdpGatewayMode.Always,
            RdpGatewayHostname = "gw.local",
            RdpGatewayUseSameCredential = false,
            RdpGatewayUserName = "gwuser"
        };

        RdpGatewaySettings gateway = SettingsViewModel.ToGatewaySettings(settings);

        Assert.Equal(string.Empty, gateway.Password);
    }

    [Fact]
    public void ToGatewaySettings_未启用时不因空地址无效()
    {
        AppSettings settings = new() { RdpGatewayMode = RdpGatewayMode.None };

        RdpGatewaySettings gateway = SettingsViewModel.ToGatewaySettings(settings);

        // 未启用时 IsValid 恒为 true，不会拦住直连。
        Assert.True(gateway.IsValid);
    }
}