using System;
using InnerConnect.Models;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 凭据编辑流程的“密码保留”语义。
///
/// 背景：密文存在但解不开（换机器 / 换过硬件）时，Password 为空而
/// IsPasswordUnavailable 为 true。此时用户若只改名字或备注就保存，
/// 绝不能把空密码加密后覆盖掉原密文——那等于把唯一一份密文销毁，
/// 数据不可恢复。AGENTS.md 要求“明确提示重新录入，不能静默返回空密码”。
/// </summary>
public sealed class CredentialPasswordRetentionTests
{
    [Fact]
    public void 解不开的密文_条目必须标记为不可用且不含明文()
    {
        CredentialEntry entry = new()
        {
            Id = 7,
            Name = "域管理员",
            UserName = "administrator",
            Password = string.Empty,
            HasStoredPassword = true,
            IsPasswordUnavailable = true
        };

        Assert.True(entry.IsPasswordUnavailable);
        Assert.True(entry.HasStoredPassword);
        Assert.False(entry.HasPassword);
    }

    [Fact]
    public void 状态提示要区分_无密码_与_密码需重新录入()
    {
        CredentialEntry noPassword = new() { HasStoredPassword = false, Password = string.Empty };
        CredentialEntry broken = new() { HasStoredPassword = true, IsPasswordUnavailable = true };

        Assert.Equal("无密码", noPassword.StatusHint);
        Assert.Contains("重新录入", broken.StatusHint);
    }

    [Fact]
    public void 克隆必须保留密码不可用状态()
    {
        // 编辑前是 Clone() 出去改的，状态若在克隆时丢掉，
        // 编辑窗口就无法判断“这个空密码是因为解不开”。
        CredentialEntry source = new()
        {
            Id = 3,
            HasStoredPassword = true,
            IsPasswordUnavailable = true,
            Password = string.Empty
        };

        CredentialEntry clone = source.Clone();

        Assert.True(clone.IsPasswordUnavailable);
        Assert.True(clone.HasStoredPassword);
    }

    [Fact]
    public void 保存时应保留原密文的判定()
    {
        // 模拟“用户没动密码框”的情形：编辑窗口拿到的 Password 为空，
        // 而原条目本就有密文。这个组合必须被识别为“沿用原密文”，
        // 不能当成“用户主动清空密码”。
        CredentialEntry original = new()
        {
            Id = 5,
            Name = "旧名",
            UserName = "svc",
            HasStoredPassword = true,
            IsPasswordUnavailable = true,
            Password = string.Empty
        };

        CredentialEntry edited = original.Clone();
        edited.Name = "新名";

        Assert.True(
            edited.ShouldKeepStoredPassword(),
            "只改名称、密码框为空时必须沿用原密文");
    }

    [Fact]
    public void 用户主动清空密码时_不应保留原密文()
    {
        CredentialEntry entry = new()
        {
            Id = 5,
            HasStoredPassword = true,
            IsPasswordUnavailable = false,
            Password = string.Empty
        };

        // 密码解开了、用户又把框清空 —— 这是明确的“改成无密码”操作
        Assert.False(entry.ShouldKeepStoredPassword());
    }

    [Fact]
    public void 新凭据空密码_不应误判为沿用原密文()
    {
        CredentialEntry created = new() { Id = 0, Password = string.Empty };

        Assert.False(created.ShouldKeepStoredPassword());
    }

    [Fact]
    public void 重新录入了密码_即使原状态是解不开也要写入新密文()
    {
        // CredentialPromptHelper 会在连接窗口里回写用户刚输入的密码：
        // 它先 Clone（带上 IsPasswordUnavailable=true）再赋新密码。
        // 此时必须走"加密新密码"分支，否则用户重新录入的密码会被丢弃。
        CredentialEntry entry = new()
        {
            Id = 9,
            HasStoredPassword = true,
            IsPasswordUnavailable = true,
            Password = string.Empty
        };

        CredentialEntry updated = entry.Clone();
        updated.Password = "N3wSecret!";

        Assert.False(updated.ShouldKeepStoredPassword());
    }
}
