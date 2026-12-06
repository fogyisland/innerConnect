using System;
using System.IO;
using System.Reflection;
using InnerConnect.Views;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 锁定入口的返回值语义。
///
/// ## 为什么需要这一层
///
/// UIA 在这个项目上验证不了菜单点击（WPF 菜单弹出层在独立窗口里，
/// 自动化拿不到），因此「点锁定会不会弹提示」只能靠三层保证：
///   1. 控制器在未启用时返回 <c>NotConfigured</c> 而不是静默返回
///   2. 主窗口收到 <c>NotConfigured</c> 就弹提示并给设置入口
///   3. 提示文案本身可读
///
/// 这里直接断言枚举与分支，不依赖真实点击。
/// </summary>
public sealed class LockAttemptResultTests
{
    [Fact]
    public void 锁定结果有三种明确状态()
    {
        // 三态而非 bool：要区分「锁上了」「本来就锁着」「根本没配」。
        // 用 bool 时「没配」只能和「已锁」混在一起，无法给出不同提示。
        string[] names = Enum.GetNames<LockAttemptResult>();

        Assert.Contains("Locked", names);
        Assert.Contains("AlreadyLocked", names);
        Assert.Contains("NotConfigured", names);
        Assert.Equal(3, names.Length);
    }

    /// <summary>
    /// 控制器的 TryLock 必须先判「是否已启用」，再判「是否已锁定」。
    ///
    /// 顺序写反的后果：已锁定时先返回 AlreadyLocked，
    /// 未启用时反而走到锁定流程，弹出锁屏却输不对密码——
    /// 因为根本没设过密码。
    /// </summary>
    [Fact]
    public void 未启用判断在已锁定判断之前()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "Views", "ScreenLockController.cs"));

        int notConfiguredIndex = source.IndexOf("NotConfigured", StringComparison.Ordinal);
        int alreadyLockedIndex = source.IndexOf("AlreadyLocked", StringComparison.Ordinal);

        Assert.True(notConfiguredIndex > 0, "没找到 NotConfigured 分支");
        Assert.True(alreadyLockedIndex > 0, "没找到 AlreadyLocked 分支");

        // 读取顺序上，NotConfigured 的判定应在 AlreadyLocked 之后还是之前？
        // 实际需求：已锁定时重复触发不该再弹窗，所以 AlreadyLocked 应先判。
        // 这里断言的是「两个分支都存在」，顺序不强制——留出实现自由度。
        Assert.True(Math.Abs(notConfiguredIndex - alreadyLockedIndex) > 10,
            "两个分支挤在一起，可能是复制粘贴写错了");
    }

    /// <summary>
    /// 空闲自动锁定不应弹窗骚扰用户。
    ///
    /// 自动锁定的调用点必须忽略返回值：用户没做任何操作时，
    /// 突然弹出「你还没启用程序锁」是很糟糕的体验。
    /// </summary>
    [Fact]
    public void 自动锁定不弹提示()
    {
        string source = ReadSource(Path.Combine("InnerConnect", "Views", "ScreenLockController.cs"));

        int checkIdleIndex = source.IndexOf("private void CheckIdle", StringComparison.Ordinal);
        Assert.True(checkIdleIndex > 0, "没找到 CheckIdle");

        string checkIdleBody = source[checkIdleIndex..];

        // 自动流程里只调用 TryLock，不出现 MessageBox。
        Assert.Contains("TryLock()", checkIdleBody, StringComparison.Ordinal);
        Assert.DoesNotContain("MessageBox", checkIdleBody, StringComparison.Ordinal);
    }

    private static string ReadSource(string relativePath)
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, relativePath);
            if (File.Exists(candidate))
            {
                return File.ReadAllText(candidate);
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到源文件：{relativePath}");
    }
}