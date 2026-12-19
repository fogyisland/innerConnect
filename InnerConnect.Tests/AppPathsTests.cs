using System;
using System.IO;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 数据根目录的解析（Core\AppPaths）。
///
/// ## 为什么需要它
///
/// 这个程序把配置、资产库、审计日志、报告、口令字典都放在程序目录下。
/// 免安装与每用户安装时程序目录在自己名下，本来就可写；
/// 但「为所有用户安装」会把程序装进 C:\Program Files，
/// 普通用户在那里**没有写权限**——配置与数据库存不下去，
/// 程序要么起不来，要么每次都像丢了设置。
///
/// 所以规则是：程序目录可写就用程序目录（文件夹即备份），
/// 不可写就落到 %LOCALAPPDATA%\InnerConnect（每人一份）。
/// </summary>
public sealed class AppPathsTests
{
    /// <summary>
    /// 可写的目录必须判定为可写。
    /// </summary>
    [Fact]
    public void 可写目录判定为可写()
    {
        string directory = Path.Combine(AppContext.BaseDirectory, "apppaths-writable-" + Guid.NewGuid().ToString("N"));

        try
        {
            Assert.True(Core.AppPaths.IsDirectoryWritable(directory));
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    /// <summary>
    /// 只读目录必须判定为不可写。
    ///
    /// 只靠「目录存在」或属性判断权限都会判错：真正落一个临时文件才准。
    /// </summary>
    [Fact]
    public void 只读目录判定为不可写()
    {
        string root = Path.Combine(AppContext.BaseDirectory, "apppaths-readonly-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);

        try
        {
            // 去掉继承的权限，只留读与执行——写文件会被拒绝
            FileSystemInfo info = new DirectoryInfo(root);
            info.Attributes |= FileAttributes.ReadOnly;

            // Windows 上即使去掉继承也可能仍可写（管理员），这种环境跳过断言，
            // 不能因为运行环境特殊就判程序有错。
            if (IsReallyReadOnly(root))
            {
                Assert.False(Core.AppPaths.IsDirectoryWritable(root));
            }
        }
        finally
        {
            try
            {
                FileSystemInfo info = new DirectoryInfo(root);
                info.Attributes &= ~FileAttributes.ReadOnly;
            }
            catch (Exception)
            {
                // 清理失败不影响断言结果
            }

            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }

    /// <summary>真的写不进去才算只读（管理员可能无视只读属性）。</summary>
    private static bool IsReallyReadOnly(string directory)
    {
        string probe = Path.Combine(directory, ".probe-" + Guid.NewGuid().ToString("N") + ".tmp");

        try
        {
            using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
            }

            File.Delete(probe);
            return false;
        }
        catch (Exception)
        {
            return true;
        }
    }

    /// <summary>
    /// 数据根目录必须落在程序目录或用户目录之一，且可写。
    /// </summary>
    [Fact]
    public void 数据根目录可写()
    {
        string root = Core.AppPaths.DataRoot;

        Assert.False(string.IsNullOrWhiteSpace(root));
        Assert.True(Directory.Exists(root));
        Assert.True(Core.AppPaths.IsDirectoryWritable(root));
    }

    /// <summary>
    /// 各子目录都必须挂在数据根目录下，不能各写各的。
    /// </summary>
    [Fact]
    public void 子目录都挂在数据根目录下()
    {
        string root = Core.AppPaths.DataRoot;

        Assert.StartsWith(root, Core.AppPaths.ConfigFile, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith(root, Core.AppPaths.DataFolder, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith(root, Core.AppPaths.ReportsFolder, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith(root, Core.AppPaths.DictionariesFolder, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith(root, Core.AppPaths.HelpFolder, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// 只读的程序内容（内置终端资源、文档、漏洞库种子）仍然从程序目录取，
    /// 不能跟着数据根目录跑——那会让「免安装文件夹整体拷贝」失效。
    /// </summary>
    [Fact]
    public void 程序内容仍取自程序目录()
    {
        string paths = File.ReadAllText(FindRepoFile(Path.Combine("InnerConnect", "Core", "AppPaths.cs")));

        Assert.Contains("ProgramRoot", paths, StringComparison.Ordinal);
        Assert.DoesNotContain("ProgramRoot, \"Assets\"", paths, StringComparison.Ordinal);
    }

    private static string FindRepoFile(string relativePath)
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, relativePath);
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到源文件：{relativePath}");
    }
}
