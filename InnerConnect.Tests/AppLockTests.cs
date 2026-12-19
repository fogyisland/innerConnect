using System;
using System.IO;
using System.Linq;
using InnerConnect.Core;
using InnerConnect.Data;
using InnerConnect.Services;
using Microsoft.Data.Sqlite;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 数据的位置与程序锁的恢复。
///
/// ## 约定
///
/// 数据**只在程序目录下的 data\ 里**：有就用、没有就建。
/// 程序不检测、不读取、不写入用户的个人目录（%LocalAppData% 等）——
/// 旧版本留在那里的文件就当它不存在，需要的话用户自己复制过来。
///
/// 程序锁是本机的界面门禁：忘记密码有恢复命令
/// <c>InnerConnect.exe --reset-lock</c>，只清锁，不动数据。
/// </summary>
public sealed class AppLockTests
{
    /// <summary>
    /// 恢复路径必须只清锁，不动其它数据。
    /// </summary>
    [Fact]
    public void 重置只清锁不动其它配置()
    {
        using TempWorkspace workspace = new();

        string configPath = Path.Combine(workspace.Root, "config", "settings.ini");
        IniSettingsStore config = new(configPath);

        config.SetSection(AppLockService.Section, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Enabled"] = "true",
            ["Salt"] = "c2FsdA==",
            ["PasswordHash"] = "aGFzaA==",
            ["Iterations"] = "210000",
            ["MachineTag"] = "A1B2C3D4E5F60718"
        });

        config.Set(SettingsService.GeneralSection, "MstscPath", "keep-me");

        AppLockService service = new(config);

        Assert.True(service.IsEnabled, "前置条件：锁应当是启用的");

        service.Reset();

        Assert.False(service.IsEnabled, "重置后不应再处于启用状态");

        // 锁被清空了，但别的配置不动。
        Assert.Equal("keep-me", config.Get(SettingsService.GeneralSection, "MstscPath"));
        Assert.False(config.GetBool(AppLockService.Section, "Enabled") ?? false);
    }

    /// <summary>
    /// 程序不得再检测或搬运旧位置的数据。
    ///
    /// 旧版本的库在 %LocalAppData%\InnerConnect。现在数据只在程序目录下，
    /// 那份文件由用户自己处置——程序连看都不该看，
    /// 否则又会出现「弹窗问要不要导入、用户点了否、数据照样被搬进来」这类坑。
    /// </summary>
    [Fact]
    public void 程序不再引用用户个人目录()
    {
        foreach (string relative in new[]
                 {
                     Path.Combine("InnerConnect", "Data", "DatabaseService.cs"),
                     Path.Combine("InnerConnect", "App.xaml.cs")
                 })
        {
            string source = File.ReadAllText(FindRepoFile(relative));

            // 只允许在注释里提到旧位置（说明为什么不再迁移）。
            string code = StripComments(source);

            Assert.DoesNotContain("LocalApplicationData", code, StringComparison.Ordinal);
            Assert.DoesNotContain("AppData", code, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// 数据路径必须来自程序目录（不是用户目录）。
    /// </summary>
    [Fact]
    public void 数据路径取自程序目录()
    {
        string source = File.ReadAllText(FindRepoFile(
            Path.Combine("InnerConnect", "Data", "DatabaseService.cs")));

        // 数据根目录由 Core\AppPaths 决定：程序目录可写时就是程序目录，
        // 装在 Program Files 下（普通用户写不了）时改放用户目录。
        Assert.Contains("Core.AppPaths.DataRoot", source, StringComparison.Ordinal);
        Assert.Contains("Core.AppPaths.DataFolder", source, StringComparison.Ordinal);

        string paths = File.ReadAllText(FindRepoFile(
            Path.Combine("InnerConnect", "Core", "AppPaths.cs")));

        Assert.Contains("IsDirectoryWritable(ProgramRoot)", paths, StringComparison.Ordinal);
        Assert.Contains("LocalApplicationData", paths, StringComparison.Ordinal);
    }

    // ---------- 辅助 ----------

    /// <summary>去掉行注释与块注释，只留真正的代码。</summary>
    private static string StripComments(string source)
    {
        string withoutBlocks = System.Text.RegularExpressions.Regex.Replace(
            source, @"(?s)/\*.*?\*/", string.Empty);

        return string.Join(
            "\n",
            withoutBlocks.Split('\n')
                .Select(line =>
                {
                    int index = line.IndexOf("//", StringComparison.Ordinal);
                    return index >= 0 ? line[..index] : line;
                }));
    }

    /// <summary>按相对路径定位仓库里的文件（测试运行在构建输出目录）。</summary>
    private static string FindRepoFile(string relativePath)
    {
        DirectoryInfo? directory = new(AppContext.BaseDirectory);

        while (directory is not null)
        {
            string candidate = Path.Combine(directory.FullName, "InnerConnect", relativePath);
            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException($"找不到仓库文件：{relativePath}");
    }

    /// <summary>临时目录：建在测试输出目录的子目录里，不碰系统临时目录。</summary>
    private sealed class TempWorkspace : IDisposable
    {
        public TempWorkspace()
        {
            Root = Path.Combine(
                AppContext.BaseDirectory,
                "tmp-applock-" + Guid.NewGuid().ToString("N").Substring(0, 8));

            Directory.CreateDirectory(Root);
        }

        public string Root { get; }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(Root))
                {
                    Directory.Delete(Root, recursive: true);
                }
            }
            catch (IOException)
            {
                // 清理失败不影响测试结论。
            }
        }
    }
}
