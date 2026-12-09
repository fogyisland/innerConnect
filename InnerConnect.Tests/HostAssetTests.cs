using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using InnerConnect.Core;
using InnerConnect.Data;
using InnerConnect.Models;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 详细资产（硬件 / 系统 / 软件）。
///
/// ## 关键约定
///
/// - **值不翻译、标签才翻译**：库里存的是稳定的 Key + 原样读到的事实，
///   显示时把 Key 映射成中文/英文标签（项目里「数据保持原值、显示走映射」的约定）。
/// - **读不到 ≠ 没有**：读不到的项要留在警告里，不能悄悄丢掉——
///   否则用户会以为这台机器没装软件。
/// - **WMI 时间是 DMTF 格式**（<c>20250609000000.000000+000</c>），
///   用 <c>DateTime.TryParse</c> 解析不了，解析不了就会把「安装时间」整条丢掉。
/// </summary>
public sealed class HostAssetTests
{
    private static HostAssetProfile MakeProfile() => new()
    {
        HostId = 7,
        ScannedAt = new DateTime(2026, 12, 9, 10, 30, 0),
        Scanner = "CORP\\admin",
        Hardware = new List<HostAssetItem>
        {
            new() { Key = "cpu.model", Value = "AMD Ryzen 9 8945HS" },
            new() { Key = "memory.total", Value = "32 GB", Detail = "8 GB / 8 GB / 8 GB / 8 GB" }
        },
        System = new List<HostAssetItem>
        {
            new() { Key = "os.name", Value = "Microsoft Windows 11 Pro" },
            new() { Key = "patch.count", Value = "6", Detail = "KB5054156, KB5121794" }
        },
        Software = new List<HostAssetItem>
        {
            new() { Key = "software", Value = "Git", Detail = "2.56.1 / The Git Development Community" }
        },
        Warnings = new List<string> { "软件读取失败：Access denied" }
    };

    [Fact]
    public void 资产能存能读()
    {
        using TempWorkspace workspace = new();
        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        HostAssetProfile profile = MakeProfile();
        database.SaveHostAsset(profile);

        HostAssetProfile? loaded = database.GetHostAsset(7);

        Assert.NotNull(loaded);
        Assert.Equal(7, loaded!.HostId);
        Assert.Equal("CORP\\admin", loaded.Scanner);
        Assert.Equal(new DateTime(2026, 12, 9, 10, 30, 0), loaded.ScannedAt);
        Assert.Equal(2, loaded.Hardware.Count);
        Assert.Equal("AMD Ryzen 9 8945HS", loaded.Hardware[0].Value);
        Assert.Equal("8 GB / 8 GB / 8 GB / 8 GB", loaded.Hardware[1].Detail);
        Assert.Equal(2, loaded.System.Count);
        Assert.Equal("Microsoft Windows 11 Pro", loaded.System[0].Value);
        Assert.Equal("KB5054156, KB5121794", loaded.System[1].Detail);
        Assert.Single(loaded.Software);
        Assert.Equal("Git", loaded.Software[0].Value);
        Assert.Single(loaded.Warnings);
    }

    [Fact]
    public void 没扫过的机器读出来是空()
    {
        using TempWorkspace workspace = new();
        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        Assert.Null(database.GetHostAsset(999));
    }

    /// <summary>再扫一次是覆盖，不是追加——否则软件清单会越滚越长。</summary>
    [Fact]
    public void 再次扫描会覆盖上一次的结果()
    {
        using TempWorkspace workspace = new();
        DatabaseService database = new(Path.Combine(workspace.Root, "innerconnect.db"));

        database.SaveHostAsset(MakeProfile());

        HostAssetProfile second = MakeProfile();
        second.ScannedAt = new DateTime(2026, 12, 9, 12, 0, 0);
        second.Hardware = new List<HostAssetItem>
        {
            new() { Key = "cpu.model", Value = "Intel Core Ultra 7" }
        };
        second.Software.Clear();

        database.SaveHostAsset(second);

        HostAssetProfile? loaded = database.GetHostAsset(7);

        Assert.NotNull(loaded);
        Assert.Single(loaded!.Hardware);
        Assert.Equal("Intel Core Ultra 7", loaded.Hardware[0].Value);
        Assert.Empty(loaded.Software);
        Assert.Equal(new DateTime(2026, 12, 9, 12, 0, 0), loaded.ScannedAt);
    }

    /// <summary>
    /// 标签要能本地化，认不出的 Key 原样返回——不猜、不丢。
    /// </summary>
    [Fact]
    public void 标签按语言切换且认不出的原样返回()
    {
        string label = LocalizationAssets.Label("cpu.model");
        Assert.False(string.IsNullOrWhiteSpace(label));
        Assert.NotEqual("cpu.model", label);

        Assert.Equal("某个没见过的键", LocalizationAssets.Label("某个没见过的键"));
        Assert.Equal(string.Empty, LocalizationAssets.Label(string.Empty));
    }

    private sealed class TempWorkspace : IDisposable
    {
        public TempWorkspace()
        {
            Root = Path.Combine(
                AppContext.BaseDirectory,
                "tmp-assets-" + Guid.NewGuid().ToString("N").Substring(0, 8));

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
