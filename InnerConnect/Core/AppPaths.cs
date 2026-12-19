using System;
using System.IO;

namespace InnerConnect.Core;

/// <summary>
/// 程序目录与数据目录的解析。
///
/// ## 为什么要分成两个
///
/// 这个程序把**配置、资产库、审计日志、报告、口令字典**都放在程序目录下，
/// 好处是「整个文件夹拷走就是完整备份」，坏处是**程序目录必须可写**。
///
/// 免安装（解压即用、每用户安装）时程序目录在自己的用户目录下，本来就可写，
/// 一切照旧。但「为所有用户安装」把程序装进 <c>C:\Program Files</c>，
/// 普通用户在那里**没有写权限**——配置与数据库存不下去，
/// 程序要么起不来，要么每次都像丢了设置。
///
/// ## 规则
///
/// - **程序目录可写** → 数据就放程序目录（保持旧行为：文件夹即备份）。
/// - **程序目录不可写**（装在 Program Files 下）→ 数据落到
///   <c>%LOCALAPPDATA%\InnerConnect</c>，**每个用户各一份**：
///   程序是共用的，资产清单与审计日志是个人工作成果，本来就该分开。
///
/// 只读的程序内容（内置终端资源、文档、漏洞库种子）始终从程序目录取，
/// 不受这里影响。
///
/// </summary>
public static class AppPaths
{
    /// <summary>数据根目录名（不可写时的回落目录）。</summary>
    public const string FallbackFolderName = "InnerConnect";

    /// <summary>程序目录（只读内容：Assets、docs）。</summary>
    public static string ProgramRoot { get; } = AppDomain.CurrentDomain.BaseDirectory;

    /// <summary>
    /// 数据根目录：可写就用程序目录，否则用 %LOCALAPPDATA%\InnerConnect。
    ///
    /// 判定只做一次并缓存——每次启动都去试写文件没意义，
    /// 而且装在 Program Files 下时试写会弹 UAC 提示。
    /// </summary>
    public static string DataRoot { get; } = ResolveDataRoot();

    /// <summary>配置文件路径。</summary>
    public static string ConfigFile =>
        Path.Combine(DataRoot, "config", "settings.ini");

    /// <summary>资产库与报告快照所在目录。</summary>
    public static string DataFolder =>
        Path.Combine(DataRoot, "data");

    /// <summary>正式 PDF 报告与整改台账所在目录。</summary>
    public static string ReportsFolder =>
        Path.Combine(DataRoot, "reports");

    /// <summary>运行时下载的口令字典所在目录。</summary>
    public static string DictionariesFolder =>
        Path.Combine(DataRoot, "dictionaries");

    /// <summary>由文档生成的 HTML 帮助页所在目录。</summary>
    public static string HelpFolder =>
        Path.Combine(DataRoot, "help");

    /// <summary>
    /// 判断一个目录能不能写。
    ///
    /// 真正落一个临时文件再删掉——只看目录是否存在、或者用属性判断权限，
    /// 在「装了但没写权限」「ACL 拒绝」「只读卷」几种情况下都会判错。
    /// </summary>
    internal static bool IsDirectoryWritable(string directory)
    {
        if (string.IsNullOrWhiteSpace(directory))
        {
            return false;
        }

        try
        {
            System.IO.Directory.CreateDirectory(directory);

            string probe = Path.Combine(directory, $".ic-write-probe-{Environment.ProcessId}.tmp");

            using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
            }

            File.Delete(probe);
            return true;
        }
        catch (Exception exception)
        {
            // 写不了就是写不了（UnauthorizedAccessException / IOException / 只读卷…）。
            System.Diagnostics.Debug.WriteLine("程序目录不可写，数据改放用户目录：" + exception.Message);
            return false;
        }
    }

    private static string ResolveDataRoot()
    {
        if (IsDirectoryWritable(ProgramRoot))
        {
            return ProgramRoot;
        }

        string fallback = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            FallbackFolderName);

        try
        {
            System.IO.Directory.CreateDirectory(fallback);
        }
        catch (Exception exception)
        {
            // 连用户目录都建不出来：退回程序目录，让上层按老路子报错，
            // 总比在这里抛异常、把整个程序启动搞崩要好。
            System.Diagnostics.Debug.WriteLine("用户数据目录也不可用：" + exception.Message);
            return ProgramRoot;
        }

        return fallback;
    }
}
