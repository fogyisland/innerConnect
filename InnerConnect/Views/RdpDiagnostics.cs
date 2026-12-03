using System;
using System.IO;

namespace InnerConnect.Views;

/// <summary>
/// RDP 分辨率诊断日志。
///
/// 远程桌面画面在容器里偏小是典型的"分辨率不匹配"问题，
/// 但这类问题只在特定 DPI / 窗口尺寸下复现，靠肉眼很难定位。
/// 这里把关键数值写到临时目录的固定文件，便于对照排查。
/// 正式使用不影响功能，也不会记录任何凭据。
/// </summary>
internal static class RdpDiagnostics
{
    private static readonly object SyncRoot = new();

    /// <summary>日志文件路径：%TEMP%\InnerConnect-Rdp.log</summary>
    public static string LogPath =>
        Path.Combine(Path.GetTempPath(), "InnerConnect-Rdp.log");

    public static void Log(string message)
    {
        try
        {
            lock (SyncRoot)
            {
                File.AppendAllText(
                    LogPath,
                    $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff}] {message}{Environment.NewLine}");
            }
        }
        catch (IOException)
        {
            // 日志失败不能影响连接本身。
        }
        catch (UnauthorizedAccessException)
        {
            // 同上。
        }
    }

    /// <summary>清空旧日志，便于每次连接只看本次记录。</summary>
    public static void Reset()
    {
        try
        {
            lock (SyncRoot)
            {
                if (File.Exists(LogPath))
                {
                    File.Delete(LogPath);
                }
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}