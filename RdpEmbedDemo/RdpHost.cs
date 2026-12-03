using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;

namespace RdpEmbedDemo;

/// <summary>
/// 提供原生 HWND 容器，并持续把 mstsc 进程出现的窗口挂进该容器。
/// mstsc 在登录后会重建会话窗口，因此不能只在启动时挂一次。
/// </summary>
public sealed class RdpHost : HwndHost
{
    private IntPtr _embeddedHandle = IntPtr.Zero;
    private Process? _process;
    private DispatcherTimer? _watchTimer;

    public event Action<string>? StatusChanged;

    protected override HandleRef BuildWindowCore(HandleRef hwndParent)
    {
        IntPtr shell = NativeMethods.CreateWindowEx(
            0,
            "Static",
            string.Empty,
            NativeMethods.WS_CHILD | NativeMethods.WS_VISIBLE | NativeMethods.WS_CLIPCHILDREN,
            0, 0, 800, 600,
            hwndParent.Handle,
            IntPtr.Zero,
            IntPtr.Zero,
            IntPtr.Zero);

        return new HandleRef(this, shell);
    }

    protected override void DestroyWindowCore(HandleRef hwnd)
    {
        Disconnect();
        NativeMethods.DestroyWindow(hwnd.Handle);
    }

    protected override IntPtr WndProc(IntPtr hwnd, int message, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (message == NativeMethods.WM_SIZE && _embeddedHandle != IntPtr.Zero)
        {
            long raw = lParam.ToInt64();
            int width = (int)(raw & 0xFFFF);
            int height = (int)((raw >> 16) & 0xFFFF);
            NativeMethods.MoveWindow(_embeddedHandle, 0, 0, width, height, true);
        }

        return base.WndProc(hwnd, message, wParam, lParam, ref handled);
    }

    public void Connect(string address, int port, string mstscPath, int sessionWidth, int sessionHeight)
    {
        Disconnect();

        ProcessStartInfo startInfo = new()
        {
            FileName = string.IsNullOrWhiteSpace(mstscPath) ? "mstsc" : mstscPath.Trim(),
            Arguments = $"/v:{address}:{port} /w:{sessionWidth} /h:{sessionHeight}",
            UseShellExecute = false
        };

        _process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("无法启动 mstsc.exe");

        _watchTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(400) };
        _watchTimer.Tick += (_, _) => EmbedMstscWindows();
        _watchTimer.Start();
        EmbedMstscWindows();

        StatusChanged?.Invoke("正在持续监视并嵌入 mstsc 窗口；凭据请在弹出的对话框中输入。注意：全屏模式可能脱离容器。");
    }

    private void EmbedMstscWindows()
    {
        if (_process is null || _process.HasExited)
        {
            return;
        }

        uint targetPid = (uint)_process.Id;
        int width = Math.Max(1, (int)ActualWidth);
        int height = Math.Max(1, (int)ActualHeight);

        NativeMethods.EnumWindows((window, _) =>
        {
            NativeMethods.GetWindowThreadProcessId(window, out uint windowPid);
            if (windowPid != targetPid || !NativeMethods.IsWindowVisible(window))
            {
                return true;
            }

            if (NativeMethods.GetParent(window) == Handle)
            {
                NativeMethods.MoveWindow(window, 0, 0, width, height, true);
                _embeddedHandle = window;
                return true;
            }

            long style = NativeMethods.GetWindowLongPtr(window, NativeMethods.GWL_STYLE).ToInt64();
            style &= ~NativeMethods.WS_POPUP;
            style &= ~NativeMethods.WS_CAPTION;
            style &= ~NativeMethods.WS_THICKFRAME;
            style &= ~NativeMethods.WS_SYSMENU;
            style &= ~NativeMethods.WS_MAXIMIZEBOX;
            style &= ~NativeMethods.WS_MINIMIZEBOX;
            style |= NativeMethods.WS_CHILD;
            style |= NativeMethods.WS_CLIPSIBLINGS;
            NativeMethods.SetWindowLongPtr(window, NativeMethods.GWL_STYLE, new IntPtr(style));

            NativeMethods.SetParent(window, Handle);
            NativeMethods.SetWindowPos(
                window, IntPtr.Zero, 0, 0, width, height,
                NativeMethods.SWP_NOZORDER | NativeMethods.SWP_FRAMECHANGED | NativeMethods.SWP_SHOWWINDOW);
            NativeMethods.MoveWindow(window, 0, 0, width, height, true);
            _embeddedHandle = window;
            return true;
        }, IntPtr.Zero);
    }

    public void Disconnect()
    {
        if (_watchTimer is not null)
        {
            _watchTimer.Stop();
            _watchTimer = null;
        }

        if (_process is null)
        {
            return;
        }

        try
        {
            if (!_process.HasExited)
            {
                _process.Kill();
            }
        }
        catch (InvalidOperationException)
        {
            // 进程已退出，无需处理。
        }

        _process.Dispose();
        _process = null;
        _embeddedHandle = IntPtr.Zero;
        StatusChanged?.Invoke("已断开连接。");
    }
}
