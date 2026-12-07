using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using InnerConnect.Core;
using InnerConnect.Services;

using Microsoft.Web.WebView2.Core;
using Renci.SshNet;

namespace InnerConnect.Views;

/// <summary>
/// 嵌入式 SSH 终端：WebView2 承载 xterm.js，SSH.NET 负责底层连接。
/// 命令记录只保存命令文本，不保存输出。
/// </summary>
public sealed partial class SshSessionView : UserControl
{
    private SshClient? _client;

    /// <summary>
    /// 跳板会话。
    ///
    /// 必须持有它直到断开：本地端口转发依附于跳板连接，
    /// 跳板一释放，转发端口立即失效，目标会话会突兀断开。
    /// </summary>
    private SshJumpService.JumpSession? _jumpSession;
    private ShellStream? _stream;
    private CancellationTokenSource? _readCancellation;
    private ConnectionParameters? _pending;
    private bool _started;
    private bool _webMessageHooked;

    public SshSessionView()
    {
        InitializeComponent();
        Loaded += OnLoaded;
    }

    public event Action<string>? StatusChanged;

    /// <summary>显式上报会话是否活跃。</summary>
    public event Action<bool>? ConnectionStateChanged;

    public void Connect(
        string host,
        int port,
        string userName,
        string password,
        int columns,
        int rows,
        SshJumpSettings? jump = null)
    {
        _pending = new ConnectionParameters(host, port, userName, password, columns, rows, jump);
        if (IsLoaded)
        {
            _ = StartAsync();
        }
    }

    public void DisposeControl()
    {
        Disconnect();
        TerminalView.Dispose();
    }

    /// <summary>断开后重连：复用已保存的参数重新建立 SSH 会话。</summary>
    public void Reconnect()
    {
        _started = false;
        _readCancellation?.Cancel();
        try
        {
            _stream?.Dispose();

            // 重连时不能只释放目标客户端：跳板会话也要一起释放，
            // 否则每次重连都会在跳板机上多留一条连接与一个转发端口。
            if (_jumpSession is not null)
            {
                _jumpSession.Dispose();
                _jumpSession = null;
            }
            else
            {
                _client?.Dispose();
            }
        }
        catch (Exception exception)
        {
            Debug.WriteLine("重连前清理失败：" + exception.Message);
        }

        _stream = null;
        _client = null;
        _ = StartAsync();
    }

    public void Disconnect()
    {
        _readCancellation?.Cancel();
        _started = false;
        try
        {
            _stream?.Dispose();

            if (_jumpSession is not null)
            {
                // 跳板会话负责按正确顺序清理：目标 → 转发 → 跳板。
                _jumpSession.Dispose();
                _jumpSession = null;
            }
            else
            {
                _client?.Disconnect();
                _client?.Dispose();
            }
        }
        catch (Exception exception)
        {
            Debug.WriteLine("断开 SSH 会话失败：" + exception.Message);
        }

        _stream = null;
        _client = null;
        StatusChanged?.Invoke(Core.LocalizationService.Get("L.Session.Disconnected"));
        ConnectionStateChanged?.Invoke(false);
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        // async void 是 WPF 事件处理器的签名要求，但它抛出的异常无法被上层 await 捕获，
        // 会直接冲到 UI 线程导致进程退出。StartAsync 内部已有 try-catch，这里再兜一层，
        // 防止将来 StartAsync 调整时漏掉异常处理。
        try
        {
            if (!_started && _pending is not null)
            {
                await StartAsync();
            }
        }
        catch (Exception exception)
        {
            Debug.WriteLine("SSH 会话启动失败：" + exception.Message);
            StatusChanged?.Invoke(Core.LocalizationService.Format(
                "L.Session.ConnectFailed", exception.Message));
            ConnectionStateChanged?.Invoke(false);
        }
    }

    private async Task StartAsync()
    {
        if (_started || _pending is null)
        {
            return;
        }

        _started = true;
        ConnectionParameters parameters = _pending;
        try
        {
            string assets = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Assets", "terminal");
            if (!Directory.Exists(assets))
            {
                throw new DirectoryNotFoundException(Core.LocalizationService.Format(
                    "L.Session.TerminalAssetsMissing", assets));
            }

            await TerminalView.EnsureCoreWebView2Async();
            TerminalView.CoreWebView2.SetVirtualHostNameToFolderMapping(
                "icterminal.local", assets, CoreWebView2HostResourceAccessKind.Allow);

            // WebMessageReceived 只能挂一次：重连时重复挂载会让同一条命令被记录多遍。
            if (!_webMessageHooked)
            {
                TerminalView.CoreWebView2.WebMessageReceived += OnWebMessage;
                _webMessageHooked = true;
            }

            TerminalView.CoreWebView2.Navigate("https://icterminal.local/index.html");

            ConnectionInfo connectionInfo = new PasswordConnectionInfo(
                parameters.Host, parameters.Port, parameters.UserName, parameters.Password);

            if (parameters.Jump is not null && parameters.Jump.IsEnabled)
            {
                // 经跳板：先建跳板连接与本地端口转发，再连转发端口。
                string jumpError = string.Empty;
                SshJumpService.JumpSession? jumpSession = await Task.Run(() =>
                    new SshJumpService().Connect(
                        parameters.Host,
                        parameters.Port,
                        parameters.UserName,
                        parameters.Password,
                        parameters.Jump,
                        out jumpError));

                if (jumpSession is null)
                {
                    throw new InvalidOperationException(
                        string.IsNullOrWhiteSpace(jumpError)
                            ? Core.LocalizationService.Get("L.Session.JumpFailed")
                            : jumpError);
                }

                _jumpSession = jumpSession;
                _client = jumpSession.TargetClient;

                StatusChanged?.Invoke(Core.LocalizationService.Format(
                    "L.Session.ConnectedViaJump", parameters.Jump.Host));
            }
            else
            {
                _client = new SshClient(connectionInfo);
                await Task.Run(() => _client.Connect());
                StatusChanged?.Invoke(Core.LocalizationService.Get("L.Session.Connected"));
            }

            _stream = _client.CreateShellStream(
                "xterm-256color", (uint)parameters.Columns, (uint)parameters.Rows, 0, 0, 8192);

            ConnectionStateChanged?.Invoke(true);

            _readCancellation?.Dispose();
            _readCancellation = new CancellationTokenSource();
            _ = ReadLoopAsync(_readCancellation.Token);
        }
        catch (Exception exception)
        {
            _started = false;
            StatusChanged?.Invoke(Core.LocalizationService.Format(
                "L.Session.ConnectFailed", exception.Message));
            ConnectionStateChanged?.Invoke(false);
        }
    }

    private async Task ReadLoopAsync(CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[8192];
        try
        {
            while (!cancellationToken.IsCancellationRequested && _stream is not null)
            {
                int read = await Task.Run(() => _stream.Read(buffer, 0, buffer.Length), cancellationToken);
                if (read == 0)
                {
                    break;
                }

                string text = Encoding.UTF8.GetString(buffer, 0, read);
                string script = $"writeData({JsonSerializer.Serialize(text)})";
                await Dispatcher.InvokeAsync(() => TerminalView.ExecuteScriptAsync(script));
            }
        }
        catch (OperationCanceledException)
        {
            // 会话已停止，正常退出。
        }
        catch (Exception exception)
        {
            await Dispatcher.InvokeAsync(() =>
            {
                StatusChanged?.Invoke(Core.LocalizationService.Format(
                    "L.Session.Interrupted", exception.Message));
                ConnectionStateChanged?.Invoke(false);
            });
        }
    }

    private void OnWebMessage(object? sender, CoreWebView2WebMessageReceivedEventArgs args)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(args.WebMessageAsJson);
            JsonElement root = document.RootElement;
            string type = root.GetProperty("type").GetString() ?? string.Empty;
            if (type == "input")
            {
                string data = root.GetProperty("data").GetString() ?? string.Empty;
                try
                {
                    _stream?.Write(data);
                    _stream?.Flush();
                }
                catch (Exception exception)
                {
                    Debug.WriteLine("写入 SSH 流失败：" + exception.Message);
                }
            }
            else if (type == "command" && _pending is not null)
            {
                string command = root.GetProperty("command").GetString() ?? string.Empty;
                AppServices.Database.LogCommand(_pending.Host, _pending.UserName, command);
                AppEvents.RaiseCommandLogged();
            }
        }
        catch (Exception exception)
        {
            Debug.WriteLine("解析终端消息失败：" + exception.Message);
        }
    }

    private sealed record ConnectionParameters(
        string Host,
        int Port,
        string UserName,
        string Password,
        int Columns,
        int Rows,
        SshJumpSettings? Jump = null);
}
