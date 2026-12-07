using System;
using System.Collections.ObjectModel;
using System.Threading;
using System.Windows.Input;
using InnerConnect.Core;
using InnerConnect.Services;

namespace InnerConnect.ViewModels;

/// <summary>
/// 网络小工具页：IP/域名解析、反向 DNS、MX/NS 记录、HTTP 头、本机信息。
/// 全部为只读查询。
/// </summary>
public sealed class NetworkToolsViewModel : ObservableObject
{
    private readonly ObservableCollection<NetworkQueryResult> _results = new();
    private readonly NetworkToolService _service = new();
    private string _input = string.Empty;
    private string _statusMessage = Core.LocalizationService.Get("L.NetTools.Status.Ready");
    private bool _isBusy;
    private CancellationTokenSource? _cancellation;

    public NetworkToolsViewModel()
    {
        ResolveCommand = new RelayCommand(_ => _ = RunAsync(QueryKind.Resolve), _ => !IsBusy);
        ReverseCommand = new RelayCommand(_ => _ = RunAsync(QueryKind.Reverse), _ => !IsBusy);
        MxCommand = new RelayCommand(_ => _ = RunAsync(QueryKind.Mx), _ => !IsBusy);
        NsCommand = new RelayCommand(_ => _ = RunAsync(QueryKind.Ns), _ => !IsBusy);
        HttpCommand = new RelayCommand(_ => _ = RunAsync(QueryKind.Http), _ => !IsBusy);
        LocalCommand = new RelayCommand(_ => ShowLocal(), _ => !IsBusy);
        ClearCommand = new RelayCommand(_ => Clear());
        CopyCommand = new RelayCommand(_ => CopyResults());
    }

    public ObservableCollection<NetworkQueryResult> Results => _results;

    public string Input
    {
        get => _input;
        set => Set(ref _input, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => Set(ref _statusMessage, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (Set(ref _isBusy, value))
            {
                ResolveCommand.RaiseCanExecuteChanged();
                ReverseCommand.RaiseCanExecuteChanged();
                MxCommand.RaiseCanExecuteChanged();
                NsCommand.RaiseCanExecuteChanged();
                HttpCommand.RaiseCanExecuteChanged();
                LocalCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public RelayCommand ResolveCommand { get; }

    public RelayCommand ReverseCommand { get; }

    public RelayCommand MxCommand { get; }

    public RelayCommand NsCommand { get; }

    public RelayCommand HttpCommand { get; }

    public RelayCommand LocalCommand { get; }

    public ICommand ClearCommand { get; }

    public ICommand CopyCommand { get; }

    private enum QueryKind
    {
        Resolve,
        Reverse,
        Mx,
        Ns,
        Http
    }

    private async System.Threading.Tasks.Task RunAsync(QueryKind kind)
    {
        string target = Input.Trim();
        if (target.Length == 0)
        {
            StatusMessage = Core.LocalizationService.Get("L.NetTools.Status.NoInput");
            return;
        }

        _cancellation?.Dispose();
        _cancellation = new CancellationTokenSource();
        IsBusy = true;
        _results.Clear();
        StatusMessage = Core.LocalizationService.Get("L.NetTools.Status.Querying");

        try
        {
            var list = kind switch
            {
                QueryKind.Resolve => await _service.ResolveAsync(target, _cancellation.Token),
                QueryKind.Reverse => await _service.ReverseLookupAsync(target, _cancellation.Token),
                QueryKind.Mx => await _service.QueryMxAsync(target, _cancellation.Token),
                QueryKind.Ns => await _service.QueryNsAsync(target, _cancellation.Token),
                _ => await _service.GetHttpHeadersAsync(target, _cancellation.Token)
            };

            foreach (NetworkQueryResult item in list)
            {
                _results.Add(item);
            }

            StatusMessage = Core.LocalizationService.Format("L.NetTools.Status.Completed", _results.Count);
        }
        catch (OperationCanceledException)
        {
            StatusMessage = Core.LocalizationService.Get("L.NetTools.Status.Cancelled");
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.NetTools.Status.Failed", exception.Message);
        }
        finally
        {
            IsBusy = false;
            _cancellation.Dispose();
            _cancellation = null;
        }
    }

    private void ShowLocal()
    {
        _results.Clear();
        foreach (NetworkQueryResult item in _service.GetLocalInfo())
        {
            _results.Add(item);
        }

        StatusMessage = Core.LocalizationService.Format("L.NetTools.Status.LocalRead", _results.Count);
    }

    private void Clear()
    {
        _results.Clear();
        StatusMessage = Core.LocalizationService.Get("L.NetTools.Status.Cleared");
    }

    private void CopyResults()
    {
        if (_results.Count == 0)
        {
            return;
        }

        System.Text.StringBuilder builder = new();
        foreach (NetworkQueryResult item in _results)
        {
            builder.AppendLine($"{item.Category}\t{item.Value}\t{item.Detail}");
        }

        try
        {
            // Clipboard 会被其他程序占用，.NET 会抛 COMException；重试几次再放弃。
            bool copied = false;
            for (int attempt = 0; attempt < 3 && !copied; attempt++)
            {
                try
                {
                    System.Windows.Clipboard.SetText(builder.ToString());
                    copied = true;
                }
                catch (System.Runtime.InteropServices.COMException) when (attempt < 2)
                {
                    System.Threading.Thread.Sleep(60);
                }
            }

            StatusMessage = copied
            ? Core.LocalizationService.Get("L.NetTools.Status.Copied")
            : Core.LocalizationService.Get("L.NetTools.Status.ClipboardBusy");
        }
        catch (Exception exception)
        {
            StatusMessage = Core.LocalizationService.Format("L.NetTools.Status.CopyFailed", exception.Message);
        }
    }
}
