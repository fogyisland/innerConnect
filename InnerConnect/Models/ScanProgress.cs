namespace InnerConnect.Models;

/// <summary>
/// 扫描进度快照，供 IProgress&lt;T&gt; 回传 UI。
/// </summary>
public sealed class ScanProgress
{
    public int Total { get; set; }

    public int Scanned { get; set; }

    public int Found { get; set; }

    public string Current { get; set; } = string.Empty;

    public string Message { get; set; } = string.Empty;

    public double Percent => Total == 0 ? 0 : (double)Scanned / Total * 100;
}
