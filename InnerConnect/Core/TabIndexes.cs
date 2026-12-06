namespace InnerConnect.Core;

/// <summary>
/// 主窗口页签索引的唯一来源。
///
/// 这些数字在四个地方被引用：MainWindow.xaml 的 TabItem 顺序、MenuViewModel 的
/// 视图菜单、MainViewModel 的嵌入 RDP 跳转、首页卡片的跳转目标。
/// 分散写死时，加一个页签就要全库搜一遍，漏一处就会出现"点菜单跳到别的页"
/// 这种不会报错、但行为完全错位的问题。
///
/// 调整页签顺序时只改这里与 MainWindow.xaml，并跑 <c>DashboardTabIndexTests</c>。
/// </summary>
public static class TabIndexes
{
    public const int Dashboard = 0;
    public const int Scan = 1;
    public const int Ports = 2;
    public const int Remote = 3;
    public const int Groups = 4;
    public const int Audit = 5;
    public const int AdAudit = 6;
    public const int Security = 7;
    public const int Password = 8;
    public const int Report = 9;
    public const int NetworkTools = 10;

    /// <summary>
    /// 漏洞库管理。
    ///
    /// 放在末尾而不是按逻辑插在「安全检测」后面：插入中间会让现有
    /// Ctrl+1~0 的映射整体后移，破坏用户已经形成的肌肉记忆。
    /// </summary>
    public const int VulnDatabase = 11;

    /// <summary>安全历史记录（历次扫描的报告归档）。</summary>
    public const int ScanHistory = 12;

    /// <summary>页签总数，用于校验。</summary>
    public const int Count = 13;
}
