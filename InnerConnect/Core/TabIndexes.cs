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
///
/// ## 快捷键与索引不是同一件事
///
/// Ctrl+1~0 这些快捷键在 MainWindow.xaml 里绑的是 <c>TabIndexes.XXX</c> 常量，
/// 不是写死的数字。所以中间合并掉一个页签后，Ctrl+8/9/0 依然指向
/// 原来那个功能，用户按 Ctrl+0 还是到「网络查询」——
/// 变的只是页签在标题栏里的先后位置，不是按键含义。
/// </summary>
public static class TabIndexes
{
    public const int Dashboard = 0;
    public const int Scan = 1;
    public const int Ports = 2;
    public const int Remote = 3;
    public const int Groups = 4;
    public const int Audit = 5;

    /// <summary>
    /// 安全审计：域策略体检 + 账号合规 + 策略差距 + 离线审计 + 许可式验证。
    ///
    /// 页签显示名为「AD 活动目录问题审计」——它只覆盖域环境，
    /// 用「安全审计」会让人以为连主机侧的安全检测也归这里管。
    /// </summary>
    public const int SecurityAudit = 6;

    public const int Security = 7;
    /// <summary>
    /// 安全报告：生成报告 + 查看历史记录。
    ///
    /// 原先「安全报告」与「安全历史」是两页，但它们是同一件事的两端。
    /// 合并后共用一个状态栏，且手动生成的报告现在也会归档到历史
    /// （以前只有扫描完成时的自动归档会写库）。
    /// </summary>
    public const int Report = 8;

    public const int NetworkTools = 9;

    /// <summary>
    /// 漏洞库管理。
    ///
    /// 放在末尾而不是按逻辑插在「安全检测」后面：插入中间会让现有
    /// Ctrl+1~0 的映射整体后移，破坏用户已经形成的肌肉记忆。
    /// </summary>
    public const int VulnDatabase = 10;

    /// <summary>页签总数，用于校验。</summary>
    public const int Count = 12;

    /// <summary>
    /// 口令审计：在本机调用 hashcat 评估已有哈希的强度。
    ///
    /// 放在末尾。它和「AD 活动目录问题审计」里的「离线审计」子页相关，
    /// 但那是**导入**别人算好的结果，这里是**产生**结果——
    /// 两者是同一件事的两个阶段，合并会让那一页过于臃肿。
    /// </summary>
    public const int PasswordAudit = 11;
}
