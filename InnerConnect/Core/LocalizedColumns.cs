using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows.Controls;

namespace InnerConnect.Core;

/// <summary>
/// 让 DataGrid 列头支持语言切换。
///
/// ## 为什么不能直接用 {DynamicResource}
///
/// <see cref="DataGridColumn"/> 不是 <see cref="System.Windows.FrameworkElement"/>，
/// 它不在可视化树里，因此 <c>DynamicResource</c> 在列头上**不会响应资源变更**。
/// 实测：切换语言后，表头仍然是旧语言的文字，而同一页面里的
/// TextBlock、Button 都正常刷新。
///
/// ## 用法
///
/// XAML 里给列头填资源键（不是文字），或保持 DynamicResource 但不会被刷新；
/// 视图在构造时登记列头与键的对应关系，语言切换时由这里统一重设：
///
/// <code>
/// LocalizedColumns.Bind(DgHosts, new[]
/// {
///     ("L.Scan.Column.Ip", ColIp),
///     ("L.Scan.Column.Hostname", ColHostname)
/// });
/// </code>
///
/// ## 为什么按列对象绑定，而不是按列序号
///
/// 早期版本用列序号（int）。这带来两个已经踩过的坑：
///
/// 1. **错位一格就全盘错位**。分组管理的主机表第 0 列是「勾选」模板列，
///    序号从 1 才是 IP；照抄一份「从 0 开始」的序号表，列头会整体右移一格——
///    表现是「IP 地址」顶在勾选框上、出现两个「备注」列，
///    而且**不会报任何错**。端口扫描表也有同类错位。
/// 2. **加一列就要重排所有序号**，漏改一处同样静默错位。
///
/// 改成按列对象绑定后，顺序与增删都不再影响结果：
/// 列头挂在哪个对象上，就改哪个对象。
/// </summary>
public static class LocalizedColumns
{
    /// <summary>一个列头绑定：资源键 + 目标列。</summary>
    public readonly record struct Binding(string ResourceKey, DataGridColumn Column);

    private static readonly List<TableBinding> Tables = new();

    private sealed class TableBinding
    {
        public DataGrid Grid { get; init; } = null!;

        public IReadOnlyList<Binding> Columns { get; init; } = Array.Empty<Binding>();
    }

    /// <summary>
    /// 登记一个 DataGrid 的列头资源键，并立即应用一次。
    /// </summary>
    public static void Bind(DataGrid grid, IEnumerable<Binding> columns)
    {
        if (grid is null)
        {
            return;
        }

        IReadOnlyList<Binding> list = columns.ToList();

        // 同一个表格重复登记时替换，避免视图被重建后越积越多。
        Tables.RemoveAll(item => ReferenceEquals(item.Grid, grid));
        Tables.Add(new TableBinding { Grid = grid, Columns = list });

        Apply(list);
    }

    /// <summary>
    /// 重新应用所有已登记表格的列头文字。语言切换时调用。
    ///
    /// 已销毁的表格会被顺带清理：窗口关掉后 DataGrid 不再可用，
    /// 继续持有会让这个静态列表无限增长。
    /// </summary>
    public static void RefreshAll()
    {
        Tables.RemoveAll(item => !item.Grid.IsLoaded);

        foreach (TableBinding table in Tables.ToList())
        {
            Apply(table.Columns);
        }
    }

    private static void Apply(IReadOnlyList<Binding> columns)
    {
        foreach (Binding column in columns)
        {
            if (column.Column is null)
            {
                // 视图还没建好（构造早期）就登记了，跳过即可。
                continue;
            }

            column.Column.Header = LocalizationService.Get(column.ResourceKey);
        }
    }
}
