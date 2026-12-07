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
///     ("L.Scan.Column.Ip", 0),
///     ("L.Scan.Column.Hostname", 1)
/// });
/// </code>
///
/// 索引方式而不是按列名查找：列没有 Name 属性，按位置最直接。
/// </summary>
public static class LocalizedColumns
{
    /// <summary>一个列头绑定：资源键 + 列索引。</summary>
    public readonly record struct Binding(string ResourceKey, int ColumnIndex);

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

        Apply(list, grid);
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
            Apply(table.Columns, table.Grid);
        }
    }

    private static void Apply(IReadOnlyList<Binding> columns, DataGrid grid)
    {
        foreach (Binding column in columns)
        {
            if (column.ColumnIndex < 0 || column.ColumnIndex >= grid.Columns.Count)
            {
                // 列数变少时跳过即可，不该抛异常打断界面刷新。
                continue;
            }

            grid.Columns[column.ColumnIndex].Header =
                LocalizationService.Get(column.ResourceKey);
        }
    }
}