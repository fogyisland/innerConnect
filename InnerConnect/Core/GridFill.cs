using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace InnerConnect.Core;

/// <summary>
/// 让 DataGrid 的最后一列填满剩余宽度。
///
/// 背景：WPF 的 DataGridColumn.Width 在 XAML 里写 Width="*" 或 Width="1*"，
/// 都会被 DataGridLengthConverter 解析成 Auto（DesiredValue 为 NaN），
/// 列不会伸展剩余空间，表格右侧空出一大片。
/// 实测只有代码设置 DataGridLength(1, DataGridLengthUnitType.Star) 才有效。
///
/// 用法：视图 Loaded 后调用 <see cref="ApplyTo"/>，
/// 它会遍历视觉树，把每个 DataGrid 的最后一列改成星号宽度。
///
/// 前置条件：需要吸收剩余空间的那一列必须放在 DataGrid.Columns 的最后。
/// </summary>
public static class GridFill
{
    /// <summary>把指定 DataGrid 的最后一列设为星号宽度（自动填满剩余空间）。</summary>
    public static void ApplyLastColumn(DataGrid? grid)
    {
        if (grid is null || grid.Columns.Count == 0)
        {
            return;
        }

        DataGridColumn last = grid.Columns[grid.Columns.Count - 1];
        if (!last.Width.IsAuto)
        {
            return;
        }

        // 复选框列不能当星号列：一个勾选框横跨整张表，右边空出一大片。
        // 作者把复选框列放最后时，多半是想让它占固定宽度——
        // 要填满剩余空间就把文本列挪到最后。
        if (last is DataGridCheckBoxColumn)
        {
            return;
        }

        last.Width = new DataGridLength(1, DataGridLengthUnitType.Star);
    }

    /// <summary>遍历视觉树，处理其中所有 DataGrid。</summary>
    public static void ApplyTo(DependencyObject? root)
    {
        if (root is null)
        {
            return;
        }

        foreach (DataGrid grid in FindDataGrids(root))
        {
            ApplyLastColumn(grid);
        }
    }

    private static IEnumerable<DataGrid> FindDataGrids(DependencyObject parent)
    {
        int count = VisualTreeHelper.GetChildrenCount(parent);
        for (int i = 0; i < count; i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(parent, i);

            if (child is DataGrid grid)
            {
                yield return grid;
            }

            foreach (DataGrid nested in FindDataGrids(child))
            {
                yield return nested;
            }
        }
    }
}
