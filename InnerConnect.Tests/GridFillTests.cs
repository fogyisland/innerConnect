using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using InnerConnect.Core;
using InnerConnect.Views;
using Xunit;

// 测试工程启用了 UseWindowsForms，System.Windows.Forms 与 System.Windows 存在同名类型，
// 这里用别名消歧。
using Application = System.Windows.Application;

namespace InnerConnect.Tests;

/// <summary>
/// 表格末列伸展的回归测试。
///
/// WPF 的 DataGridColumn.Width 在 XAML 里写 Width="*" 会被解析成 Auto，列不伸展剩余空间。
/// GridFill 负责在视图加载后用代码改成星号宽度。
///
/// 这个测试把视图放进真实 Window 并让 Dispatcher 跑到 ContextIdle，
/// 验证 GridFill 的接线真的生效——只测 GridFill.ApplyLastColumn 是不够的，
/// 因为真正容易坏的是「什么时候调用」。
///
/// 与 UiLoadTests 共用同一个 collection 及同一条 STA 线程：
/// WPF 的 Application 是进程级单例且绑定固定线程，不能各起一条。
/// </summary>
[Collection(UiCollection.Name)]
public class GridFillTests
{
    [Fact]
    public void 视图加载后_表格末列被设为星号宽度()
    {
        Exception? failure = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            var view = new ScanView();
            var window = new Window
            {
                Width = 1360,
                Height = 820,
                Content = view
            };

            window.Show();
            try
            {
                // 让 Dispatcher 处理完布局队列，Loaded 里的 BeginInvoke(ContextIdle) 才会执行
                StaTestContext.Current.Drain();

                DataGrid? grid = FindDataGrid(view);
                Assert.NotNull(grid);

                DataGridColumn last = grid!.Columns[grid.Columns.Count - 1];

                // 末列必须是星号宽度：Auto 意味着 XAML 的 Width="*" 没被纠正
                Assert.False(last.Width.IsAuto);
                Assert.Equal(1d, last.Width.Value, 3);
            }
            finally
            {
                window.Close();
            }
        });

        Assert.Null(failure);
    }

    [Fact]
    public void 星号列会被放到最后_以便吸收剩余空间()
    {
        Exception? failure = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            var view = new ScanView();
            var window = new Window { Width = 1360, Height = 820, Content = view };
            window.Show();
            try
            {
                StaTestContext.Current.Drain();

                DataGrid? grid = FindDataGrid(view);
                Assert.NotNull(grid);

                // 末列应当是「连接」这类操作列，星号列必须落在最后才能吃到剩余空间
                DataGridColumn last = grid!.Columns[grid.Columns.Count - 1];
                Assert.Equal("连接", last.Header);
            }
            finally
            {
                window.Close();
            }
        });

        Assert.Null(failure);
    }

    [Fact]
    public void ApplyLastColumn_对空表格与null安全()
    {
        Exception? failure = StaTestContext.Current.Invoke(() =>
        {
            GridFill.ApplyLastColumn(null);
            GridFill.ApplyLastColumn(new DataGrid());
        });

        Assert.Null(failure);
    }

    [Fact]
    public void 带按钮的末列_最小宽度足够放下按钮不被裁剪()
    {
        Exception? failure = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            var view = new RemoteView();
            var window = new Window { Width = 1360, Height = 820, Content = view };
            window.Show();
            try
            {
                StaTestContext.Current.Drain();

                // 用 FindName 定位，不依赖视觉树 —— 远程连接页的表格在 TabControl 里，
                // 未选中的页签不会进入视觉树。
                var grid = view.FindName("DgRemoteHosts") as DataGrid;
                Assert.NotNull(grid);

                DataGridColumn last = grid!.Columns[grid.Columns.Count - 1];
                Assert.Equal("连接", last.Header);

                // 「外部 / 嵌入RDP / 嵌入SSH」三个按钮放不下就会被裁掉，
                // 所以最小宽度必须够放三个行内按钮。
                Assert.True(last.MinWidth >= 200,
                    $"连接列 MinWidth 只有 {last.MinWidth}，放不下三个按钮");
            }
            finally
            {
                window.Close();
            }
        });

        Assert.Null(failure);
    }

    [Fact]
    public void 日期选择器_宽度足够显示完整日期()
    {
        Exception? failure = StaTestContext.Current.Invoke(() =>
        {
            StaTestContext.Current.EnsureResourcesLoaded();

            var view = new AuditView();
            var window = new Window { Width = 1360, Height = 820, Content = view };
            window.Show();
            try
            {
                StaTestContext.Current.Drain();

                var picker = view.FindName("DpFrom") as DatePicker;
                Assert.NotNull(picker);

                // Auto 宽度只放得下日历图标，日期文字会被裁成两位数。
                Assert.True(picker!.ActualWidth >= 120,
                    $"DatePicker 实际宽 {picker.ActualWidth}，放不下完整日期");
            }
            finally
            {
                window.Close();
            }
        });

        Assert.Null(failure);
    }

    private static DataGrid? FindDataGrid(DependencyObject parent)
    {
        foreach (DataGrid grid in FindDataGrids(parent))
        {
            return grid;
        }

        return null;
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
