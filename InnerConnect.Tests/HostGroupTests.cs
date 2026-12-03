using InnerConnect.Models;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 分组树组装测试。
///
/// AGENTS.md 记录了两个已验证的陷阱：
/// 1. 主机只挂叶子分组，父分组靠子孙汇总数量；
/// 2. 汇总必须按 Depth 降序自底向上算，否则父分组会得到 0。
/// </summary>
public class HostGroupTests
{
    [Fact]
    public void BuildTree_前序排列且深度正确()
    {
        List<HostGroup> flat = new()
        {
            Group(3, "SQL", parentId: 2, hostCount: 1),
            Group(1, "公司", parentId: null),
            Group(2, "业务", parentId: 1),
        };

        List<HostGroup> tree = HostGroup.BuildTree(flat);

        Assert.Equal(new[] { 1, 2, 3 }, tree.Select(g => g.Id));
        Assert.Equal(new[] { 0, 1, 2 }, tree.Select(g => g.Depth));
    }

    [Fact]
    public void BuildTree_父分组汇总子孙数量()
    {
        // 深层节点在平铺列表里排在父节点前面，专门验证自底向上的汇总顺序。
        List<HostGroup> flat = new()
        {
            Group(4, "深层", parentId: 3, hostCount: 5),
            Group(3, "中层", parentId: 2, hostCount: 2),
            Group(2, "子级", parentId: 1, hostCount: 3),
            Group(1, "根", parentId: null, hostCount: 1),
        };

        List<HostGroup> tree = HostGroup.BuildTree(flat);

        // 按 Id 查找：BuildTree 用 CurrentCulture 按名称排序，位置索引会随文化变化。
        Assert.Equal(11, tree.Single(g => g.Id == 1).TotalHostCount); // 1 + 3 + 2 + 5
        Assert.Equal(10, tree.Single(g => g.Id == 2).TotalHostCount); // 3 + 2 + 5
        Assert.Equal(7, tree.Single(g => g.Id == 3).TotalHostCount);  // 2 + 5
        Assert.Equal(5, tree.Single(g => g.Id == 4).TotalHostCount);
    }

    [Fact]
    public void BuildTree_正确标记HasChildren()
    {
        List<HostGroup> flat = new()
        {
            Group(1, "父", parentId: null),
            Group(2, "子", parentId: 1),
            Group(3, "独立叶子", parentId: null),
        };

        List<HostGroup> tree = HostGroup.BuildTree(flat);

        // 按 Id 查找：树按名称排序后前序输出，不能假设位置顺序。
        Assert.True(tree.Single(g => g.Id == 1).HasChildren);   // 父
        Assert.False(tree.Single(g => g.Id == 2).HasChildren);  // 子
        Assert.False(tree.Single(g => g.Id == 3).HasChildren);  // 独立叶子
    }

    [Fact]
    public void BuildTree_按名称排序()
    {
        List<HostGroup> flat = new()
        {
            Group(1, " zebra", parentId: null),
            Group(2, "alpha", parentId: null),
        };

        List<HostGroup> tree = HostGroup.BuildTree(flat);

        Assert.Equal(2, tree[0].Id);
        Assert.Equal(1, tree[1].Id);
    }

    [Fact]
    public void BuildTree_空列表返回空()
    {
        Assert.Empty(HostGroup.BuildTree(Array.Empty<HostGroup>()));
    }

    private static HostGroup Group(int id, string name, int? parentId, int hostCount = 0) => new()
    {
        Id = id,
        Name = name.Trim(),
        ParentId = parentId,
        HostCount = hostCount
    };
}
