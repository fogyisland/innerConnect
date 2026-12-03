using System;
using System.Collections.Generic;
using System.Linq;
using InnerConnect.Core;

namespace InnerConnect.Models;

/// <summary>
/// 访问分组，支持多级树形结构。
///
/// 典型用法：
///   一级：公司（如「某某集团」）
///   二级：业务（如「生产系统」「办公网络」）
///   三级：系统类型（如「Windows」「Linux」）
///
/// 主机只挂在叶子分组上，父分组的数量自动汇总所有子孙分组。
/// </summary>
public sealed class HostGroup : ObservableObject
{
    private int _id;
    private string _name = string.Empty;
    private string _color = "#4F8EF7";
    private string _note = string.Empty;
    private int _hostCount;
    private int? _parentId;
    private int _depth;

    public int Id
    {
        get => _id;
        set => Set(ref _id, value);
    }

    public string Name
    {
        get => _name;
        set => Set(ref _name, value);
    }

    public string Color
    {
        get => _color;
        set => Set(ref _color, value);
    }

    public string Note
    {
        get => _note;
        set => Set(ref _note, value);
    }

    /// <summary>父分组 Id；null 表示一级分组。</summary>
    public int? ParentId
    {
        get => _parentId;
        set => Set(ref _parentId, value);
    }

    /// <summary>层级深度：0 = 一级，1 = 二级，2 = 三级…… 便于界面缩进。</summary>
    public int Depth
    {
        get => _depth;
        set
        {
            if (Set(ref _depth, value))
            {
                OnPropertyChanged(nameof(IndentWidth));
                OnPropertyChanged(nameof(Display));
            }
        }
    }

    /// <summary>该分组直接拥有的主机数（不含子孙）。</summary>
    public int HostCount
    {
        get => _hostCount;
        set
        {
            if (Set(ref _hostCount, value))
            {
                OnPropertyChanged(nameof(Display));
            }
        }
    }

    /// <summary>包含所有子孙分组的主机总数，用于父分组展示。</summary>
    public int TotalHostCount { get; set; }

    /// <summary>是否有子分组。叶子判断用。</summary>
    public bool HasChildren { get; set; }

    /// <summary>界面缩进宽度（每级 16 像素）。</summary>
    public double IndentWidth => Depth * 16;

    /// <summary>是否有未读告警之类的装饰位，保持接口稳定。</summary>
    public string Display =>
        HasChildren
            ? $"{Name} ({TotalHostCount})"
            : HostCount > 0
                ? $"{Name} ({HostCount})"
                : Name;

    public HostGroup Clone() => new()
    {
        Id = Id,
        Name = Name,
        Color = Color,
        Note = Note,
        ParentId = ParentId,
        Depth = Depth,
        HostCount = HostCount,
        TotalHostCount = TotalHostCount,
        HasChildren = HasChildren
    };

    /// <summary>
    /// 把平铺的分组列表组装成树，并计算每个节点的深度与汇总数量。
    ///
    /// 返回的列表已按树的前序排列（父在前、子紧随），
    /// 界面直接用 ListBox 顺序展示即可，无需 TreeView。
    /// </summary>
    public static List<HostGroup> BuildTree(IReadOnlyList<HostGroup> all)
    {
        // 用 0 代表"无父级"。SQLite 的 NULL 不方便做字典键，这里统一映射成 0。
        const int RootParent = 0;

        Dictionary<int, List<HostGroup>> byParent = all
            .GroupBy(group => group.ParentId ?? RootParent)
            .ToDictionary(group => group.Key, group => group.ToList());

        List<HostGroup> ordered = new();

        void Walk(int parentId, int depth)
        {
            if (!byParent.TryGetValue(parentId, out List<HostGroup>? children))
            {
                return;
            }

            foreach (HostGroup child in children.OrderBy(item => item.Name, StringComparer.CurrentCulture))
            {
                child.Depth = depth;
                Walk(child.Id, depth + 1);
                ordered.Add(child);
            }
        }

        Walk(RootParent, 0);

        // 计算每个节点的子节点标记与汇总数量。
        // 必须自底向上（深度大的先算），否则父节点累加时子节点还是初始值 0，
        // 会出现父分组数量算成 0 的问题。
        foreach (HostGroup group in ordered.OrderByDescending(item => item.Depth))
        {
            List<HostGroup> children = all.Where(item => item.ParentId == group.Id).ToList();
            group.HasChildren = children.Count > 0;
            group.TotalHostCount = group.HostCount + children.Sum(child => child.TotalHostCount);
        }

        // 平铺展示时父在前、子紧随，用前序顺序输出。
        List<HostGroup> result = new();

        void Emit(int parentId)
        {
            if (!byParent.TryGetValue(parentId, out List<HostGroup>? children))
            {
                return;
            }

            foreach (HostGroup child in children.OrderBy(item => item.Name, StringComparer.CurrentCulture))
            {
                result.Add(child);
                Emit(child.Id);
            }
        }

        Emit(RootParent);
        return result;
    }
}