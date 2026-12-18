"""给 DataGrid 列头补上本地化登记。

背景：DataGridColumn 不在可视化树里，{DynamicResource} 不会在切换语言时刷新。
只有登记到 LocalizedColumns 的表格才会跟着换语言。

早期版本靠人肉写列序号，已经因为错位一格出过事故（分组页出现两个「备注」列）。
这个脚本从 XAML 里直接读出每一列的资源键与位置，生成**按列对象**的登记代码，
序号/顺序错不了。

用法：python tools/add_localized_columns.py            # 只报告，不改
     python tools/add_localized_columns.py --apply     # 真正改文件
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VIEWS = ROOT / "InnerConnect" / "Views"

# 这些视图已经手工登记过了（列名已起好），脚本不再动它们的列。
SKIP_COLUMN_NAMING = {
    "GroupsView.xaml",
    "ScanView.xaml",
    "PortScanView.xaml",
    "RemoteView.xaml",
}

DATA_GRID_OPEN = re.compile(r"<DataGrid(?=[ >/\r\n])")
DATA_GRID_CLOSE = re.compile(r"</DataGrid>")
COLUMNS_OPEN = re.compile(r"<DataGrid\.Columns>")
COLUMNS_CLOSE = re.compile(r"</DataGrid\.Columns>")
COLUMN_TAGS = ("DataGridTextColumn", "DataGridCheckBoxColumn",
               "DataGridTemplateColumn", "DataGridComboBoxColumn")
HEADER_KEY = re.compile(r'Header="\{DynamicResource\s+([A-Za-z0-9_.]+)\s*\}"')
XNAME = re.compile(r'x:Name="([^"]+)"')


def find_matching(text: str, start: int, open_re, close_re) -> int:
    """返回与 start 处开标签配对的闭标签位置。"""
    depth = 0
    i = start
    while i < len(text):
        o = open_re.search(text, i)
        c = close_re.search(text, i)
        if c is None:
            return -1
        if o is not None and o.start() < c.start():
            depth += 1
            i = o.end()
            continue
        depth -= 1
        if depth == 0:
            return c.start()
        i = c.end()
    return -1


def parse_grids(text: str):
    """返回 [(grid_open_tag_span, columns_span, [column_tags])]。"""
    results = []
    for m in DATA_GRID_OPEN.finditer(text):
        tag_end = text.index(">", m.start())
        close = find_matching(text, m.start(), DATA_GRID_OPEN, DATA_GRID_CLOSE)
        if close < 0:
            continue
        inner = text[tag_end + 1: close]
        cm = COLUMNS_OPEN.search(inner)
        if cm is None:
            continue
        cclose = find_matching(inner, cm.start(), COLUMNS_OPEN, COLUMNS_CLOSE)
        if cclose < 0:
            continue
        columns_text = inner[cm.end():cclose]
        cols = []
        for cm2 in re.finditer(r"<(DataGridTextColumn|DataGridCheckBoxColumn|"
                               r"DataGridTemplateColumn|DataGridComboBoxColumn)(?=[ >/\r\n])",
                               columns_text):
            cend = columns_text.index(">", cm2.start())
            cols.append((cm2.group(1), cm2.start(), cend))
        results.append((m.start(), tag_end + 1, close, cm.end() + tag_end + 1, cclose + tag_end + 1, cols))
    return results


def read_text(path: Path) -> str:
    """按原样读（不转换换行符），避免把 CRLF 文件整个改成 LF。"""
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return handle.read()


def write_text(path: Path, content: str):
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(content)


def process(path: Path, apply: bool):
    text = read_text(path)
    code_path = path.with_suffix(".xaml.cs")
    code = read_text(code_path) if code_path.exists() else ""

    if "LocalizedColumns.Bind" in code:
        return None  # 已经登记过，手工维护

    grids = parse_grids(text)
    if not grids:
        return None

    existing_names = set(XNAME.findall(text))
    used = set(existing_names)

    edits = []          # (start, end, replacement)
    registrations = []  # (grid_name, [(col_name, key)])

    for grid_index, (g_start, g_tag_end, g_close, c_start, c_end, cols) in enumerate(grids, start=1):
        grid_tag = text[g_start:g_tag_end]
        gm = XNAME.search(grid_tag)
        if gm:
            grid_name = gm.group(1)
        else:
            grid_name = f"DgGrid{grid_index}"
            while grid_name in used:
                grid_name = f"DgGrid{grid_index}_{len(used)}"
            # 插到 <DataGrid 之后
            insert_at = g_start + len("<DataGrid")
            edits.append((insert_at, insert_at, f' x:Name="{grid_name}"'))
            used.add(grid_name)

        bindings = []
        for col_index, (tag, col_start, col_end) in enumerate(cols, start=1):
            col_tag = text[c_start + col_start: c_start + col_end]
            km = HEADER_KEY.search(col_tag)
            if km is None:
                continue
            key = km.group(1)
            cm = XNAME.search(col_tag)
            if cm:
                col_name = cm.group(1)
            else:
                col_name = f"{grid_name}Col{col_index}"
                while col_name in used:
                    col_name = f"{grid_name}Col{col_index}_{len(used)}"
                insert_at = c_start + col_start + len(f"<{tag}")
                edits.append((insert_at, insert_at, f' x:Name="{col_name}"'))
                used.add(col_name)
            bindings.append((col_name, key))

        if bindings:
            registrations.append((grid_name, bindings))

    if not registrations:
        return None

    if not apply:
        return registrations

    # 应用 XAML 修改（从后往前，避免偏移失效）
    for start, end, repl in sorted(edits, key=lambda e: -e[0]):
        text = text[:start] + repl + text[end:]
    write_text(path, text)

    # 生成 C# 登记代码
    lines = []
    lines.append("")
    lines.append("        // 列头不在可视化树里，DynamicResource 对它们无效，")
    lines.append("        // 交给 LocalizedColumns 在语言切换时统一重设。")
    lines.append("        // 绑定按**列对象**而不是列序号：序号错位一格就会整体错位，")
    lines.append("        // 而且不会报任何错。")
    for grid_name, bindings in registrations:
        lines.append(f"        LocalizedColumns.Bind({grid_name}, new[]")
        lines.append("        {")
        for col_name, key in bindings:
            lines.append(f'            new LocalizedColumns.Binding("{key}", {col_name}),')
        lines.append("        });")
    snippet = "\n".join(lines)

    anchor = "        InitializeComponent();"
    if anchor not in code:
        print(f"  !! {code_path.name}: 找不到 InitializeComponent 锚点，跳过代码生成")
        return registrations

    code = code.replace(anchor, anchor + "\n" + snippet, 1)

    # 需要 InnerConnect.Core 命名空间（LocalizedColumns 在里面）
    if "using InnerConnect.Core;" not in code:
        usings = list(re.finditer(r"^using [^\r\n]+;\r?\n", code, re.MULTILINE))
        if usings:
            last = usings[-1]
            code = code[:last.end()] + "using InnerConnect.Core;\n" + code[last.end():]
        else:
            print(f"  !! {code_path.name}: 没有 using，补不上命名空间")

    write_text(code_path, code)
    return registrations


def main():
    apply = "--apply" in sys.argv
    targets = sorted(VIEWS.glob("*.xaml"))
    for path in targets:
        if path.name in SKIP_COLUMN_NAMING:
            continue
        result = process(path, apply)
        if result:
            print(f"{'applied' if apply else 'plan'}  {path.name}")
            for grid_name, bindings in result:
                print(f"    {grid_name}: {len(bindings)} 列")
                for col_name, key in bindings:
                    print(f"      {col_name:28} {key}")
    if not apply:
        print("\n（这是预览；加 --apply 真正写入）")


if __name__ == "__main__":
    main()
