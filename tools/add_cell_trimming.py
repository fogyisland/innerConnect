"""给可能很长的表格列加上「省略号截断 + 悬停显示全文」。

背景：DataGridTextColumn 默认不换行也不截断，内容超出列宽就直接被切掉。
安全检测页的「证据」「处置建议」都是整句话，被切掉后半句等于没显示
（AGENTS.md §13.15 记的就是这个坑）。

截断只影响显示，TextBlock.Text 里仍是完整内容，所以提示框可以直接绑自己的 Text，
不必每列各写一遍绑定路径——统一用主题里的 GridCellText 样式。

用法：python tools/add_cell_trimming.py          # 预览
     python tools/add_cell_trimming.py --apply   # 写入
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VIEWS = ROOT / "InnerConnect" / "Views"

# 视图文件 -> 需要截断的列（x:Name）
TARGETS: dict[str, list[str]] = {
    "AuditView.xaml": [
        "DgGrid1Col2",   # 主机
        "DgGrid1Col4",   # 命令
        "DgGrid2Col4",   # 目标
        "DgGrid2Col5",   # 操作人
        "DgGrid2Col9",   # 备注
    ],
    "SecurityScanView.xaml": [
        "DgGrid1Col3",   # 目标
        "DgGrid1Col4",   # 检查项
        "DgGrid1Col5",   # 证据
        "DgGrid1Col6",   # 处置建议
    ],
    "SecurityAuditView.xaml": [
        "DgGrid1Col3",   # 标题
        "DgGrid1Col4",   # 说明
        "DgGrid1Col5",   # 处置建议
        "DgGrid2Col1",   # 策略名
        "DgGrid3Col8",   # 风险项
        "DgGrid4Col2",   # 要求
        "DgGrid4Col4",   # 证据
        "DgGrid5Col6",   # 模式
    ],
    "ReportView.xaml": [
        "DgSnapshotsCol4",   # 标题
        "DgSnapshotsCol5",   # 范围
        "DgSnapshotsCol6",   # 风险摘要
        "DgHistoryCol3",     # 目标
        "DgHistoryCol7",     # 报告文件
        "DgHistoryCol8",     # 备注
    ],
    "PasswordAuditView.xaml": [
        "DgResultsCol1",   # 账号
        "DgResultsCol6",   # 模式
    ],
    "VulnDatabaseView.xaml": [
        "DgVulnsCol4",     # 产品
        "DgVulnsCol5",     # 版本区间
        "DgVulnsCol8",     # 描述
    ],
    "NetworkToolsView.xaml": [
        "DgGrid1Col3",     # 说明
    ],
}

TRIM_SETTERS = (
    '                                        <Setter Property="TextTrimming" Value="CharacterEllipsis"/>\n'
    '                                        <Setter Property="ToolTip" Value="{Binding Text, RelativeSource={RelativeSource Self}}"/>\n'
)


def read_text(path: Path) -> str:
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return handle.read()


def write_text(path: Path, content: str):
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(content)


def process(path: Path, names: list[str], apply: bool) -> list[str]:
    text = read_text(path)
    done: list[str] = []

    for name in names:
        # 每次都重新扫一遍：下面的插入会改变偏移量，
        # 预先生成的匹配位置在第二次迭代后就全错了。
        match = None
        for m in re.finditer(r"<DataGrid(?:Text|CheckBox|Template|ComboBox)Column(?=[ >/\r\n])", text):
            tag_end = text.index(">", m.start())
            tag = text[m.start():tag_end]
            if f'x:Name="{name}"' in tag:
                match = (m.start(), tag_end)
                break

        if match is None:
            print(f"  !! {path.name}: 找不到列 {name}")
            continue

        start, tag_end = match
        tag = text[start:tag_end]

        if 'ElementStyle="{StaticResource GridCellText}"' in tag:
            continue  # 已经加过了

        # 情况一：列自带 ElementStyle —— 在它的 Style 里补两个 Setter
        #
        # 自闭合标签（... />）后面没有子元素，不能拿后面某一列的 ElementStyle
        # 冒充自己的——那样会把已经处理好的列又判成「已加过」而跳过。
        is_self_closing = text[tag_end - 1] == "/"
        style_open = -1 if is_self_closing else text.find("<DataGridTextColumn.ElementStyle>", tag_end)
        if style_open != -1 and style_open < tag_end + 4000:
            # 确认这个 ElementStyle 属于当前列（列的结束标签在它之前）
            col_close = text.find("</DataGridTextColumn>", tag_end)
            style_close = text.find("</DataGridTextColumn.ElementStyle>", style_open)
            if style_close != -1 and (col_close == -1 or style_close < col_close):
                style_body = text[style_open:style_close]
                if "TextTrimming" in style_body:
                    continue
                insert_at = text.index("<Style TargetType=\"TextBlock\">", style_open)
                insert_at = text.index(">", insert_at) + 1
                text = text[:insert_at] + "\n" + TRIM_SETTERS + text[insert_at:]
                done.append(name)
                continue

        # 情况二：没有 ElementStyle —— 整个列用主题里的 GridCellText
        # 自闭合标签要把新属性插在斜杠**之前**，否则会插成 `... />` 中间。
        insert_at = tag_end - 1 if text[tag_end - 1] == "/" else tag_end
        text = text[:insert_at] + "\n                                        ElementStyle=\"{StaticResource GridCellText}\"" + text[insert_at:]
        done.append(name)

    if apply and done:
        write_text(path, text)

    return done


def main():
    apply = "--apply" in sys.argv
    for filename, names in TARGETS.items():
        path = VIEWS / filename
        if not path.exists():
            print(f"  !! 找不到 {filename}")
            continue
        done = process(path, names, apply)
        print(f"{'applied' if apply else 'plan'}  {filename}: {len(done)} 列")


if __name__ == "__main__":
    main()
