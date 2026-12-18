"""给文字列的表头加上「省略号截断 + 悬停显示全文」的模板。

背景：DataGrid 的列头默认直接被裁掉。
英文的 "Service fingerprint" 在 180px 的列里会被截成 "Service fingerpr"，
用户根本看不出那一列是什么。

主题里备了 `ColumnHeaderText` 模板（Controls.xaml），这里给每一列引用它。

## 为什么不是全局设 ContentTemplate

列头内容不总是文字——分组页的勾选列，表头是一个 CheckBox。
全局套模板会把勾选框变成 TextBlock，显示成
「System.Windows.Controls.CheckBox Content: IsChecked:False」，
「全选」功能直接消失。

所以只能逐列设 HeaderTemplate：文字列设，勾选列不设。

用法：python tools/add_header_template.py          # 预览
     python tools/add_header_template.py --apply   # 写入
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VIEWS = ROOT / "InnerConnect" / "Views"

COLUMN_TAG = re.compile(r"<DataGrid(?:Text|CheckBox|Template|ComboBox)Column(?=[ >/\r\n])")
# 表头是纯文字才需要模板：
#   - Header="字面量"
#   - Header="{DynamicResource L.某个键}"（渲染时是文字）
# 表头是元素（勾选框）时 Header 是子节点，不带 Header 属性，不会被这里匹配到。
STRING_HEADER = re.compile(r'Header="(?:\{DynamicResource\s+[A-Za-z0-9_.]+\s*\}|[^"{][^"]*)"')


def read_text(path: Path) -> str:
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return handle.read()


def write_text(path: Path, content: str):
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(content)


def process(path: Path, apply: bool) -> int:
    text = read_text(path)
    count = 0

    # 从后往前改，避免偏移量失效
    spots: list[tuple[int, int]] = []
    for m in COLUMN_TAG.finditer(text):
        tag_end = text.index(">", m.start())
        tag = text[m.start():tag_end]

        if "HeaderTemplate=" in tag:
            continue

        match = STRING_HEADER.search(tag)
        if match is None:
            continue  # 勾选框等非文字列

        is_self_closing = text[tag_end - 1] == "/"
        insert_at = tag_end - 1 if is_self_closing else tag_end
        spots.append((insert_at, tag_end))

    for insert_at, _ in sorted(spots, key=lambda s: -s[0]):
        text = (
            text[:insert_at]
            + "\n                                        HeaderTemplate=\"{StaticResource ColumnHeaderText}\""
            + text[insert_at:]
        )
        count += 1

    if apply and count:
        write_text(path, text)

    return count


def main():
    apply = "--apply" in sys.argv
    total = 0
    for path in sorted(VIEWS.glob("*.xaml")):
        count = process(path, apply)
        if count:
            total += count
            print(f"{'applied' if apply else 'plan'}  {path.name}: {count} 列")
    print(f"共 {total} 列" + ("" if apply else "（预览，加 --apply 写入）"))


if __name__ == "__main__":
    main()
