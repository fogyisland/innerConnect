"""按语言生成安装包用的 .wxs。

为什么不用 WiX 的 .wxl 机制
--------------------------
WiX 的 `[!StringId]` 写法（.wxl 里的字符串 + 控件里写 `[!Id]`）在 WiX v6 上
**解析不出内容**：控件文字会变成空串，窗口标题也跟着变空——
安装向导直接没有标题，比全是英文还糟。

所以改成在构建前把 .wxl 里的文案直接替换进 .wxs：

  1. .wxs 里写 Text="[!WelcomeTitle]" 这样的占位符（单一来源，翻译只看 .wxl）
  2. 本脚本读 .wxl，把占位符换成对应语言的文字，生成一份临时的 .wxs
  3. wix build 用那份临时 .wxs 编译

好处：文案只有一份（.wxl），生成过程确定可复现，
不会出现「某台机器上安装向导没标题」这种玄学问题。

用法：python apply_strings.py <模板.wxs> <Strings.xl> <输出.wxs>
"""

from __future__ import annotations

import io
import re
import sys
import xml.etree.ElementTree as ET

WXL_NS = "{http://wixtoolset.org/schemas/v4/wxl}"


def load_strings(path: str) -> dict[str, str]:
    root = ET.parse(path).getroot()
    result: dict[str, str] = {}

    for node in root.iter():
        if not node.tag.endswith("String"):
            continue

        key = node.get("Id")
        if not key:
            continue

        # WiX v6 用 Value 属性；老版本用元素内容，两者都认。
        value = node.get("Value")
        if value is None:
            value = node.text or ""

        result[key] = value

    return result


def escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("\r\n", "&#x0D;&#x0A;")
        .replace("\n", "&#x0D;&#x0A;")
    )


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2

    template, wxl, output = sys.argv[1], sys.argv[2], sys.argv[3]
    strings = load_strings(wxl)
    if not strings:
        print(f"语言文件里没有找到任何字符串：{wxl}")
        return 1

    text = io.open(template, encoding="utf-8").read()
    missing: list[str] = []

    def replace(match: "re.Match[str]") -> str:
        attribute, key = match.group(1), match.group(2)
        if key not in strings:
            missing.append(key)
            return match.group(0)

        return f'{attribute}="{escape(strings[key])}"'

    # Text="[!Id]" / Title="[!Id]" / Description="[!Id]"
    text = re.sub(r'\b(Text|Title|Description)="\[!(\w+)\]"', replace, text)

    if missing:
        print("语言文件缺少这些字符串：" + ", ".join(sorted(set(missing))))
        return 1

    # 检查有没有漏掉的占位符。
    # 注释里也会出现 [!StringId] 这样的说明文字，先把注释去掉再查。
    without_comments = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
    leftover = re.findall(r"\[!(\w+)\]", without_comments)
    if leftover:
        print("还有没替换掉的占位符：" + ", ".join(sorted(set(leftover))))
        return 1

    io.open(output, "w", encoding="utf-8", newline="").write(text)
    print(f"已生成 {output}（{len(strings)} 条文案）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
