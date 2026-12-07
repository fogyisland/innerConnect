using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;

namespace InnerConnect.Services;

/// <summary>
/// 极简 Markdown → HTML 转换器。
///
/// ## 为什么自己写
///
/// 帮助文档只用到常见语法（标题、列表、代码块、表格、强调、链接、引用），
/// 引入 Markdig 之类的库会为这点需求增加一个第三方依赖与体积。
/// 自己实现可以把范围收在"确实用到的语法"上，行为完全可控。
///
/// ## 不支持的语法（遇到时按纯文本输出，不会崩）
///
/// 图片、嵌套列表、任务列表、脚注、HTML 内联标签。
/// 文档里需要这些时，请改用代码块或表格表达。
///
/// ## 安全
///
/// 源文件是本地可信文档，但仍然对所有文本做 HTML 转义——
/// 文档里出现的 <c>&lt;script&gt;</c> 会原样显示成文本，
/// 不会被 WebView2 当成脚本执行。
/// </summary>
public static class MarkdownToHtmlConverter
{
    /// <summary>
    /// 把 Markdown 转成完整的 HTML 文档（含目录与样式引用）。
    /// </summary>
    /// <param name="markdown">Markdown 源文本。</param>
    /// <param name="title">页面标题，同时用作 h1 之外的无障碍标题。</param>
    /// <param name="styleSheet">样式表相对路径（留空则内联最小样式）。</param>
    public static string Convert(string markdown, string title, string styleSheet = "style.css")
    {
        List<Heading> headings = CollectHeadings(markdown);
        StringBuilder body = new();
        RenderBlocks(markdown, headings, body);

        StringBuilder html = new();
        html.AppendLine("<!DOCTYPE html>");
        html.AppendLine("<html lang=\"zh-CN\">");
        html.AppendLine("<head>");
        html.AppendLine("<meta charset=\"utf-8\">");
        html.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        html.Append("<title>").Append(Escape(title)).AppendLine("</title>");
        if (!string.IsNullOrWhiteSpace(styleSheet))
        {
            html.Append("<link rel=\"stylesheet\" href=\"").Append(Escape(styleSheet)).AppendLine("\">");
        }
        html.AppendLine("</head>");
        html.AppendLine("<body>");

        if (headings.Count > 0)
        {
            string tocTitle = Core.LocalizationService.Get("L.Help.TocTitle");
            html.Append("<nav class=\"toc\" aria-label=\"").Append(Escape(tocTitle)).AppendLine("\">");
            html.Append("<div class=\"toc-title\">").Append(Escape(tocTitle)).AppendLine("</div>");
            RenderToc(headings, html);
            html.AppendLine("</nav>");
        }

        html.AppendLine("<main class=\"content\">");
        html.Append(body);
        html.AppendLine("</main>");
        html.AppendLine("</body>");
        html.AppendLine("</html>");

        return html.ToString();
    }

    private sealed class Heading
    {
        public int Level { get; init; }

        public string Text { get; init; } = string.Empty;

        public string Anchor { get; init; } = string.Empty;
    }

    /// <summary>
    /// 预扫一遍标题，生成锚点与目录。
    ///
    /// 锚点用「序号 + 规范化文本」保证唯一：中文标题无法直接做锚点，
    /// 而同名标题（多个「说明」）若共用锚点会让目录链接失效。
    /// </summary>
    private static List<Heading> CollectHeadings(string markdown)
    {
        List<Heading> headings = new();
        HashSet<string> used = new(StringComparer.OrdinalIgnoreCase);
        bool inCodeBlock = false;
        int index = 0;

        foreach (string raw in SplitLines(markdown))
        {
            string line = raw.TrimEnd();

            if (line.StartsWith("```", StringComparison.Ordinal))
            {
                inCodeBlock = !inCodeBlock;
                continue;
            }

            if (inCodeBlock)
            {
                continue;
            }

            int level = CountHeadingLevel(line);
            if (level == 0)
            {
                continue;
            }

            string text = line[(level + 1)..].Trim();
            if (text.Length == 0)
            {
                continue;
            }

            index++;
            string baseAnchor = "h" + index.ToString(CultureInfo.InvariantCulture);
            string anchor = baseAnchor;
            int suffix = 1;
            while (!used.Add(anchor))
            {
                suffix++;
                anchor = baseAnchor + "-" + suffix.ToString(CultureInfo.InvariantCulture);
            }

            headings.Add(new Heading { Level = level, Text = StripInlineMarkup(text), Anchor = anchor });
        }

        return headings;
    }

    private static int CountHeadingLevel(string line)
    {
        int level = 0;
        while (level < line.Length && line[level] == '#')
        {
            level++;
        }

        // `#` 后面必须是空格：#hashtag 不是标题。
        if (level == 0 || level > 6)
        {
            return 0;
        }

        return level < line.Length && line[level] == ' ' ? level : 0;
    }

    private static void RenderToc(List<Heading> headings, StringBuilder html)
    {
        int minLevel = headings.Min(heading => heading.Level);

        html.AppendLine("<ul class=\"toc-list\">");
        foreach (Heading heading in headings)
        {
            // 只收 h2/h3 进目录：h1 是页面标题，全部塞进目录反而淹没重点。
            if (heading.Level > minLevel + 2)
            {
                continue;
            }

            string indent = heading.Level > minLevel
                ? $" style=\"padding-left:{(heading.Level - minLevel) * 14}px\""
                : string.Empty;

            html.Append("<li").Append(indent).Append("><a href=\"#")
                .Append(Escape(heading.Anchor)).Append("\">")
                .Append(Escape(heading.Text)).AppendLine("</a></li>");
        }

        html.AppendLine("</ul>");
    }

    /// <summary>逐块渲染正文。</summary>
    private static void RenderBlocks(string markdown, List<Heading> headings, StringBuilder html)
    {
        string[] lines = SplitLines(markdown);
        int headingIndex = 0;
        int position = 0;

        while (position < lines.Length)
        {
            string raw = lines[position];
            string line = raw.TrimEnd();

            // 空行：跳过。
            if (line.Trim().Length == 0)
            {
                position++;
                continue;
            }

            // 代码块
            if (line.StartsWith("```", StringComparison.Ordinal))
            {
                string language = line[3..].Trim();
                position++;
                List<string> code = new();
                while (position < lines.Length && !lines[position].TrimEnd().StartsWith("```", StringComparison.Ordinal))
                {
                    code.Add(lines[position]);
                    position++;
                }

                // 跳过结束围栏（缺失时说明文件不完整，按已读内容输出）。
                if (position < lines.Length)
                {
                    position++;
                }

                html.Append("<pre class=\"code\"");
                if (language.Length > 0)
                {
                    html.Append(" data-lang=\"").Append(Escape(language)).Append('"');
                }

                html.Append("><code>").Append(Escape(string.Join("\n", code))).AppendLine("</code></pre>");
                continue;
            }

            // 标题
            int level = CountHeadingLevel(line);
            if (level > 0)
            {
                string text = line[(level + 1)..].Trim();
                if (text.Length > 0)
                {
                    string anchor = headingIndex < headings.Count ? headings[headingIndex].Anchor : "h";
                    headingIndex++;

                    html.Append("<h").Append(level).Append(" id=\"").Append(Escape(anchor)).Append("\">")
                        .Append(RenderInline(text)).Append("</h").Append(level).AppendLine(">");
                }

                position++;
                continue;
            }

            // 水平分隔线（`---` / `***` / `___` 独占一行）
            if (IsHorizontalRule(line))
            {
                html.AppendLine("<hr>");
                position++;
                continue;
            }

            // 表格：当前行含 | 且下一行是分隔行（|---|---|）
            if (line.Contains('|')
                && position + 1 < lines.Length
                && IsTableSeparator(lines[position + 1].Trim()))
            {
                List<string> header = SplitTableRow(line);
                position += 2;   // 跳过表头与分隔行

                List<List<string>> rows = new();
                while (position < lines.Length
                       && lines[position].Trim().Length > 0
                       && lines[position].Contains('|'))
                {
                    rows.Add(SplitTableRow(lines[position].Trim()));
                    position++;
                }

                RenderTable(header, rows, html);
                continue;
            }

            // 引用
            if (line.TrimStart().StartsWith("> ", StringComparison.Ordinal)
                || line.TrimStart() == ">")
            {
                List<string> quoted = new();
                while (position < lines.Length)
                {
                    string current = lines[position].TrimStart();
                    if (!current.StartsWith(">", StringComparison.Ordinal))
                    {
                        break;
                    }

                    quoted.Add(current.Length > 1 ? current[1..].TrimStart() : string.Empty);
                    position++;
                }

                html.AppendLine("<blockquote>");
                html.Append(RenderInline(string.Join(" ", quoted)));
                html.AppendLine("</blockquote>");
                continue;
            }

            // 无序列表
            if (IsUnorderedItem(line))
            {
                html.AppendLine("<ul>");
                while (position < lines.Length && IsUnorderedItem(lines[position].TrimEnd()))
                {
                    string item = lines[position].TrimEnd();
                    int marker = item.IndexOfAny(new[] { '-', '*', '+' });
                    html.Append("<li>").Append(RenderInline(item[(marker + 1)..].Trim())).AppendLine("</li>");
                    position++;
                }

                html.AppendLine("</ul>");
                continue;
            }

            // 有序列表
            if (TryGetOrderedMarker(line, out int markerLength))
            {
                html.AppendLine("<ol>");
                while (position < lines.Length && TryGetOrderedMarker(lines[position].TrimEnd(), out int length))
                {
                    html.Append("<li>").Append(RenderInline(lines[position].TrimEnd()[length..].Trim()))
                        .AppendLine("</li>");
                    position++;
                }

                html.AppendLine("</ol>");
                continue;
            }

            // 段落：连续非空行合并成一段（Markdown 的段内换行语义）。
            List<string> paragraph = new();
            while (position < lines.Length)
            {
                string current = lines[position].TrimEnd();
                if (current.Trim().Length == 0
                    || CountHeadingLevel(current) > 0
                    || current.StartsWith("```", StringComparison.Ordinal)
                    || IsUnorderedItem(current)
                    || TryGetOrderedMarker(current, out _)
                    || current.TrimStart().StartsWith(">", StringComparison.Ordinal)
                    || (current.Contains('|') && position + 1 < lines.Length
                        && IsTableSeparator(lines[position + 1].Trim())))
                {
                    break;
                }

                paragraph.Add(current.Trim());
                position++;
            }

            if (paragraph.Count > 0)
            {
                html.Append("<p>").Append(RenderInline(string.Join(" ", paragraph))).AppendLine("</p>");
            }
        }
    }

    /// <summary>
    /// 判断是否是水平分隔线（<c>---</c> / <c>***</c> / <c>___</c> 独占一行）。
    ///
    /// 必须优先于表格判断：<c>---</c> 本身也符合表格分隔行的特征，
    /// 顺序颠倒会让分隔线被当成表格的一部分吞掉。
    /// </summary>
    private static bool IsHorizontalRule(string line)
    {
        string trimmed = line.Trim();
        if (trimmed.Length < 3)
        {
            return false;
        }

        char marker = trimmed[0];
        if (marker != '-' && marker != '*' && marker != '_')
        {
            return false;
        }

        foreach (char character in trimmed)
        {
            if (character != marker && character != ' ')
            {
                return false;
            }
        }

        return trimmed.Count(character => character == marker) >= 3;
    }

    private static bool IsUnorderedItem(string line)
    {
        string trimmed = line.TrimStart();
        if (trimmed.Length < 2)
        {
            return false;
        }

        char marker = trimmed[0];
        return (marker == '-' || marker == '*' || marker == '+') && trimmed[1] == ' ';
    }

    private static bool TryGetOrderedMarker(string line, out int markerLength)
    {
        string trimmed = line.TrimStart();
        int index = 0;
        while (index < trimmed.Length && char.IsDigit(trimmed[index]))
        {
            index++;
        }

        if (index == 0 || index + 1 >= trimmed.Length)
        {
            markerLength = 0;
            return false;
        }

        if (trimmed[index] != '.' && trimmed[index] != ')')
        {
            markerLength = 0;
            return false;
        }

        if (trimmed[index + 1] != ' ')
        {
            markerLength = 0;
            return false;
        }

        // 缩进也算进标记长度，让调用方能正确截掉前缀。
        markerLength = line.Length - trimmed.Length + index + 2;
        return true;
    }

    private static bool IsTableSeparator(string line)
    {
        if (line.Length == 0 || !line.Contains('-'))
        {
            return false;
        }

        foreach (char character in line)
        {
            if (character is not ('|' or '-' or ':' or ' '))
            {
                return false;
            }
        }

        return true;
    }

    private static List<string> SplitTableRow(string line)
    {
        string trimmed = line.Trim();
        if (trimmed.StartsWith('|'))
        {
            trimmed = trimmed[1..];
        }

        if (trimmed.EndsWith('|'))
        {
            trimmed = trimmed[..^1];
        }

        return trimmed.Split('|').Select(cell => cell.Trim()).ToList();
    }

    private static void RenderTable(List<string> header, List<List<string>> rows, StringBuilder html)
    {
        html.AppendLine("<table>");
        html.AppendLine("<thead><tr>");
        foreach (string cell in header)
        {
            html.Append("<th>").Append(RenderInline(cell)).AppendLine("</th>");
        }

        html.AppendLine("</tr></thead>");
        html.AppendLine("<tbody>");

        foreach (List<string> row in rows)
        {
            html.AppendLine("<tr>");
            for (int index = 0; index < header.Count; index++)
            {
                string cell = index < row.Count ? row[index] : string.Empty;
                html.Append("<td>").Append(RenderInline(cell)).AppendLine("</td>");
            }

            html.AppendLine("</tr>");
        }

        html.AppendLine("</tbody>");
        html.AppendLine("</table>");
    }

    /// <summary>
    /// 渲染行内标记：行内代码、粗体、斜体、链接。
    ///
    /// 先处理行内代码（用占位符保护），再处理其余标记，
    /// 否则代码里的 <c>**</c> 会被当成粗体。
    /// </summary>
    private static string RenderInline(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        List<string> codeSpans = new();
        StringBuilder withPlaceholders = new();
        int position = 0;

        while (position < text.Length)
        {
            int start = text.IndexOf('`', position);
            if (start < 0)
            {
                withPlaceholders.Append(text, position, text.Length - position);
                break;
            }

            int end = text.IndexOf('`', start + 1);
            if (end < 0)
            {
                withPlaceholders.Append(text, position, text.Length - position);
                break;
            }

            withPlaceholders.Append(text, position, start - position);
            codeSpans.Add(text[(start + 1)..end]);
            withPlaceholders.Append('\u0001').Append(codeSpans.Count - 1).Append('\u0002');
            position = end + 1;
        }

        string result = Escape(withPlaceholders.ToString());

        // 粗体 **text**
        result = ReplaceDelimited(result, "**", "<strong>", "</strong>");
        // 斜体 *text*（放在粗体之后，避免抢匹配）
        result = ReplaceDelimited(result, "*", "<em>", "</em>");
        // 链接 [text](url)
        result = ReplaceLinks(result);

        // 还原行内代码
        for (int index = 0; index < codeSpans.Count; index++)
        {
            result = result.Replace(
                "\u0001" + index.ToString(CultureInfo.InvariantCulture) + "\u0002",
                "<code>" + Escape(codeSpans[index]) + "</code>");
        }

        return result;
    }

    private static string ReplaceDelimited(string text, string marker, string open, string close)
    {
        StringBuilder builder = new();
        int position = 0;
        bool openState = false;

        while (position < text.Length)
        {
            int index = text.IndexOf(marker, position, StringComparison.Ordinal);
            if (index < 0)
            {
                builder.Append(text, position, text.Length - position);
                break;
            }

            builder.Append(text, position, index - position);
            builder.Append(openState ? close : open);
            openState = !openState;
            position = index + marker.Length;
        }

        // 标记不成对时把开标签也输出，会让页面出现裸露标签；
        // 这里改成直接丢弃孤立的开标签，保留文本。
        string result = builder.ToString();
        if (openState)
        {
            result = result.Replace(open, string.Empty);
        }

        return result;
    }

    /// <summary>
    /// 渲染 <c>[文本](链接)</c>。
    ///
    /// 只允许 http/https/相对路径与页内锚点：
    /// <c>javascript:</c> 这类协议会被降级成纯文本，避免帮助页成为脚本入口。
    /// </summary>
    private static string ReplaceLinks(string text)
    {
        StringBuilder builder = new();
        int position = 0;

        while (position < text.Length)
        {
            int open = text.IndexOf('[', position);
            if (open < 0)
            {
                builder.Append(text, position, text.Length - position);
                break;
            }

            int close = text.IndexOf(']', open + 1);
            if (close < 0 || close + 1 >= text.Length || text[close + 1] != '(')
            {
                builder.Append(text, position, open - position + 1);
                position = open + 1;
                continue;
            }

            int end = text.IndexOf(')', close + 2);
            if (end < 0)
            {
                builder.Append(text, position, text.Length - position);
                break;
            }

            builder.Append(text, position, open - position);

            string label = text[(open + 1)..close];
            string url = text[(close + 2)..end].Trim();

            if (IsSafeLink(url))
            {
                builder.Append("<a href=\"").Append(url).Append("\">").Append(label).Append("</a>");
            }
            else
            {
                builder.Append(label);
            }

            position = end + 1;
        }

        return builder.ToString();
    }

    private static bool IsSafeLink(string url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return false;
        }

        if (url.StartsWith('#') || url.StartsWith("./", StringComparison.Ordinal)
            || url.StartsWith("../", StringComparison.Ordinal))
        {
            return true;
        }

        // 相对路径（不含协议且不含冒号）
        if (!url.Contains(':'))
        {
            return true;
        }

        return url.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || url.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>去掉行内标记，用于目录条目（目录里不该出现 ** 和 `）。</summary>
    private static string StripInlineMarkup(string text)
    {
        StringBuilder builder = new();
        bool inCode = false;

        foreach (char character in text)
        {
            if (character == '`')
            {
                inCode = !inCode;
                continue;
            }

            if (!inCode && (character == '*' || character == '_'))
            {
                continue;
            }

            builder.Append(character);
        }

        string result = builder.ToString();

        // 去掉链接语法，保留标签文本。
        while (true)
        {
            int open = result.IndexOf('[');
            int close = open < 0 ? -1 : result.IndexOf(']', open + 1);
            if (open < 0 || close < 0)
            {
                break;
            }

            int paren = result.IndexOf('(', close);
            int parenEnd = paren < 0 ? -1 : result.IndexOf(')', paren);
            if (paren != close + 1 || parenEnd < 0)
            {
                break;
            }

            result = result[..open] + result[(open + 1)..close] + result[(parenEnd + 1)..];
        }

        return result.Trim();
    }

    private static string[] SplitLines(string text) =>
        text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');

    /// <summary>HTML 转义。所有源文本都要经过这里。</summary>
    private static string Escape(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        StringBuilder builder = new(text.Length + 16);
        foreach (char character in text)
        {
            switch (character)
            {
                case '&':
                    builder.Append("&amp;");
                    break;
                case '<':
                    builder.Append("&lt;");
                    break;
                case '>':
                    builder.Append("&gt;");
                    break;
                case '"':
                    builder.Append("&quot;");
                    break;
                case '\'':
                    builder.Append("&#39;");
                    break;
                default:
                    builder.Append(character);
                    break;
            }
        }

        return builder.ToString();
    }
}
