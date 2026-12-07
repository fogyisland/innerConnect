using System;
using System.Linq;
using System.Text.RegularExpressions;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// Markdown → HTML 转换。
///
/// 这层写错的后果很直接：帮助页显示成乱码、目录链接失效，
/// 或者——最严重的——文档里的 <c>&lt;script&gt;</c> 被当成真脚本执行。
/// 因此重点覆盖转义与边界情况。
/// </summary>
public sealed class MarkdownToHtmlConverterTests
{
    private static string Convert(string markdown) =>
        MarkdownToHtmlConverter.Convert(markdown, "测试文档", "style.css");

    // ===== 标题与目录 =====

    [Fact]
    public void 生成完整HTML文档结构()
    {
        string html = Convert("# 标题");

        Assert.Contains("<!DOCTYPE html>", html);
        Assert.Contains("<html lang=\"zh-CN\">", html);
        Assert.Contains("<meta charset=\"utf-8\">", html);
        Assert.Contains("<title>测试文档</title>", html);
        Assert.Contains("<link rel=\"stylesheet\" href=\"style.css\">", html);
        Assert.Contains("</html>", html);
    }

    [Theory]
    [InlineData("# 一级", "<h1", "一级")]
    [InlineData("## 二级", "<h2", "二级")]
    [InlineData("### 三级", "<h3", "三级")]
    [InlineData("#### 四级", "<h4", "四级")]
    public void 标题按级别生成(string markdown, string tag, string text)
    {
        string html = Convert(markdown);

        Assert.Contains(tag, html);
        Assert.Contains(text, html);
    }

    [Fact]
    public void 标题带锚点且目录链接指向它()
    {
        string html = Convert("# 页面标题\n\n## 第一节\n\n## 第二节");

        Assert.Contains("id=\"h2\"", html);
        Assert.Contains("href=\"#h2\"", html);
        Assert.Contains("第一节", html);
        Assert.Contains("href=\"#h3\"", html);
        Assert.Contains("第二节", html);
    }

    [Fact]
    public void 同名标题的锚点不重复()
    {
        // 多个「说明」共用锚点会让目录链接跳错位置。
        string html = Convert("# 标题\n\n## 说明\n\n## 说明\n\n## 说明");

        Assert.Contains("id=\"h2\"", html);
        Assert.Contains("id=\"h3\"", html);
        Assert.Contains("id=\"h4\"", html);
    }

    [Fact]
    public void 井号后没有空格不算标题()
    {
        string html = Convert("#hashtag 不是标题");

        Assert.DoesNotContain("<h1", html);
        Assert.Contains("#hashtag", html);
    }

    [Fact]
    public void 标题里的行内标记不进目录()
    {
        string html = Convert("## 使用 **粗体** 与 `代码`");

        // 正文里保留标记。
        Assert.Contains("<strong>粗体</strong>", html);
        Assert.Contains("<code>代码</code>", html);

        // 目录里是纯文本。
        string toc = html[html.IndexOf("<nav", StringComparison.Ordinal)..html.IndexOf("</nav>", StringComparison.Ordinal)];
        Assert.DoesNotContain("<strong>", toc);
        Assert.DoesNotContain("<code>", toc);
        Assert.Contains("使用 粗体 与 代码", toc);
    }

    // ===== 段落与列表 =====

    [Fact]
    public void 连续非空行合并成一段()
    {
        string html = Convert("第一行\n第二行\n第三行");

        Assert.Contains("<p>第一行 第二行 第三行</p>", html);
    }

    [Fact]
    public void 空行分段()
    {
        string html = Convert("第一段\n\n第二段");

        Assert.Contains("<p>第一段</p>", html);
        Assert.Contains("<p>第二段</p>", html);
    }

    [Fact]
    public void 无序列表()
    {
        string html = Convert("- 第一项\n- 第二项\n- 第三项");

        Assert.Contains("<ul>", html);
        Assert.Contains("<li>第一项</li>", html);
        Assert.Contains("<li>第二项</li>", html);
        Assert.Contains("</ul>", html);
    }

    [Fact]
    public void 无序列表支持星号与加号()
    {
        string html = Convert("* 星号项\n+ 加号项");

        Assert.Contains("<li>星号项</li>", html);
        Assert.Contains("<li>加号项</li>", html);
    }

    [Fact]
    public void 有序列表()
    {
        string html = Convert("1. 第一项\n2. 第二项\n3. 第三项");

        Assert.Contains("<ol>", html);
        Assert.Contains("<li>第一项</li>", html);
        Assert.Contains("<li>第三项</li>", html);
        Assert.Contains("</ol>", html);
    }

    [Fact]
    public void 列表标记后必须跟空格()
    {
        // `-foo` 不是列表项。
        string html = Convert("-foo");

        Assert.DoesNotContain("<ul>", html);
        Assert.Contains("-foo", html);
    }

    // ===== 代码 =====

    [Fact]
    public void 代码块保留原始内容且转义()
    {
        string html = Convert("```\nvar x = a < b && c > d;\n```");

        Assert.Contains("<pre class=\"code\">", html);
        Assert.Contains("a &lt; b &amp;&amp; c &gt; d", html);
        Assert.DoesNotContain("a < b", html);
    }

    [Fact]
    public void 代码块标记语言()
    {
        string html = Convert("```powershell\ndotnet build\n```");

        Assert.Contains("data-lang=\"powershell\"", html);
    }

    [Fact]
    public void 代码块里的井号不生成标题()
    {
        string html = Convert("```\n# 这是注释不是标题\n```");

        Assert.DoesNotContain("<h1", html);
        Assert.Contains("# 这是注释不是标题", html);
    }

    [Fact]
    public void 代码块里的列表标记不生成列表()
    {
        string html = Convert("```\n- 这不是列表\n```");

        Assert.DoesNotContain("<ul>", html);
    }

    [Fact]
    public void 行内代码()
    {
        string html = Convert("使用 `dotnet build` 构建");

        Assert.Contains("<code>dotnet build</code>", html);
    }

    [Fact]
    public void 行内代码里的星号不被当成强调()
    {
        string html = Convert("命令是 `a * b`");

        Assert.Contains("<code>a * b</code>", html);
        Assert.DoesNotContain("<em>", html);
    }

    [Fact]
    public void 行内代码里的尖括号被转义()
    {
        string html = Convert("泛型如 `List<string>`");

        Assert.Contains("<code>List&lt;string&gt;</code>", html);
    }

    // ===== 强调与链接 =====

    [Fact]
    public void 粗体()
    {
        Assert.Contains("<strong>重点</strong>", Convert("这是**重点**内容"));
    }

    [Fact]
    public void 斜体()
    {
        Assert.Contains("<em>强调</em>", Convert("这是*强调*内容"));
    }

    [Fact]
    public void 链接()
    {
        string html = Convert("见 [官方文档](https://example.com/docs)");

        Assert.Contains("<a href=\"https://example.com/docs\">官方文档</a>", html);
    }

    [Fact]
    public void 页内锚点链接()
    {
        Assert.Contains("<a href=\"#h2\">章节</a>", Convert("# 标题\n\n见 [章节](#h2)"));
    }

    [Fact]
    public void 相对路径链接()
    {
        Assert.Contains("<a href=\"./other.html\">其他</a>", Convert("[其他](./other.html)"));
    }

    [Theory]
    [InlineData("javascript:alert(1)")]
    [InlineData("JavaScript:alert(1)")]
    [InlineData("data:text/html,<script>alert(1)</script>")]
    [InlineData("vbscript:msgbox")]
    [InlineData("file:///c:/windows/system32")]
    public void 危险协议链接降级成纯文本(string url)
    {
        // 帮助页不该成为脚本入口。
        string html = Convert($"[点击这里]({url})");

        Assert.DoesNotContain("<a href", html);
        Assert.Contains("点击这里", html);
    }

    // ===== 表格 =====

    [Fact]
    public void 表格生成表头与数据行()
    {
        string html = Convert("| 项目 | 说明 |\n|---|---|\n| 第一项 | 说明一 |\n| 第二项 | 说明二 |");

        Assert.Contains("<table>", html);
        Assert.Contains("<th>项目</th>", html);
        Assert.Contains("<th>说明</th>", html);
        Assert.Contains("<td>第一项</td>", html);
        Assert.Contains("<td>说明二</td>", html);
        Assert.Contains("</table>", html);
    }

    [Fact]
    public void 表格数据行缺列时补空单元格()
    {
        string html = Convert("| A | B | C |\n|---|---|---|\n| 1 | 2 |");

        Assert.Contains("<td>1</td>", html);
        Assert.Contains("<td>2</td>", html);
        Assert.Contains("<td></td>", html);
    }

    [Fact]
    public void 表格单元格里的行内标记生效()
    {
        string html = Convert("| 项目 |\n|---|\n| `代码` |");

        Assert.Contains("<td><code>代码</code></td>", html);
    }

    // ===== 水平分隔线 =====

    [Theory]
    [InlineData("---")]
    [InlineData("***")]
    [InlineData("___")]
    [InlineData("-----")]
    public void 水平分隔线生成hr(string markdown)
    {
        string html = Convert($"上方\n\n{markdown}\n\n下方");

        Assert.Contains("<hr>", html);
        // 分隔线不该以原文形式漏出来。
        Assert.DoesNotContain($"<p>{markdown}</p>", html);
    }

    [Fact]
    public void 分隔线优先于表格判断()
    {
        // `---` 本身也符合表格分隔行的特征，顺序颠倒会被当成表格吞掉。
        string html = Convert("正文\n\n---\n\n下一段");

        Assert.Contains("<hr>", html);
        Assert.DoesNotContain("<table>", html);
    }

    [Fact]
    public void 少于三个标记不算分隔线()
    {
        string html = Convert("-- 不是分隔线");

        Assert.DoesNotContain("<hr>", html);
    }

    // ===== 引用 =====

    [Fact]
    public void 引用块()
    {
        string html = Convert("> 这是注意事项");

        Assert.Contains("<blockquote>", html);
        Assert.Contains("这是注意事项", html);
        Assert.Contains("</blockquote>", html);
    }

    [Fact]
    public void 多行引用合并()
    {
        string html = Convert("> 第一行\n> 第二行");

        Assert.Contains("第一行 第二行", html);
    }

    // ===== 安全转义 =====

    [Fact]
    public void HTML标签被转义成文本()
    {
        string html = Convert("这是 <script>alert('xss')</script> 内容");

        Assert.Contains("&lt;script&gt;", html);
        Assert.DoesNotContain("<script>alert", html);
    }

    [Fact]
    public void 尖括号被转义()
    {
        string html = Convert("判断 a < b 且 c > d");

        Assert.Contains("a &lt; b", html);
        Assert.Contains("c &gt; d", html);
    }

    [Fact]
    public void 引号被转义()
    {
        string html = Convert("他说 \"你好\"");

        Assert.Contains("&quot;你好&quot;", html);
    }

    [Fact]
    public void 与符号被转义()
    {
        Assert.Contains("A &amp; B", Convert("A & B"));
    }

    [Fact]
    public void 标题里的HTML标签也被转义()
    {
        string html = Convert("# 标题 <img src=x onerror=alert(1)>");

        Assert.Contains("&lt;img", html);
        Assert.DoesNotContain("<img src=x", html);
    }

    // ===== 边界情况 =====

    [Fact]
    public void 空文档不抛异常()
    {
        string html = Convert(string.Empty);

        Assert.Contains("<!DOCTYPE html>", html);
        Assert.Contains("</html>", html);
    }

    [Fact]
    public void 只有空白的文档不抛异常()
    {
        Assert.Contains("</html>", Convert("   \n\n  \n"));
    }

    [Fact]
    public void 未闭合的代码块不抛异常()
    {
        // 文件被截断时也要能生成页面。
        string html = Convert("```\n未闭合的代码");

        Assert.Contains("<pre class=\"code\">", html);
        Assert.Contains("未闭合的代码", html);
    }

    [Fact]
    public void 不成对的粗体标记不产生裸露标签()
    {
        string html = Convert("这是 **未闭合的粗体");

        Assert.DoesNotContain("<strong>未闭合", html);
        Assert.Contains("未闭合的粗体", html);
    }

    [Fact]
    public void 不成对的行内代码标记按文本输出()
    {
        string html = Convert("这是 `未闭合的代码");

        Assert.DoesNotContain("<code>", html);
        Assert.Contains("`未闭合的代码", html);
    }

    [Fact]
    public void Windows换行符正确处理()
    {
        // CRLF 源文件要能正确分段：CRLF 不能被当成内容留在段落里。
        // （生成的 HTML 本身用 AppendLine 换行，Windows 上是 CRLF，这是正常的。）
        string html = MarkdownToHtmlConverter.Convert("# 标题\r\n\r\n正文\r\n", "测试", "style.css");

        Assert.Contains("<h1", html);
        Assert.Contains("<p>正文</p>", html);
        // 段落内容里不应残留裸 CR。
        Assert.DoesNotContain("正文\r", html);
    }

    [Fact]
    public void 标题文本被转义()
    {
        string html = Convert("# 标题 & <标签>");

        Assert.Contains("&amp;", html);
        Assert.Contains("&lt;标签&gt;", html);
    }

    [Fact]
    public void 目录只在有标题时生成()
    {
        Assert.DoesNotContain("<nav class=\"toc\"", Convert("只有正文没有标题"));
        Assert.Contains("<nav class=\"toc\"", Convert("# 有标题"));
    }

    [Fact]
    public void 深层标题不进目录()
    {
        // 只收 h2/h3：全部塞进目录会淹没重点。
        string html = Convert("# 一级\n\n## 二级\n\n### 三级\n\n#### 四级");

        string toc = html[html.IndexOf("<nav", StringComparison.Ordinal)..html.IndexOf("</nav>", StringComparison.Ordinal)];

        Assert.Contains("二级", toc);
        Assert.Contains("三级", toc);
        Assert.DoesNotContain("四级", toc);
    }

    // ===== 真实文档 =====

    [Fact]
    public void 使用说明文档能成功转换()
    {
        // 真实文档要能完整转换：标题、表格、引用都应正确呈现。
        string path = System.IO.Path.Combine(AppContext.BaseDirectory, "docs", "使用说明.md");

        if (!System.IO.File.Exists(path))
        {
            // 测试工程未复制 docs 时跳过（不影响转换器本身的验证）。
            return;
        }

        string markdown = System.IO.File.ReadAllText(path);
        string html = MarkdownToHtmlConverter.Convert(markdown, "使用说明", "style.css");

        Assert.Contains("<!DOCTYPE html>", html);
        Assert.Contains("<h1", html);
        Assert.Contains("<h2", html);
        Assert.Contains("<table>", html);
        Assert.Contains("<blockquote>", html);
        Assert.Contains("</html>", html);

        // 关键提示必须真的出现在页面里。
        Assert.Contains("不代表它真的有这个漏洞", html);
    }

    [Fact]
    public void 帮助文档里不应出现面向开发的技术词汇()
    {
        // 帮助是给使用者看的：类名、内部实现细节、专业缩写都会让人看不懂。
        // 只检查面向使用者的三份文档（及其英文版）——docs 下还有内部待实现说明，
        // 那些是写给开发者的，本来就该出现技术词汇。
        string[] userFacingDocuments =
        {
            "使用说明.md",
            "离线审计结果说明.md",
            "弱口令清单说明.md",
            "使用说明.en-US.md",
            "离线审计结果说明.en-US.md",
            "弱口令清单说明.en-US.md"
        };

        string[] forbidden =
        {
            "Runspace", "Discover", "QueryResources", "ExportRequest",
            "CPE", "CVSS", "NVD", "k-Anonymity", "HIBP", "backport",
            "DPAPI", "SQLite", "WAL", "WMI", "adminCount", "Kerberoast"
        };

        // ===== 允许清单：操作必需的外部工具与文件名 =====
        //
        // 「不要技术词汇」的本意是不要暴露**本程序的内部实现**，
        // 但离线审计必须让用户知道用什么工具、处理什么文件——
        // 这些名字不知道就完全无法开始操作。
        //
        // 判断标准：这个词是不是用户必须输入或寻找的东西？
        //   - hashcat / ntdsutil：要在命令行里敲，或要去官网下载
        //   - NTDS.dit：要去找这个文件
        // 而 SPN / LDAP / adminCount 是协议内部概念，
        // 用户知道「服务标识」「目录服务」就够了，写术语只会增加理解成本。
        string[] requiredForOperation =
        {
            "hashcat", "ntdsutil", "NTDS.dit", "potfile"
        };

        string docs = System.IO.Path.Combine(AppContext.BaseDirectory, "docs");
        int checkedCount = 0;

        foreach (string name in userFacingDocuments)
        {
            string path = System.IO.Path.Combine(docs, name);
            if (!System.IO.File.Exists(path))
            {
                // 测试工程未复制 docs 时跳过。
                continue;
            }

            checkedCount++;
            string content = System.IO.File.ReadAllText(path);

            foreach (string word in forbidden)
            {
                Assert.False(
                    ContainsForbiddenTerm(content, word, name),
                    $"{name} 里出现了技术词汇「{word}」，帮助文档应面向使用者而不是开发者");
            }

            // 允许清单里的词不能用排他方式出现——必须配一句人话解释，
            // 不能光甩一个术语就完事。
            foreach (string word in requiredForOperation)
            {
                if (!content.Contains(word, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                Assert.True(
                    HasPlainExplanation(content, word, name),
                    $"{name} 里出现了「{word}」，但附近没有一句通俗说明。"
                    + "使用者不知道这是什么，术语就成了拦路虎");
            }
        }

        // 一个都没找到说明路径不对，不能静默通过。
        if (System.IO.Directory.Exists(docs))
        {
            Assert.True(checkedCount > 0, "没有检查到任何帮助文档，路径可能不对");
        }
    }

    /// <summary>
    /// 判断术语附近有没有通俗说明。
    ///
    /// 规则：同一行或紧邻的上下各一行里，出现「叫」「就是」「可以理解成」
    /// 「用来」「指的是」「意思是」这类解释性词，才算做过说明。
    ///
    /// 范围不能放宽到上下两行以上：那样一份文档里任何一处有解释，
    /// 整篇的术语都会被判为「已说明」，等于没有检查。
    /// 只甩术语行、不做解释的，视为不合格。
    /// </summary>
    /// <summary>
    /// 判断文档里是否出现了禁用术语。
    ///
    /// 中文文档用子串匹配：中文没有词边界，术语嵌在句子里也只能靠子串找。
    ///
    /// 英文文档改用**词边界**匹配。禁用清单里是标识符与缩写
    /// （<c>Discover</c>、<c>WAL</c>…），子串匹配会把
    /// "discovers"、"firewall" 这类正常英文单词全判成违规，
    /// 逼着文档绕开常用词——那是测试写错了，不是文档写错了。
    /// 独立出现的 <c>Discover</c> / <c>WAL</c> 仍然会被抓到。
    /// </summary>
    private static bool ContainsForbiddenTerm(string content, string term, string documentName)
    {
        if (!documentName.Contains(".en-US.", StringComparison.Ordinal))
        {
            return content.Contains(term, StringComparison.OrdinalIgnoreCase);
        }

        return Regex.IsMatch(
            content,
            $@"\b{Regex.Escape(term)}\b",
            RegexOptions.IgnoreCase);
    }

    /// <param name="documentName">文件名，用来判断该用哪一套解释性词。</param>
    private static bool HasPlainExplanation(string content, string term, string documentName)
    {
        string[] lines = content.Split('\n');

        // 中英文两套解释性词：英文文档里写「就是」不算做过说明，
        // 中文文档里写 " is a " 同理。判断依据用文件名，不用内容——
        // 靠内容猜语言会在混排文档上出错。
        string[] hints = documentName.Contains(".en-US.", StringComparison.Ordinal)
            ? new[] { " is a ", " is an ", " means ", " used to ", " which is ", " stands for " }
            : new[] { "叫", "就是", "可以理解成", "用来", "指的是", "意思是" };

        for (int index = 0; index < lines.Length; index++)
        {
            if (!lines[index].Contains(term, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            int from = Math.Max(0, index - 1);
            int to = Math.Min(lines.Length - 1, index + 1);

            for (int cursor = from; cursor <= to; cursor++)
            {
                if (hints.Any(hint => lines[cursor].Contains(hint, StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }
        }

        return false;
    }
}