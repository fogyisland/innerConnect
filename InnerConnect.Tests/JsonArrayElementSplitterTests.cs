using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 流式 JSON 数组元素分割器。
///
/// NVD 单年 feed 解压后约 600 MB，必须流式处理才不会把内存撑爆。
/// 边界切错不会抛异常——表现是「条目被截断成半个对象」或「整年数据被跳过」，
/// 因此这里用各种刁钻输入把状态机钉住。
/// </summary>
public sealed class JsonArrayElementSplitterTests
{
    private static List<string> SplitAll(string json)
    {
        List<string> elements = new();
        using MemoryStream stream = new(Encoding.UTF8.GetBytes(json));
        using JsonArrayElementSplitter splitter = new(stream, "vulnerabilities");

        while (splitter.TryReadNext(out ReadOnlyMemory<byte> element))
        {
            elements.Add(Encoding.UTF8.GetString(element.Span));
        }

        return elements;
    }

    [Fact]
    public void 基本场景_切出每个数组元素()
    {
        List<string> elements = SplitAll("""
            {"vulnerabilities":[{"id":1},{"id":2},{"id":3}]}
            """);

        Assert.Equal(3, elements.Count);
        Assert.Equal("""{"id":1}""", elements[0]);
        Assert.Equal("""{"id":2}""", elements[1]);
        Assert.Equal("""{"id":3}""", elements[2]);
    }

    [Fact]
    public void 空数组_不产出任何元素()
    {
        Assert.Empty(SplitAll("""{"vulnerabilities":[]}"""));
    }

    [Fact]
    public void 字符串里的括号不改变嵌套深度()
    {
        // 这是最容易切错的地方：字符串里的 } 不能被当成对象结束。
        List<string> elements = SplitAll("""
            {"vulnerabilities":[{"text":"a } b { c"},{"text":"}]"}]}
            """);

        Assert.Equal(2, elements.Count);
        Assert.Equal("""{"text":"a } b { c"}""", elements[0]);
        Assert.Equal("""{"text":"}]"}""", elements[1]);
    }

    [Fact]
    public void 转义引号不结束字符串()
    {
        List<string> elements = SplitAll("""
            {"vulnerabilities":[{"text":"he said \"hi\" }"},{"text":"ok"}]}
            """);

        Assert.Equal(2, elements.Count);
        Assert.Contains("he said", elements[0]);
        // 第一个元素必须完整包含转义引号后的内容。
        Assert.EndsWith("}", elements[0]);
    }

    [Fact]
    public void 转义反斜杠后引号正常结束字符串()
    {
        // \" 是转义引号；\\ 后面跟的 " 是真正的字符串结束。
        List<string> elements = SplitAll("""
            {"vulnerabilities":[{"path":"C:\\dir"},{"id":2}]}
            """);

        Assert.Equal(2, elements.Count);
        Assert.Equal("""{"path":"C:\\dir"}""", elements[0]);
    }

    [Fact]
    public void 元素内部可以有任意深度的嵌套()
    {
        List<string> elements = SplitAll("""
            {"vulnerabilities":[{"a":{"b":[1,2,{"c":3}]}},{"id":2}]}
            """);

        Assert.Equal(2, elements.Count);
        Assert.Equal("""{"a":{"b":[1,2,{"c":3}]}}""", elements[0]);
    }

    [Fact]
    public void 元素之间有空白与换行()
    {
        List<string> elements = SplitAll("""
            {
              "vulnerabilities": [
                { "id": 1 } ,
                { "id": 2 }
              ]
            }
            """);

        Assert.Equal(2, elements.Count);
        Assert.Contains("\"id\": 1", elements[0]);
        Assert.Contains("\"id\": 2", elements[1]);
    }

    [Fact]
    public void 属性名出现在字符串值里不会被误匹配()
    {
        // 描述里含 "vulnerabilities" 字样时，不能把它当成目标属性。
        List<string> elements = SplitAll("""
            {"note":"the word vulnerabilities appears here","vulnerabilities":[{"id":1}]}
            """);

        Assert.Single(elements);
        Assert.Equal("""{"id":1}""", elements[0]);
    }

    [Fact]
    public void 属性名之前有其它属性也能定位()
    {
        List<string> elements = SplitAll("""
            {"resultsPerPage":2000,"startIndex":0,"vulnerabilities":[{"id":1},{"id":2}]}
            """);

        Assert.Equal(2, elements.Count);
    }

    [Fact]
    public void 找不到目标属性时不产出元素()
    {
        Assert.Empty(SplitAll("""{"other":[{"id":1}]}"""));
    }

    [Fact]
    public void 属性值不是数组时放弃()
    {
        Assert.Empty(SplitAll("""{"vulnerabilities":"not-an-array"}"""));
    }

    [Fact]
    public void 空流不抛异常()
    {
        Assert.Empty(SplitAll(string.Empty));
    }

    [Fact]
    public void 数组未闭合时不产出残缺元素()
    {
        // 文件被截断时，残缺的半个对象不能入库。
        List<string> elements = SplitAll("""{"vulnerabilities":[{"id":1},{"id":2""");

        Assert.Single(elements);
        Assert.Equal("""{"id":1}""", elements[0]);
    }

    [Fact]
    public void 字符串元素也能正确切分()
    {
        List<string> elements = SplitAll("""{"vulnerabilities":["a","b"]}""");

        Assert.Equal(2, elements.Count);
        Assert.Equal("\"a\"", elements[0]);
        Assert.Equal("\"b\"", elements[1]);
    }

    [Fact]
    public void 切出的元素能被JsonDocument解析()
    {
        // 分割器产出的是原始字节，下游必须能直接解析。
        List<string> elements = SplitAll("""
            {"vulnerabilities":[{"cve":{"id":"CVE-2024-1"}},{"cve":{"id":"CVE-2024-2"}}]}
            """);

        Assert.Equal(2, elements.Count);

        foreach (string element in elements)
        {
            using JsonDocument document = JsonDocument.Parse(element);
            Assert.Equal(JsonValueKind.Object, document.RootElement.ValueKind);
            Assert.True(document.RootElement.TryGetProperty("cve", out _));
        }
    }

    [Fact]
    public void 累计读取字节数正确反映进度()
    {
        string json = """{"vulnerabilities":[{"id":1}]}""";
        using MemoryStream stream = new(Encoding.UTF8.GetBytes(json));
        using JsonArrayElementSplitter splitter = new(stream, "vulnerabilities");

        splitter.TryReadNext(out _);

        // 读完整份流后应接近文件长度（可能多读一个缓冲区）。
        Assert.True(splitter.TotalBytesRead >= json.Length);
    }

    [Fact]
    public void 大缓冲区下切分结果与默认一致()
    {
        // 缓冲区边界落在元素中间时最容易出错：构造一个足够长的输入，
        // 强制元素跨块。
        string longText = new('x', 200_000);
        string json = $$"""
            {"vulnerabilities":[{"text":"{{longText}}"},{"text":"{{longText}}"}]}
            """;

        List<string> elements = SplitAll(json);

        Assert.Equal(2, elements.Count);
        Assert.All(elements, e => Assert.Contains(longText, e));
    }

    [Fact]
    public void 重复调用TryReadNext在结束后返回false()
    {
        using MemoryStream stream = new(Encoding.UTF8.GetBytes("""{"vulnerabilities":[{"id":1}]}"""));
        using JsonArrayElementSplitter splitter = new(stream, "vulnerabilities");

        Assert.True(splitter.TryReadNext(out _));
        Assert.False(splitter.TryReadNext(out _));
        Assert.False(splitter.TryReadNext(out _));
    }
}