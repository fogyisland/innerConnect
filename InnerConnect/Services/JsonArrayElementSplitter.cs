using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace InnerConnect.Services;

/// <summary>
/// 从 JSON 流里定位到指定属性名后的数组，并逐个产出数组元素的原始字节。
///
/// ## 为什么需要它
///
/// NVD 按年 feed 解压后可达 **600 MB**（2026 年实测 591 MB，压缩包 50 MB）。
/// 直接 `JsonDocument.ParseAsync(stream)` 会把整份 JSON 载入内存，
/// DOM 展开后占用 2~4 GB——在扫描期间足以让机器卡死。
///
/// 本类只保留"当前这一个元素"的字节，内存占用与文件总大小无关。
///
/// ## 状态机要点
///
/// 必须正确处理三类陷阱，否则元素边界会切错：
/// 1. 字符串里的括号：`"text { not an object }"` 不该改变嵌套深度；
/// 2. 转义引号：`"he said \"hi\""` 不能被当成字符串结束；
/// 3. 数组里的嵌套结构：元素内部可以有任意深度的 `{}` / `[]`。
/// </summary>
internal sealed class JsonArrayElementSplitter : IDisposable
{
    /// <summary>单个数组元素的大小上限。CVE 条目实测最大约几百 KB。</summary>
    private const int MaxElementBytes = 16 * 1024 * 1024;

    private readonly Stream _stream;
    private readonly string _propertyName;
    private readonly byte[] _readBuffer = new byte[1 << 16];

    private int _readPos;
    private int _readLen;
    private bool _endOfStream;
    private bool _arrayFound;
    private bool _arrayFinished;
    private long _totalRead;

    /// <summary>累计读取的解压字节数（用于 GZip 炸弹检测）。</summary>
    public long TotalBytesRead => _totalRead;

    public JsonArrayElementSplitter(Stream stream, string propertyName)
    {
        _stream = stream;
        _propertyName = propertyName;
    }

    public bool TryReadNext(out ReadOnlyMemory<byte> element)
    {
        element = default;

        if (_arrayFinished)
        {
            return false;
        }

        if (!_arrayFound && !LocateArrayStart())
        {
            _arrayFinished = true;
            return false;
        }

        return ReadElement(out element);
    }

    /// <summary>
    /// 扫描到值为目标属性名的**键**，然后跳到它后面的 `[`。
    ///
    /// 实现思路：在字符串之外遇到引号时收集整个字符串内容，结束时与目标名比较。
    /// 比"逐字节匹配 needle"更不容易错——后者在字符串内部也要维护匹配进度，
    /// 一旦中途失配就要回退，状态机复杂度陡增。
    /// </summary>
    private bool LocateArrayStart()
    {
        StringBuilder token = new();
        bool inString = false;
        bool escaped = false;

        while (true)
        {
            int next = PeekByte();
            if (next < 0)
            {
                return false;
            }

            Advance();

            if (inString)
            {
                if (escaped)
                {
                    token.Append((char)next);
                    escaped = false;
                    continue;
                }

                if (next == '\\')
                {
                    escaped = true;
                    continue;
                }

                if (next == '"')
                {
                    // 字符串结束：与目标属性名比较（键名不含转义，可直接比）。
                    if (token.ToString() == _propertyName)
                    {
                        return SkipToArrayStart();
                    }

                    token.Clear();
                    inString = false;
                    continue;
                }

                token.Append((char)next);
                continue;
            }

            if (next == '"')
            {
                inString = true;
                token.Clear();
            }
        }
    }

    /// <summary>属性名已定位：跳过空白与冒号，返回是否遇到数组起始 `[`。</summary>
    private bool SkipToArrayStart()
    {
        while (true)
        {
            int next = PeekByte();
            if (next < 0)
            {
                return false;
            }

            Advance();

            if (next == '[')
            {
                _arrayFound = true;
                return true;
            }

            if (next == ',')
            {
                // 属性值不是数组（例如是字符串或数字），放弃。
                return false;
            }
        }
    }

    /// <summary>
    /// 读出数组里的下一个元素。
    ///
    /// 元素可以是对象 `{...}`、数组 `[...]`、字符串或数字。
    /// 遇到 `]` 表示数组结束；遇到 `,` 表示元素分隔。
    /// </summary>
    private bool ReadElement(out ReadOnlyMemory<byte> element)
    {
        element = default;
        MemoryStream buffer = new();

        int depth = 0;
        bool inString = false;
        bool escaped = false;
        bool started = false;

        while (true)
        {
            int next = PeekByte();
            if (next < 0)
            {
                // 流在元素中途结束：文件被截断。丢弃残缺元素，避免入库半个对象。
                buffer.Dispose();
                return false;
            }

            Advance();

            char current = (char)next;

            if (inString)
            {
                buffer.WriteByte((byte)next);

                if (escaped)
                {
                    escaped = false;
                    continue;
                }

                if (current == '\\')
                {
                    escaped = true;
                    continue;
                }

                if (current == '"')
                {
                    inString = false;

                    // 顶层字符串元素：字符串结束即元素结束。
                    if (depth == 0)
                    {
                        element = buffer.ToArray();
                        buffer.Dispose();
                        return true;
                    }
                }

                continue;
            }

            switch (current)
            {
                case '"':
                    inString = true;
                    buffer.WriteByte((byte)next);
                    continue;

                case '{':
                case '[':
                    depth++;
                    started = true;
                    buffer.WriteByte((byte)next);
                    continue;

                case '}':
                case ']':
                    depth--;
                    buffer.WriteByte((byte)next);

                    if (depth < 0)
                    {
                        // 遇到数组自身的 ']'，说明数组已结束。
                        _arrayFinished = true;
                        buffer.Dispose();
                        return false;
                    }

                    if (depth == 0 && started)
                    {
                        element = buffer.ToArray();
                        buffer.Dispose();
                        return true;
                    }

                    continue;

                case ',':
                    if (depth == 0)
                    {
                        // 元素分隔符：上一个元素已经交出去了。
                        continue;
                    }

                    buffer.WriteByte((byte)next);
                    continue;

                default:
                    if (char.IsWhiteSpace(current) && depth == 0 && !started)
                    {
                        // 元素之间的空白，跳过。
                        continue;
                    }

                    buffer.WriteByte((byte)next);
                    started = true;
                    continue;
            }
        }
    }

    private int PeekByte()
    {
        if (_readPos >= _readLen)
        {
            if (_endOfStream)
            {
                return -1;
            }

            _readLen = _stream.Read(_readBuffer, 0, _readBuffer.Length);
            _readPos = 0;

            if (_readLen <= 0)
            {
                _endOfStream = true;
                return -1;
            }

            _totalRead += _readLen;
        }

        return _readBuffer[_readPos];
    }

    private void Advance()
    {
        _readPos++;
    }

    public void Dispose()
    {
        // 不拥有底层流的所有权，由调用方负责释放。
    }
}
