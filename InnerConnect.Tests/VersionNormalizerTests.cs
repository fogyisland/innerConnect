using System;
using InnerConnect.Services;
using Xunit;

namespace InnerConnect.Tests;

/// <summary>
/// 版本比较与区间判定。
///
/// 这层写错的后果最严重：把「不在范围内」判成「在范围内」会让用户去修不存在的问题，
/// 把「在范围内」判成「不在范围内」则漏掉真实风险。
/// 因此把边界情况（位数不等、带补丁号、形态不认识）逐条钉住。
/// </summary>
public sealed class VersionComparerTests
{
    // ===== 基础比较 =====

    [Theory]
    [InlineData("1.0", "1.0", 0)]
    [InlineData("1.0.0", "1.0", 0)]          // 缺失段按 0
    [InlineData("1.0", "1.0.0", 0)]
    [InlineData("1.0.1", "1.0", 1)]
    [InlineData("1.0", "1.0.1", -1)]
    [InlineData("1.9", "1.10", -1)]          // 数值比较，不是字符串
    [InlineData("10.0.0.9", "10.0.0.10", -1)]
    [InlineData("8.9p1", "8.9", 1)]          // 补丁号更高
    [InlineData("8.9", "8.9p1", -1)]
    [InlineData("8.9p1", "8.9p2", -1)]
    [InlineData("2.0", "1.9.9", 1)]
    [InlineData("0.0.1", "0.0.1", 0)]
    public void Compare_按数值逐段比较(string left, string right, int expected)
    {
        int result = VersionComparer.Compare(left, right);

        Assert.NotEqual(int.MinValue, result);
        Assert.Equal(expected, Math.Sign(result));
    }

    [Theory]
    [InlineData("", "1.0")]
    [InlineData("1.0", "")]
    [InlineData(null, "1.0")]
    [InlineData("   ", "1.0")]
    public void Compare_空版本无法比较(string? left, string right)
    {
        Assert.Equal(int.MinValue, VersionComparer.Compare(left!, right));
    }

    [Theory]
    [InlineData("1.0.0-alpha", "1.0.0")]
    [InlineData("1.0.0", "1.0.0-beta")]
    [InlineData("2.0-rc1", "2.0")]
    [InlineData("1.0-pre", "1.0")]
    [InlineData("1.0-snapshot", "1.0")]
    [InlineData("1.0-dev", "1.0")]
    public void Compare_preRelease不做优先级判断(string left, string right)
    {
        // 语义化版本的 pre-release 规则较复杂，判错会给出错误结论，
        // 因此一律返回"无法比较"，由上层当作不命中。
        Assert.Equal(int.MinValue, VersionComparer.Compare(left, right));
    }

    // ===== 区间判定 =====

    [Fact]
    public void IsInRange_两端都空表示全部版本受影响()
    {
        Assert.Equal(VersionMatchResult.Match,
            VersionComparer.IsInRange("1.0", string.Empty, string.Empty, true, false));
    }

    [Theory]
    // 闭区间下界
    [InlineData("8.0", "8.0", "9.0", true, false, VersionMatchResult.Match)]
    [InlineData("7.9", "8.0", "9.0", true, false, VersionMatchResult.NoMatch)]
    // 开区间下界
    [InlineData("8.0", "8.0", "9.0", false, false, VersionMatchResult.NoMatch)]
    [InlineData("8.1", "8.0", "9.0", false, false, VersionMatchResult.Match)]
    // 开区间上界（NVD 最常见写法：versionEndExcluding）
    [InlineData("9.0", "8.0", "9.0", true, false, VersionMatchResult.NoMatch)]
    [InlineData("8.9", "8.0", "9.0", true, false, VersionMatchResult.Match)]
    // 闭区间上界
    [InlineData("9.0", "8.0", "9.0", true, true, VersionMatchResult.Match)]
    [InlineData("9.1", "8.0", "9.0", true, true, VersionMatchResult.NoMatch)]
    // 只有下界
    [InlineData("99.0", "8.0", "", true, false, VersionMatchResult.Match)]
    [InlineData("7.0", "8.0", "", true, false, VersionMatchResult.NoMatch)]
    // 只有上界
    [InlineData("1.0", "", "9.0", true, false, VersionMatchResult.Match)]
    [InlineData("99.0", "", "9.0", true, false, VersionMatchResult.NoMatch)]
    public void IsInRange_开闭区间判定正确(
        string version, string start, string end, bool startInc, bool endInc, VersionMatchResult expected)
    {
        Assert.Equal(expected, VersionComparer.IsInRange(version, start, end, startInc, endInc));
    }

    [Fact]
    public void IsInRange_补丁号参与边界判断()
    {
        // 8.9p1 必须大于 8.9，否则「< 8.9」的区间会把它误判为命中。
        Assert.Equal(VersionMatchResult.NoMatch,
            VersionComparer.IsInRange("8.9p1", string.Empty, "8.9", true, false));

        // 反过来「< 8.9p2」应该包含 8.9p1。
        Assert.Equal(VersionMatchResult.Match,
            VersionComparer.IsInRange("8.9p1", string.Empty, "8.9p2", true, false));
    }

    [Fact]
    public void IsInRange_无版本时无法判断()
    {
        Assert.Equal(VersionMatchResult.Inconclusive,
            VersionComparer.IsInRange(string.Empty, "8.0", "9.0", true, false));

        Assert.Equal(VersionMatchResult.Inconclusive,
            VersionComparer.IsInRange("   ", "8.0", "9.0", true, false));
    }

    [Fact]
    public void IsInRange_版本形态不认识时不命中()
    {
        // 拿不准就当作不命中：误报会让用户去修不存在的问题。
        Assert.Equal(VersionMatchResult.Inconclusive,
            VersionComparer.IsInRange("1.0.0-alpha", "0.9", "2.0", true, false));
    }

    [Fact]
    public void IsInRange_位数不等按缺失段为0处理()
    {
        // Windows 场景：主机只有 10.0.17763，区间上界是 10.0.17763.9376。
        Assert.Equal(VersionMatchResult.Match,
            VersionComparer.IsInRange("10.0.17763", string.Empty, "10.0.17763.9376", true, false));

        // 主机版本更高则不命中。
        Assert.Equal(VersionMatchResult.NoMatch,
            VersionComparer.IsInRange("10.0.17764", string.Empty, "10.0.17763.9376", true, false));
    }

    // ===== 修订号缺失检测 =====

    [Fact]
    public void IsTruncatedAgainst_识别缺失的修订号()
    {
        Assert.True(VersionComparer.IsTruncatedAgainst("10.0.17763", "10.0.17763.9376"));
        Assert.False(VersionComparer.IsTruncatedAgainst("10.0.17763.9376", "10.0.17763.9376"));
        Assert.False(VersionComparer.IsTruncatedAgainst("10.0.17763", "10.0.17764"));
        Assert.False(VersionComparer.IsTruncatedAgainst("1.0", ""));
        Assert.False(VersionComparer.IsTruncatedAgainst("", "1.0"));
    }
}

/// <summary>
/// 指纹 → (vendor, product, version) 的归一化。
///
/// 映射表写错的后果是「永远查不到漏洞」或「查到同名但不同厂商的条目」，
/// 两者都不会报错，因此逐条钉住。
/// </summary>
public sealed class VersionNormalizerTests
{
    // ===== SSH =====

    [Theory]
    [InlineData("SSH-2.0-OpenSSH_8.9p1", "openbsd", "openssh", "8.9p1")]
    [InlineData("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1", "openbsd", "openssh", "8.9p1")]
    // Windows 的 OpenSSH 把版本放在末尾，前面夹着构建标记。
    [InlineData("SSH-2.0-OpenSSH_for-Windows_SERVER_9.5", "openbsd", "openssh", "9.5")]
    [InlineData("SSH-2.0-OpenSSH_for_Windows_9.5", "openbsd", "openssh", "9.5")]
    [InlineData("SSH-2.0-dropbear_2020.81", "dropbear_ssh_project", "dropbear", "2020.81")]
    [InlineData("SSH-2.0-libssh_0.9.0", "libssh", "libssh", "0.9.0")]
    public void FromSshBanner_映射厂商与产品(string banner, string vendor, string product, string version)
    {
        SoftwareIdentity? identity = VersionNormalizer.FromSshBanner(banner);

        Assert.NotNull(identity);
        Assert.Equal(vendor, identity!.Vendor);
        Assert.Equal(product, identity.Product);
        Assert.Equal(version, identity.Version);
    }

    [Fact]
    public void FromSshBanner_去掉Ubuntu发行版后缀()
    {
        SoftwareIdentity? identity = VersionNormalizer.FromSshBanner(
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1");

        Assert.NotNull(identity);
        Assert.Equal("8.9p1", identity!.Version);
    }

    [Fact]
    public void FromSshBanner_Windows版OpenSSH的版本取末尾数字()
    {
        // 版本是最后的 9.5，不是 "for-Windows_SERVER_9.5"。
        SoftwareIdentity? identity = VersionNormalizer.FromSshBanner(
            "SSH-2.0-OpenSSH_for-Windows_SERVER_9.5");

        Assert.NotNull(identity);
        Assert.Equal("9.5", identity!.Version);
        Assert.True(identity.HasReliableVersion);
    }

    // ===== SSH 摘要（数据库读回的主机只有这个）=====

    [Theory]
    [InlineData("SSH 2.0 / OpenSSH 8.9p1 / Ubuntu", "openbsd", "openssh", "8.9p1")]
    [InlineData("SSH 2.0 / OpenSSH 9.6", "openbsd", "openssh", "9.6")]
    [InlineData("SSH 2.0 / dropbear 2020.81 / 嵌入式（Dropbear）", "dropbear_ssh_project", "dropbear", "2020.81")]
    public void FromSshSummary_解析落库的摘要格式(string summary, string vendor, string product, string version)
    {
        SoftwareIdentity? identity = VersionNormalizer.FromSshSummary(summary);

        Assert.NotNull(identity);
        Assert.Equal(vendor, identity!.Vendor);
        Assert.Equal(product, identity.Product);
        Assert.Equal(version, identity.Version);
    }

    [Fact]
    public void FromSshSummary_摘要不能套banner的正则()
    {
        // 摘要是「SSH 2.0 / ...」（空格），banner 是「SSH-2.0-...」（连字符）。
        // 拿摘要去套 FromSshBanner 会返回 null——这正是之前数据库主机提取不到标识的原因。
        Assert.Null(VersionNormalizer.FromSshBanner("SSH 2.0 / OpenSSH 8.9p1 / Ubuntu"));
        Assert.NotNull(VersionNormalizer.FromSshSummary("SSH 2.0 / OpenSSH 8.9p1 / Ubuntu"));
    }

    [Fact]
    public void FromSshSummary_只有产品名没有版本时标记为不可靠()
    {
        SoftwareIdentity? identity = VersionNormalizer.FromSshSummary("SSH 2.0 / OpenSSH");

        Assert.NotNull(identity);
        Assert.Equal(string.Empty, identity!.Version);
        Assert.False(identity.HasReliableVersion);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("SSH 2.0")]
    [InlineData("SSH 2.0 / UnknownImpl 1.0")]
    public void FromSshSummary_认不出或格式不对时放弃(string summary)
    {
        Assert.Null(VersionNormalizer.FromSshSummary(summary));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("220 mail.example.com ESMTP")]
    [InlineData("SSH-2.0-UnknownImpl_1.0")]
    [InlineData("not a banner")]
    public void FromSshBanner_认不出或格式不对时放弃(string banner)
    {
        // 猜一个产品名会把漏洞误报给完全无关的软件。
        Assert.Null(VersionNormalizer.FromSshBanner(banner));
    }

    // ===== HTTP =====

    [Theory]
    [InlineData("nginx/1.24.0", "f5", "nginx_open_source", "1.24.0")]
    [InlineData("nginx", "f5", "nginx_open_source", "")]
    [InlineData("Apache/2.4.52 (Ubuntu)", "apache", "http_server", "2.4.52")]
    [InlineData("Apache/2.4.52 (Ubuntu) PHP/8.1.2", "apache", "http_server", "2.4.52")]
    [InlineData("Microsoft-IIS/10.0", "microsoft", "internet_information_services", "10.0")]
    [InlineData("Apache-Coyote/1.1", "apache", "tomcat", "1.1")]
    [InlineData("gunicorn/20.1.0", "gunicorn", "gunicorn", "20.1.0")]
    public void FromHttpServerHeader_映射厂商与产品(
        string header, string vendor, string product, string version)
    {
        SoftwareIdentity? identity = VersionNormalizer.FromHttpServerHeader(header);

        Assert.NotNull(identity);
        Assert.Equal(vendor, identity!.Vendor);
        Assert.Equal(product, identity.Product);
        Assert.Equal(version, identity.Version);
    }

    [Fact]
    public void FromHttpServerHeader_nginx映射到nginx_open_source而不是nginx()
    {
        // 库里没有纯 "nginx"，只有 nginx_open_source / nginx_plus / nginx_ui 等。
        // 映射成 "nginx" 会导致永远查不到漏洞。
        SoftwareIdentity? identity = VersionNormalizer.FromHttpServerHeader("nginx/1.24.0");

        Assert.NotNull(identity);
        Assert.Equal("nginx_open_source", identity!.Product);
        Assert.NotEqual("nginx", identity.Product);
    }

    [Fact]
    public void FromHttpServerHeader_无版本时标记为不可靠()
    {
        SoftwareIdentity? identity = VersionNormalizer.FromHttpServerHeader("nginx");

        Assert.NotNull(identity);
        Assert.False(identity!.HasReliableVersion);
        Assert.Equal(string.Empty, identity.Version);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("SomeUnknownServer/1.0")]
    public void FromHttpServerHeader_认不出时放弃(string header)
    {
        Assert.Null(VersionNormalizer.FromHttpServerHeader(header));
    }

    // ===== Windows =====

    [Theory]
    [InlineData("Microsoft Windows Server 2019 Datacenter", "windows_server_2019")]
    [InlineData("Microsoft Windows Server 2022 Standard", "windows_server_2022")]
    [InlineData("Microsoft Windows Server 2016 Datacenter", "windows_server_2016")]
    [InlineData("Microsoft Windows Server 2012 R2 Datacenter", "windows_server_2012_r2")]
    [InlineData("Microsoft Windows 10 Pro", "windows_10")]
    [InlineData("Microsoft Windows 11 Enterprise", "windows_11")]
    public void FromWindows_按Caption映射产品(string caption, string expectedProduct)
    {
        SoftwareIdentity? identity = VersionNormalizer.FromWindows(caption, "10.0.17763");

        Assert.NotNull(identity);
        Assert.Equal("microsoft", identity!.Vendor);
        Assert.Equal(expectedProduct, identity.Product);
    }

    [Fact]
    public void FromWindows_优先用WMI的Version()
    {
        SoftwareIdentity? identity = VersionNormalizer.FromWindows(
            "Microsoft Windows Server 2019 Datacenter", "10.0.17763");

        Assert.NotNull(identity);
        Assert.Equal("10.0.17763", identity!.Version);
        Assert.True(identity.HasReliableVersion);
    }

    [Fact]
    public void FromWindows_Version缺失时从Caption提取build号()
    {
        SoftwareIdentity? identity = VersionNormalizer.FromWindows(
            "Microsoft Windows Server 2019 Datacenter (17763)", null);

        Assert.NotNull(identity);
        Assert.Equal("10.0.17763", identity!.Version);
    }

    [Fact]
    public void FromWindows_版本完全拿不到时标记为不可靠()
    {
        SoftwareIdentity? identity = VersionNormalizer.FromWindows(
            "Microsoft Windows Server 2019 Datacenter", null);

        Assert.NotNull(identity);
        Assert.Equal(string.Empty, identity!.Version);
        Assert.False(identity.HasReliableVersion);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    [InlineData("Some Linux Distribution")]
    public void FromWindows_认不出时放弃(string? caption)
    {
        Assert.Null(VersionNormalizer.FromWindows(caption, "10.0.17763"));
    }

    [Fact]
    public void FromWindows_server2012r2不被server2012抢先匹配()
    {
        // 顺序敏感：先匹配 "server 2012 r2" 再匹配 "server 2012"，
        // 否则 R2 会被归到非 R2 的产品里。
        SoftwareIdentity? identity = VersionNormalizer.FromWindows(
            "Microsoft Windows Server 2012 R2 Datacenter", "6.3.9600");

        Assert.NotNull(identity);
        Assert.Equal("windows_server_2012_r2", identity!.Product);
    }

    // ===== 版本清理 =====

    [Theory]
    [InlineData("1.2.3", "1.2.3")]
    [InlineData("v1.2.3", "1.2.3")]
    [InlineData("V1.2.3", "1.2.3")]
    [InlineData("1.2.3 (Ubuntu)", "1.2.3")]
    [InlineData("8.9p1-3ubuntu0.1", "8.9p1")]
    [InlineData("1.2.3-rc1", "1.2.3-rc1")]      // pre-release 保留
    [InlineData("10.0.17763.9376", "10.0.17763.9376")]
    [InlineData("  1.2.3  ", "1.2.3")]
    [InlineData("", "")]
    [InlineData("   ", "")]
    public void CleanVersion_清理前缀括号与发行版后缀(string input, string expected)
    {
        Assert.Equal(expected, VersionNormalizer.CleanVersion(input));
    }

    [Fact]
    public void CleanVersion_不把补丁号改写成数字段()
    {
        // 8.9p1 改成 8.9.1 会丢失"这是补丁版本"的信息，区间判断会出错。
        Assert.Equal("8.9p1", VersionNormalizer.CleanVersion("8.9p1"));
    }
}