namespace InnerConnect.Core;

/// <summary>
/// 产品标识：名称与副标题的唯一来源。
///
/// 以前这些字符串散落在主窗口标题、关于窗口、PDF 报告页眉与页脚、程序集元数据里，
/// 改名要全库搜一遍，漏一处就会出现「窗口叫新名字、报告页脚还是旧名字」。
/// 统一放这里，其余位置一律引用。
///
/// 注意：程序集名（AssemblyName）与 GitHub 仓库名保持 InnerConnect 不变——
/// 改动会让安装路径、快捷方式、已发布版本的对不上。对外显示名可以变，
/// 技术标识保持不变。
/// </summary>
public static class ProductInfo
{
    /// <summary>
    /// 产品全名（含副标题）。
    ///
    /// 随语言变化：窗口标题、关于窗口、PDF 页眉页脚都引用这里，
    /// 英文界面下不能露出中文产品名。
    /// </summary>
    public static string DisplayName =>
        LocalizationService.Get("L.Product.DisplayName", "InnerConnect 内网资产与安全工具");

    /// <summary>产品简称，用于窗口标题等空间有限的位置。</summary>
    public const string ShortName = "InnerConnect";

    /// <summary>一句话定位，显示在主窗口页头。</summary>
    public static string Tagline =>
        LocalizationService.Get("L.Product.Tagline", "资产发现 · 远程连接 · 安全体检 · 合规报告");

    /// <summary>作者。</summary>
    public const string Author = "徐鹏";

    /// <summary>联系邮箱。</summary>
    public const string AuthorEmail = "10853913@qq.com";

    /// <summary>开源仓库地址。</summary>
    public const string RepositoryUrl = "https://github.com/fogyisland/innerConnect";
}