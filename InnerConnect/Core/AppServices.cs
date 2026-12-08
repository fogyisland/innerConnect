using InnerConnect.Data;
using InnerConnect.Services;

namespace InnerConnect.Core;

/// <summary>
/// 应用级单例服务容器，供各 ViewModel 共享同一份数据与设置。
/// </summary>
public static class AppServices
{
    public static DatabaseService Database { get; } = new DatabaseService();

    /// <summary>
    /// 配置文件（程序目录的 config\settings.ini）。
    ///
    /// 配置与数据分开：配置是这台机器上的偏好，量小、要能手工改，存文本；
    /// 资产库、审计记录、漏洞库条目是查出来的事实，量大、要索引，留在 SQLite。
    /// </summary>
    public static IniSettingsStore Config { get; } = new(IniSettingsStore.DefaultPath());

    public static SettingsService Settings { get; } = new(Config, Database);

    public static NetworkAdapterService Adapters { get; } = new NetworkAdapterService();

    public static NetworkScannerService Scanner { get; } = new NetworkScannerService(Settings);

    public static RemoteConnectionService Remote { get; } = new RemoteConnectionService(Settings);

    public static HostTransferService HostTransfer { get; } = new HostTransferService(Database);

    public static CredentialService Credentials { get; } = new CredentialService(Database);

    public static AppLockService AppLock { get; } = new AppLockService(Config);

    /// <summary>漏洞库更新策略的配置存取。</summary>
    public static VulnPolicyStore VulnPolicy { get; } = new(Config);

    public static MacAddressService MacAddress { get; } = new MacAddressService();

    public static WakeOnLanService WakeOnLan { get; } = new WakeOnLanService();

    public static McpServerService McpServer { get; } = new McpServerService(Database);
}
