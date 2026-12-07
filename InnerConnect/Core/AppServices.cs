using InnerConnect.Data;
using InnerConnect.Services;

namespace InnerConnect.Core;

/// <summary>
/// 应用级单例服务容器，供各 ViewModel 共享同一份数据与设置。
/// </summary>
public static class AppServices
{
    public static DatabaseService Database { get; } = new DatabaseService();

    public static SettingsService Settings { get; } = new SettingsService(Database);

    public static NetworkAdapterService Adapters { get; } = new NetworkAdapterService();

    public static NetworkScannerService Scanner { get; } = new NetworkScannerService(Settings);

    public static RemoteConnectionService Remote { get; } = new RemoteConnectionService(Settings);

    public static HostTransferService HostTransfer { get; } = new HostTransferService(Database);

    public static CredentialService Credentials { get; } = new CredentialService(Database);

    public static AppLockService AppLock { get; } = new AppLockService(Database);

    public static MacAddressService MacAddress { get; } = new MacAddressService();

    public static WakeOnLanService WakeOnLan { get; } = new WakeOnLanService();

    public static McpServerService McpServer { get; } = new McpServerService(Database);
}
