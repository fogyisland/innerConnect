# 已实现：RDP 网关与证书导入

> 记录时间：2026-12-05（原始需求）／2026-12-08（实现完成，设计已调整）
> 状态：**已实现**
> 来源：用户明确要求「采用勾选的方式来确定是否使用 RDP 网关，将证书导入和这个功能加入进去」

---

## 最终设计与原始需求的差异

原始需求是「每台机器各配一个网关字段」。**实际实现改成了共享网关库**，
原因是网关是**共享资源**：同一台网关后面可能挂着几十台机器，
每台机器各填一遍地址与账号既啰嗦又容易填错（少填一个域就登不上）。

最终形态：

| 项 | 做法 |
|---|---|
| 网关存哪 | `RdpGateways` 表（可复用的命名条目），在「工具 → RDP 网关设置」里维护 |
| 主机绑定网关 | **不绑定**。哪台机器走哪个网关，是连接时的选择 |
| 默认行为 | **默认不使用网关**（直连） |
| 连接时怎么选 | 连接窗口的网关下拉框，第一项是「不使用网关（直接连接）」 |
| 使用方式 | 每个网关自带「始终使用」/「按服务器设置自动判断」 |
| 网关密码 | 不落盘，每次连接时在连接窗口里输入 |
| 证书导入 | 网关设置窗口与连接窗口各有一个「导入证书…」入口（共用 `CertificateImportHelper`） |
| 旧配置 | 旧设置里的那个全局网关由 `ConfigMigration` 搬进网关库（**搬进去但不自动启用**） |

设置页里原来那一节「远程桌面网关」已删除；`AppSettings` 里的 5 个全局网关字段也一并删除。

---

## 需求原文

> 其实 RDP 也可能涉及到使用网关，这个加入，我们采用勾选的方式来确定是否使用 RDP 网关，将证书导入和这个功能加入进去。

拆解为两件事：

1. **RDP 网关**：在凭证/连接对话框里加一个勾选项，勾选后才启用网关配置（不勾选保持现有直连行为）。
2. **证书导入**：网关场景常需要导入受信任证书，需要提供导入入口。

---

## 已核实的技术事实（重要，避免返工）

### Interop 库现状

`InnerConnect/Interop/MSTSCLib.dll` 是完整版互操作程序集（848 KB），**已包含网关接口**，无需重新生成：

| 类型 | 用途 |
|---|---|
| `IMsRdpClientTransportSettings` | 网关基础属性：`GatewayHostname`、`GatewayUsageMethod`、`GatewayCredsSource`、`GatewayIsSupported`、`GatewayDefaultUsageMethod`、`GatewayProfileUsageMethod`、`GatewayUserSelectedCredsSource` |
| `IMsRdpClientTransportSettings2` | 增加 `GatewayCredSharing`、`GatewayPreAuthRequirement`、`GatewaySupportUrl` 等 |
| `IMsRdpClientTransportSettings3` | 增加**凭据**：`GatewayUsername`、`GatewayDomain`、`GatewayPassword` |
| `IMsRdpClientTransportSettings4` | 增加 `GatewayBrokeringType` |

**关键**：网关属性在 `TransportSettings*` 上，**不在** `IMsRdpClientAdvancedSettings` 上。

### 取 TransportSettings 的正确方式（与 AGENTS.md 第 4 条的陷阱同类）

```csharp
// client 是 IMsRdpClient
object? transport = client.TransportSettings;   // 返回旧接口 IMsTscAx 派生
// 需要按版本逐个尝试转型，与现有 GetAdvancedSettings 的模式一致
if (transport is IMsRdpClientTransportSettings3 gateway)
{
    gateway.GatewayUsageMethod = 1;             // 1 = 直接使用网关
    gateway.GatewayHostname = "gateway.corp.local:443";
    gateway.GatewayCredsSource = 0;             // 0 = 使用指定凭据
    gateway.GatewayUsername = "user";
    gateway.GatewayDomain = "CORP";
    gateway.GatewayPassword = "***";
}
```

**不要**写 `ocx as IMsRdpClientTransportSettings`——OCX 对象本身不是这些接口，
必须走 `client.TransportSettings`（完全对应现有 `GetAdvancedSettings` 的教训）。

### `GatewayUsageMethod` 取值（RDP 协议定义）

| 值 | 含义 |
|---|---|
| 0 | 不使用网关（直连） |
| 1 | 始终使用网关 |
| 2 | 检测服务器设置后决定 |
| 3 | 使用默认设置 |

**勾选框未勾选时**：保持 `GatewayUsageMethod = 0`，其余网关属性一概不写。

### `GatewayCredsSource` 取值

| 值 | 含义 |
|---|---|
| 0 | 使用指定的用户名密码 |
| 1 | 使用智能卡 |
| 4 | 由用户在连接时输入（需配合 `GatewayUserSelectedCredsSource`） |

### 证书导入

`IMsRdpClientNonScriptable3` 上**没有**证书导入方法。证书需要导入到 Windows 证书存储：

- 网关证书 → `LocalMachine\Root`（受信任的根证书颁发机构）或 `CurrentUser\Root`
- 客户端证书 → `CurrentUser\My`（个人）

实现方式：用 `X509Store` 导入 PFX/CER，或用 `certutil -addstore`。
**不建议**在程序内自动信任任意证书——必须让用户明确确认。

---

## 现有代码接入点

| 位置 | 需要改动 |
|---|---|
| `Models/RdpSession.cs` | 增加网关配置字段（宿主名、用户名、域、是否启用） |
| `Views/RdpCredentialWindow.xaml` | 加「使用 RDP 网关」勾选框 + 网关主机名/账号/域的输入框（勾选后才启用） |
| `Views/RdpSessionView.xaml.cs` | `Connect` 前读取网关配置，走 `TransportSettings` 写入；新增 `GetTransportSettings` 辅助方法 |
| `Services/ConnectionParameters`（若存在） | 传递网关参数 |
| `Services/RemoteConnectionService.cs` | 外部 mstsc 启动时生成 `.rdp` 文件写入 `gatewayhostname` 等字段 |
| `AGENTS.md` | 补一条「网关属性在 TransportSettings，不在 AdvancedSettings」的约定 |

---

## 安全要求（必须遵守）

1. **网关密码不落盘**：与现有连接密码一致，只在内存中用于建立会话。
   如果需要保存，走「凭据管理」的 DPAPI 加密路径，并明确标注「网关凭据与目标凭据分开保存」。
2. **证书导入必须用户确认**：界面要说明「导入后将信任该证书颁发的所有证书」，
   不允许静默导入。默认导入到 `CurrentUser` 存储，不动 `LocalMachine`。
3. **不勾选网关时行为完全不变**：确保现有直连逻辑零回归。
4. **`GatewayIsSupported` 要检查**：不支持时禁用勾选框并说明原因（系统/组件版本问题）。

---

## 实现步骤建议

1. `RdpSession` 加网关配置字段 + 单元测试（默认关闭、不污染直连路径）
2. `RdpSessionView.xaml.cs` 加 `GetTransportSettings` 辅助方法（模仿 `GetAdvancedSettings` 的多版本转型）
3. 写入网关属性 + `RdpDiagnostics.Log` 记录实际生效的设置（便于排查）
4. `RdpCredentialWindow` 加勾选框与输入框，勾选后才启用
5. 证书导入：新增小对话框，选文件 → 显示证书主体与颁发者 → 用户确认 → 导入 `CurrentUser\Root`
6. 外部 mstsc 路径：生成临时 `.rdp` 文件带上网关字段
7. 补测试：网关关闭时 `GatewayUsageMethod == 0` 且其余属性未被写入；勾选时字段正确

---

## 验证清单

- [ ] 不勾选网关：连接行为与现在完全一致（回归）
- [ ] 勾选网关并填正确参数：能通过网关连上
- [ ] 勾选网关但主机名留空：给出明确提示，不静默失败
- [ ] 网关密码不出现在日志、审计记录或落盘文件中
- [ ] 证书导入后 `CurrentUser\Root` 里能看到，界面显示导入结果
- [ ] `dotnet build` 0 警告 0 错误；`dotnet test` 全通过
