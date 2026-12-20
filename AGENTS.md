# AGENTS.md

给后续接手者的工程说明。README.md 面向使用者，这里记录**代码约定**与**已验证的陷阱**。

## 项目速览

- 技术栈：C# / .NET 8 / WPF + WinForms 混合（`UseWindowsForms` 为嵌入 RDP ActiveX 必需）
- 架构：MVVM，无第三方 MVVM 框架，用自写的 `ObservableObject` / `RelayCommand`
- 持久化：SQLite（`Microsoft.Data.Sqlite`），库文件在程序目录 `data/innerconnect.db`
- 构建入口：`InnerConnect.slnx`（注意不是 `.sln`）

```powershell
dotnet build InnerConnect.slnx
```

## 目录职责

| 目录 | 说明 |
|---|---|
| `Core/` | `ObservableObject`、`RelayCommand`、`AppEvents`（静态事件总线）、`AppServices`（服务单例容器）、`ReportDataStore`（跨模块结果暂存） |
| `Models/` | 数据模型。`HostInfo`、`HostGroup`、`RdpSession`、`SshSession`、各类 Findings |
| `Data/` | `DatabaseService`（partial）：`.cs` 核心/连接/辅助、`.schema.cs` 建表补列、`.hosts.cs` 主机、`.groups.cs` 分组、`.credentials.cs` 凭据、`.logs.cs` 审计、`.settings.cs` 设置 |
| `Services/` | 扫描、连接、AD 审计、安全检测、报告生成等业务逻辑。`AdAuditService` 拆为 `.cs` 入口/连接、`.policy.cs` 密码策略、`.users.cs` 用户分析、`.helpers.cs` 域信息与工具；`AuditLoginOptions` 留在 `.cs` |
| `ViewModels/` | 10 个功能页 + 设置页，均与主窗口同生命周期。`GroupsViewModel` 拆为 `.cs` 字段/构造、`.credentials.cs` 凭据、`.groups.cs` 分组树、`.hosts.cs` 主机分页、`.connection.cs` 连接入口 |
| `InnerConnect.Tests/` | xUnit 单元测试（102 个用例：CIDR 边界、分组树、CSV 编码、扫描规则、Schema 迁移、AD 审计、口令合规、凭据保留、程序锁、登录审计查询、表格列宽） |
| `Views/` | 视图与各类对话框 |
| `Themes/` | `Tokens.xaml`（色板/字体/间距）、`Controls.xaml`（全局控件样式） |

## 关键约定

### 1. 数据库写入必须走写锁

`DatabaseService` 所有写方法都通过 `OpenWriteConnection()` 获取带写锁的连接。
SQLite 同一时刻只允许一个写事务，`busy_timeout` 在 WAL 下的写写冲突不可靠，
必须靠进程内 `ReaderWriterLockSlim` 串行化，否则并发会抛 `database is locked`。

新增写方法时，务必沿用这个模式，不要直接 `new SqliteConnection`。

### 2. 表结构变更走 EnsureSchema

`DatabaseService.EnsureSchema()` 里有「列名 → 定义」的清单。
新增列时同时更新两处：建表 SQL 与这个清单。清单里的列会按需 `ALTER TABLE` 补上，
保证从任意历史版本升级都能直接打开，无需手工迁移脚本。

读取可能缺失的列用 `GetInt` / `ReadNullableInt`，它们对列不存在做了容错。

### 3. RDP 分辨率：连接时定死，靠 SmartSizing 缩放

远端桌面**在连接时**就设为屏幕物理分辨率（`Screen.PrimaryScreen.Bounds`），
之后不再动态调整。原因：多数服务器拒绝会话中改分辨率
（`UpdateSessionDisplaySettings` 返回 `E_FAIL`）。

窗口大小变化完全交给 `AdvancedSettings.SmartSizing = true` 等比缩放。
全屏时容器≈屏幕，缩放比接近 1:1，画质无损。

### 4. 取 AdvancedSettings 必须通过 client.AdvancedSettings

**已验证的陷阱**：OCX 对象本身**不是** `IMsRdpClientAdvancedSettings`。

```csharp
// 错误：永远返回 null，导致 SmartSizing / 超时 / 重定向全部静默失效
if (ocx is IMsRdpClientAdvancedSettings settings) { ... }

// 正确：走 client.AdvancedSettings，且它返回旧接口，需再转一次
private IMsRdpClientAdvancedSettings? GetAdvancedSettings(IMsRdpClient client)
```

### 5. 全屏由宿主接管，不要用 ActiveX 原生全屏

不能让 `client.FullScreen = true`：它会脱离 `WindowsFormsHost` 自建顶层窗口，
在高 DPI / 多屏下会跑屏、被遮挡、退出后画面空白。

正确做法由 `MainWindow.EnterRemoteFullScreen` 接管：无边框最大化 + 隐藏外围 UI
+ 折叠标签头（`HeaderPanel`），RDP 控件始终留在原窗口内。
Esc 退出用**系统级键盘钩子**实现，因为 ActiveX 会吞掉 WPF 的键盘事件。

### 6. ListBoxItem 模板不要显式绑定 Content

**已验证的陷阱**：给 `ContentPresenter` 显式绑 `Content` 会让 `DisplayMemberPath` 失效，
列表退化成显示对象的类型名。

```xml
<!-- 错误：DisplayMemberPath 失效 -->
<ContentPresenter Content="{TemplateBinding Content}"
                  ContentTemplate="{TemplateBinding ContentTemplate}"/>

<!-- 正确：默认 ContentPresenter 会自动套用 DisplayMemberPath 或 ItemTemplate -->
<ContentPresenter/>
```

注意：UIA 读取 `ListItem.Current.Name` 拿到的是 `ToString()`，看到类型名**不代表**界面显示错误，请以截图为准。

### 7. 多级分组：主机只挂叶子

`HostGroup.BuildTree()` 把平铺列表组装成前序排列的树，并计算 `Depth`（缩进层级）、
`HasChildren`、`TotalHostCount`（含子孙的汇总）。

- 主机挂载判断统一用叶子规则：`!group.HasChildren`
- 右键「加入分组」只列叶子分组（`AssignableGroups`）
- 编辑主机时，若主机当前所在分组已变成父分组，仍要把它保留在下拉选项里，
  否则保存会清空归属
- 汇总数量计算**必须按 `Depth` 降序**（自底向上），普通逆序会因深层节点未赋值而算成 0

### 8. 扫描收录规则

`NetworkScannerService.ProbeHostAsync` 只在 22 / 3389 / 23 至少一个可达时返回结果。
仅 Ping 通不算——这类主机连不上、也判断不出系统，收录只会污染列表。

`HostInfo.DiscoveredByScan` 区分来源：扫描发现的条目在端口全关后从列表隐藏；
人工新增 / 导入的不受限制。

### 9. CIDR 解析的位运算陷阱

**已验证的陷阱**：C# 的 `uint` 移位会按位宽取模，`0xFFFFFFFFu >> 32` 实际等于 `>> 0`。

```csharp
// 错误：/32 时广播地址算成 255.255.255.255，循环 42 亿次直接卡死
uint broadcast = networkValue | (0xFFFFFFFFu >> prefixLength);

// 正确：/32 单独处理，/31 单独处理
```

`CidrParser` 已处理，改动时务必保留这些分支。

### 10. 规模限制

| 项目 | 上限 | 位置 |
|---|---|---|
| 单个 CIDR 展开地址数 | 65536 | `CidrParser.MaxAddressesPerCidr` |
| 端口扫描对象数 | 65536 | `PortScanViewModel.MaxExpandTargets` |
| 扫描组合数（目标×端口） | 500000 | `PortScanViewModel` |
| 组合数触发二次确认 | 1000 | `PortScanViewModel.LargeScanThreshold` |

### 11. 密码控件必须双向同步

WPF 的 `PasswordBox.Password` 不是依赖属性，不能直接绑定。
约定：视图在 `PasswordChanged` 里写入 ViewModel，ViewModel 通过事件通知视图清空。

参见 `SecurityScanView`、`AdAuditView`、`PasswordComplianceView` 的 `PasswordCleared` 事件模式。

### 12. 编码兼容

CSV 导入统一用 `TargetListParser.ReadAllLines()`，它会自动判别
UTF-8 / UTF-8 BOM / UTF-16 / GBK（Excel 中文默认）。不要直接用 `File.ReadAllLines`。

导出 CSV 一律用 `new UTF8Encoding(true)` 写 BOM，否则 Excel 打开中文乱码。

### 13. AD 属性类型：GeneralizedTime 不是 FILETIME

`whenCreated` / `whenChanged` 是 LDAP **GeneralizedTime 字符串**（`yyyyMMddHHmmss.0Z`），
不是 FILETIME 整数。用 `GetLong()` 读会得到 null（`Convert.ToInt64` 抛 `FormatException` 被吞），
曾导致「密码从未设置」「从未登录」两条检测永久失效。统一走 `GetGeneralizedTime()`。

FILETIME 整数只适用于 `pwdLastSet` / `lastLogonTimestamp` / `maxPwdAge` / `lockoutDuration`
这类 100 纳秒间隔属性。

另外：锁定阈值必须和 `lockOutObservationWindow` 一起看；属性读不到要报 Unknown，
不能当成「值为 0 / 未设置」，否则权限不足时会给出虚假的安全结论。
显式账号用 Basic 绑定时凭据明文过网，UI 提供 LDAPS 开关并在未勾选时给出警告。

**这条约定适用于所有 AD 服务**（`AdAuditService` 与 `AdPasswordAuditService`）。
两个服务都曾把「读不到」当成「值为 0」：前者把 `lockoutThreshold` 读不到当成未配置，
后者把 `lockoutDuration` 读不到当成「锁定至管理员解锁」而误报账号仍在锁定中。
凡是带「是否 / 是否已」语义的属性，都要能区分读不到与 0。

### 13.1 AD 服务实例的生命周期

`AdPasswordAuditService` 在每次读策略 / 读账号 / 验证时都会 `new` 一个实例，
所以**跨操作需要保留的状态不能放在实例字段上**。
它的「会话级去重」曾因此完全失效——用户连续点几次就能把账号推到锁定阈值。
去重集合改为 `private static readonly`，并提供 `ResetAttemptedAccounts()` 供测试与显式重置。

同理，LDAP 分页控件必须 `request.Controls.Add(page)`，
否则服务端只返回第一页（`AdAuditService` 正确，`AdPasswordAuditService` 曾遗漏）。

## 安全边界（README 已声明，代码中也应保持）

- 凭据：DPAPI + 机器指纹加密。换机后旧密文无法解密，必须**明确提示重新录入**，
  不能静默返回空密码（`CredentialEntry.IsPasswordUnavailable`）。
  **编辑凭据时必须保留解不开的原密文**：`Save` 走 `ShouldKeepStoredPassword()` 判断，
  否则用户只改个备注就会用空密码覆盖掉唯一一份密文（不可恢复）
- 程序锁：界面门禁，不是数据库加密，代码注释里要如实说明。
  **改密码必须验证旧密码**（`SetPassword(password, currentPassword, ...)`）：
  已启用时若不验证，任何人碰到这台机器都能把锁换成自己的，而「关闭锁」反而要验证，两处不对称
  **机器指纹读不到（WMI 失败）时不得拒绝解锁**：`IsMachineTagCompatible` 对空值放行，
  否则一次 WMI 故障 = 输对密码也进不去，重启无效
- 命令审计：只记命令文本，不记输出
- 连接审计：只记元数据，不记口令
- 离线审计导入：只保留强度特征，明文不落盘、不上屏、不进模型

## 调试

RDP 分辨率相关问题的日志在 `%TEMP%\InnerConnect-Rdp.log`，
记录每次的容器尺寸、DPI、请求的桌面分辨率，排查时先看这个文件。

## 测试现状

`InnerConnect.Tests/` 是 xUnit 单元测试工程（已加入解决方案，296 个用例）。覆盖：

- CIDR 解析的 `/31`、`/32`、`/24` 边界与 `uint` 移位取模陷阱
- 分组树前序排列、`Depth`、自底向上汇总、`HasChildren`
- CSV 导入的 UTF-8 / BOM / UTF-16 / GBK 编码兼容与表头解析
- 端口推断系统类型、三端口收录规则
- `EnsureSchema` 的旧库补列、默认值、幂等（反射调用 private static 方法）
- AD 审计：GeneralizedTime 解析、锁定观察窗口判定、时间属性读不到的 Unknown 分支、采样计数
- AD 口令合规：去重集合必须是进程级、锁定时长读不到时的退让判定
- 口令合规校验：账号名剥离（DOMAIN\user / user@domain）、弱模式判定与离线审计一致
- 程序锁：机器指纹读不到时必须放行（否则一次 WMI 故障就把用户永久锁在门外）
- 登录审计：事件查询必须把时间条件写进 XPath（UTC + Z 后缀），不能读完再过滤
- 证书与协议：ECDSA P-256 不算弱密钥、证书未生效/已过期、三种 SHA-1 OID、
  握手失败但探测到弱协议时不得降级、探测超时须单独报「未完成」
- 暴露面：SMB2 签名在偏移 4、请求包 StructureSize 在偏移 68、ERROR 响应不被当协商响应、
  SNMP 响应按 BER 逐层解析、截断报文不误判、编排器取消语义
- 主机基线：Windows 生命周期判定（Win10 全系已停支、同 build 的客户端/服务器分线、
  版本内停支日期差异导致的「无法判定」）、WMI 补丁日期解析、敏感共享路径判定、
  远程桌面四种状态（关闭 / 开启+NLA / 开启无 NLA / 读不到）
- 资产指纹：端口探测并发执行且受并发上限约束、结果按原始端口顺序、端口全不通仍出记录
- 策略差距：读不到时必须是「无法判定」而非「符合」、`IsUnknown` 标记不被当违规证据、
  基线阈值与 AD 告警阈值一致、约束委派不误判为非约束委派
- 网络查询：MX/NS 按记录类型过滤（CNAME 不得混入）、NXDOMAIN 与「无该类型记录」分开报、
  超时不得被当成用户取消（两者同为 `OperationCanceledException` 子类）、
  超长主机名与非法网址要转换成人话而不是漏出英文异常
- 主机清单导入导出：多行备注不得被拆成两条记录、引号转义、残缺文件不丢已解析数据、
  日期格式白名单（含 Excel 紧凑写法）与非法日期不猜错、端口越界回落、缺列名容错、
  JSON 带 BOM 的往返、JSON 报错不暴露位置偏移
- 离线审计：账号名剥离三种写法（含 `DOMAIN\user` 不误取域名）、风险排序（未破解排最后）、
  含逗号的 CN 不被整行丢弃、外层引号剥离、按完整哈希去重、模型不保留明文
- 对话框加载：凭据编辑、程序锁三种模式、解锁窗口的 XAML 运行时解析
- 界面运行时加载：11 个视图逐个实例化 + 布局，验证 StaticResource 能解析、绑定路径有效
- 表格布局：末列是否被设成星号宽度、星号列是否落在末尾、按钮列最小宽度、日期选择器宽度

测试工程的 `TargetFramework` / `UseWPF` / `UseWindowsForms` 必须与主项目对齐：
GBK 解码用的 `CodePagesEncodingProvider` 来自 WindowsDesktop 框架引用。
另外 WPF SDK 的隐式 using **不含 `System.IO`**，测试里用到 `File` / `Path` 要显式 `using System.IO;`。

写新测试时注意这几个契约，否则会得到假失败：

1. `HostGroup.BuildTree` 按 `CurrentCulture` 名称排序后前序输出，断言要用 Id 查找，不要用位置索引。
2. `EnsureSchema` 的前置条件是 `Initialize()` 已 `CREATE TABLE IF NOT EXISTS` 建好全部表，它只负责补列。
   直接反射调用时，必须先把所有表建出来，否则 `ALTER TABLE` 报 `no such table`。
3. **界面测试必须先加载主题字典**：`App.xaml` 的合并字典只在真正启动 App 时才生效，
   测试里要手工用 pack URI 合并 `Themes/Tokens.xaml` 与 `Themes/Controls.xaml`，
   否则 `{StaticResource PageMargin}` 全部解析失败（是测试环境问题，不是界面问题）。
   同时 WPF 的 Application/Dispatcher 有线程亲和性且会阻止进程退出，
   界面测试类要共用一条 STA 线程。`UseWindowsForms` 会让 `Application` / `Size` 类型名冲突，用别名消歧。
4. **界面测试必须独占 collection**：WPF 测试会在 STA 线程创建 Application 并常驻 Dispatcher，
   与其它测试类并行执行时产生竞争，实测把全量套件从 3 秒拖到近 4 分钟
   （逐类单独跑都只需几十毫秒，极易误判为"环境慢"）。
   `UiLoadTests` 用 `[Collection(UiCollection.Name)]` + `[CollectionDefinition(..., DisableParallelization = true)]` 隔离。
5. **测试临时文件不要用 `Path.GetTempPath()`**：某些机器的系统临时目录会堆积数万文件，
   每次新建文件都触发杀软实时扫描，实测能把一个测试类从毫秒级拖到分钟级。
   写到 `AppContext.BaseDirectory` 下的子目录（构建产出目录天然干净）。

> 改 XAML 的纪律：批量替换后**立刻构建**。自闭合标签 `/>` 少写斜杠是高频失误，
> 编译期报 MC3000「XML 无效」，位置号常指向下一行，不容易一眼看出是上一行的问题。

### 13.2 口令判定：一套标准，不要两处各写一遍

`OfflineAuditService.EvaluateStrength` 被离线审计（报告分级）和在线合规校验
（`PasswordComplianceService`）共用，注释里明确了「保证同一套标准」。
新增判定规则时**只改这一处**，另一个模块消费它，不要复制一份。

曾经的错误形态：`PasswordComplianceService` 自己写了 `HasCommonPattern`，
与 `OfflineAuditService.HasKeyboardRun` / `HasRepeatedChar` 并行存在，两套清单不一致
（`abcd` 一边有一边没有），同一个口令在报告里和改密框里会给出不同结论。
现已统一为 `OfflineAuditService.HasCommonWeakPattern`。

`IsCommonPattern` 只是**标记**，不参与分级——分级永远由 `EvaluateStrength` 的评分决定。
不要为了「标记了弱模式却评成中」再去压一级，那会制造第二套评分，两个模块立刻又漂移。

账号名剥离也不能用 `account.Split('\\', '@')[0]`：对 `DOMAIN\user` 拿到的是域名，
「口令包含账号名」在最常见的 Windows 登录名格式下会永久失效。统一走 `ExtractAccountName`。

> **这份剥离逻辑只能有一份实现**：`ExtractAccountName` 现在放在 `OfflineAuditService`，
> `PasswordComplianceService` 转发过去。
> 教训——上一轮只修了 `PasswordComplianceService` 那一份，`OfflineAuditService` 里
> 同样的 `Split('\\','@')[0]` 留了下来，于是离线分级这条检测一直是失效的，
> 并且会把 `Contoso\bob` 的口令里含 "Contoso" 误报成「含账号名」。
> **凡是「两处共用一套标准」的地方，改的时候必须全库搜一遍。**

### 13.3 事件日志查询：时间条件必须写进 XPath

`EventLogReader` 按**时间从新到旧**返回记录。原登录审计的写法是先不带时间条件查询、
读到固定条数（2 万）就停，再逐条 `if (record.TimeCreated < since) continue`。
问题在于安全日志里 4624 每天可达上千条，2 万条上限往往只覆盖最近几小时，
而报告的 Evidence 仍写着「统计窗口：最近 7 天」——**覆盖面是假的**。

正确做法是把时间塞进 XPath，由事件日志服务在服务端裁剪：

```csharp
// 时间必须 UTC 且带 Z 后缀；写本地时间会被当成 UTC，窗口整体偏移一个时区
string iso = sinceUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
$"*[System[(EventID=4624 or EventID=4625 or EventID=4740) and TimeCreated[@SystemTime>='{iso}']]]"
```

实测对照（本机 System 日志）：无条件 171 条（跨度 9 天）→ 限定 2 小时窗口 0 条，
确认过滤在服务端生效，不是客户端伪装。

另一条：**截断必须可见**。到达读取上限时要在结论里明确标注「统计不完整」，
否则「读到上限就停」在报告里表现为「这台主机很干净」，是彻底的反向结论。

### 14. WPF DataGrid 的星号列在 XAML 里不生效

`DataGridColumn.Width` 写 `Width="*"` 或 `Width="1*"`，都会被 `DataGridLengthConverter`
解析成 **Auto**（`DesiredValue` 为 NaN），列**不会伸展剩余空间**，表格右侧空出一大片。
实测过 `MinColumnWidth`、`DataGrid.ColumnWidth`、`HorizontalContentAlignment=Stretch`、
`Auto` 宽度、禁用横向滚动、代码里赋 `DataGridLength(1, Star)` 后立刻读——全部无效或需要等待。

唯一可靠的做法：**代码设置 `DataGridLength(1, Star)`，并等 Dispatcher 跑到
`ContextIdle` 之后列宽才会重新计算**（实测末列从 80px 变成 500px）。

`Core/GridFill.cs` 封装了这个逻辑，各视图在 `Loaded` 后调用：

```csharp
Loaded += (_, _) => this.Dispatcher.BeginInvoke(
    DispatcherPriority.ContextIdle,
    new System.Action(() => GridFill.ApplyTo(this)));
```

配套约定：
- 需要吸收剩余空间的列必须放在 `DataGrid.Columns` **最后**；
- `DataGridLength` 没有 `GridUnitType` 属性，判断是否已设星号用 `IsAuto`；
- 空表时星号列不伸展，所以空表直接隐藏表格，让空状态提示独占整块区域；
- **星号列的初始宽度只有 `MinColumnWidth`（80）**，里面放行内按钮会被裁掉。
  含按钮的列要显式给 `MinWidth`：每个行内按钮约 56px，再加单元格左右 padding 各 10。
  参考：扫描页「连接」130（2 个按钮）、端口扫描「操作」80（1 个）、远程连接「连接」200（3 个）。

### 13.4 证书与协议检查：不安全的默认方向

`CertificateScanner` 的每条判定都直接影响报告给主机下"安全 / 不安全"的结论，写错不会抛异常。

- **密钥位数不可跨算法比较**：RSA 2048 位 ≈ ECC 256 位 ≈ 112 位安全强度。
  统一用 `keySize < 2048` 会把 ECDSA P-256（业界推荐值）判成"密钥不足"，
  而同类发现的建议文案恰恰在推荐 P-256。必须按算法分设阈值（`IsWeakKeyLength`）。
- **有效期要查两端**：只看 `NotAfter` 会漏掉"尚未生效"的证书（同样导致客户端拒绝连接）。
- **SHA-1 判定要覆盖三个 OID**：RSA-SHA1 `1.2.840.113549.1.1.5`、
  ECDSA-SHA1 `1.2.840.10045.4.1`、DSA-SHA1 `1.2.840.10040.4.3`。
  `FriendlyName` 随系统语言变化且可能为空，只能作回退。
  注意 .NET **拒绝用自带 API 签发 SHA-1 证书**，测试要对纯函数 `IsSha1Algorithm(oid, name)` 喂 OID。
- **弱协议探测不能依赖主握手成功**：只支持 TLS 1.0 的主机在客户端禁用旧协议后主握手必然失败，
  这时最该报 High，原实现却在 `Certificate is null` 时 `continue`，把结论降级成 Low「握手失败」。
  探测结果处理统一走 `EvaluateProbe`，两条路径都要生成协议发现。
- **"探测失败" ≠ "不支持"**：超时 / 连接被拒必须报 Info 级「探测未完成」，
  否则报告把"没查出来"呈现为"没问题"（与登录审计静默截断同一类错误）。
  三态用 `ProtocolProbeOutcome`（Supported / NotSupported / Inconclusive）。
- **用户取消不要吞**：`catch (OperationCanceledException)` 要加
  `when (!cancellationToken.IsCancellationRequested)`，否则用户点停止会被记成「连接超时」假发现。

### 13.5 暴露面检测：协议偏移写错会让整段检测静默失效

`ExposureScanner` 直接构造原始报文判断 SMB / SNMP / 中间件状态。这类错误不会抛异常，
表现是"某条发现永远不出现"，用户会以为查过了。

- **SMB2 签名在偏移 4，不在偏移 0**：前 4 字节是 NetBIOS 会话服务头（类型 0x00 + 3 字节长度），
  `0xFE 'S' 'M' 'B'` 从偏移 4 开始。判断 `response[0] == 0xFE` 对任何真实响应都为假，
  SMB2 分支从未执行 —— 这是本项目最隐蔽的一次失效。
- **SMB2 NEGOTIATE 请求的 StructureSize 从绝对偏移 68 起算**（4 NetBIOS + 64 头部），
  写进头部区域会让服务器返回 `STATUS_INVALID_PARAMETER(0xC000000D)`。
- **协商体字段偏移**：`+0 StructureSize(65)`、`+2 SecurityMode`、`+4 DialectRevision`。
  ERROR Response 的 StructureSize 是 9，且长度同为 76 字节，**必须校验 StructureSize 与 Status**，
  只靠长度或签名分不开。
- **SNMP 的 PDU 位置不能靠 `2 + response[1]` 算**：`response[1]` 是外层 SEQUENCE 的
  总长度，`2 + 长度` 必然指向报文末尾，判定恒为 false。要按 BER 逐层跳过
  version / community，再检查 PDU 类型（GetResponse = 0xA2）。
- **BER 长度 ≥128 必须用长格式**（`0x81 <len>` / `0x82 <len_hi> <len_lo>`），
  只写单字节会让报文直接损坏。
- **单次 `ReadAsync` 不保证读完**：SMB2 协商响应可达 453 字节，一次读取只能拿到开头。

> 这里的方法论教训：静态读代码能发现"看着不对"，但判断不了最终影响方向。
> 本次一度断定"ERROR 响应当协商响应 → 误报 High"，实际跑测试才发现
> 真相比这更糟（整段检测从未运行）。**要在结论里写"会导致 X"，就先让测试跑出那个 X。**

### 13.6 安全模块编排：单模块失败不能中断整轮

`SecurityScanRunner` 逐个运行 5 个模块。各扫描器内部已对单主机异常兜底
（说明"一台失败不影响其他"是有意设计），编排器这一层若让异常冒出去，
后面几个模块根本不会执行，用户只看到"检测到一半就停了"且没有任何提示。

约定：单个模块抛非取消异常时，产出一条 **Info 级「模块未能完成」**，
Evidence 写异常信息，Recommendation 明确"不应据此认为相关项安全"。
`OperationCanceledException` 且 `cancellationToken.IsCancellationRequested` 时必须向上抛。

### 13.7 主机基线：WMI 属性名与生命周期判定

**`Win32_TSGeneralSetting` 上没有 `fDenyTSConnections`**。原实现 `SELECT fDenyTSConnections
FROM Win32_TSGeneralSetting` 会直接抛 `ManagementException: 无效查询`，异常被
`catch (ManagementException) { Debug.WriteLine(...) }` 吞掉 —— 远程桌面检查**从未执行过**，
报告里连一条提示都没有。这是继 SMB 之后第二个"整段检测从未运行"的模块。

正确的两个来源（可互相印证）：

| 项 | 来源 | 取值 |
|---|---|---|
| RDP 开关 | `Win32_TerminalServiceSetting.TerminalServerMode` | 0=关闭，1=启用 |
| RDP 开关（回退） | 注册表 `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections` | 1=关闭 |
| NLA | `Win32_TSGeneralSetting.UserAuthenticationRequired` | 1=已启用 |

远端读注册表用 `StdRegProv.GetDWORDValue`（`\\<host>\root\default:StdRegProv`，
`hDefKey=0x80000002`），可复用同一套 WMI 凭据。

**所有版本只能用 BuildNumber 判断，不能只看 Version**：Windows 10 与 Windows 11 的
`Version` 前两段完全相同（都是 `10.0`），必须靠 `BuildNumber` + `ProductType`
（1=工作站，2=域控，3=服务器）区分。而同一 build 又可能横跨两条产品线：
`17763` 既是 Windows 10 LTSC 2019 也是 Server 2019，`26100` 既是 Windows 11 24H2
也是 Server 2025。

**版本内还有停支日期差异**：Windows 11 家庭版/专业版与企业版/教育版的停支日不同
（如 24H2 专业版 2026-10-14、企业版 2027-10-13）。当"今天"落在两个日期之间时，
WMI 无法区分具体 SKU —— 这种情形必须报 `IsAmbiguous`「需按版本确认」并降一级，
不能武断报已停支（会误伤仍在支持期内的企业版），也不能当作受支持（会漏报）。

判定逻辑抽在 `WindowsSupportPolicy`，纯函数、可单测。新增版本只改内建表，
不要在其他地方再写一套 `StartsWith`。

### 13.8 远程 WMI 的结构性约束

- **每项检查独立兜底**：`CheckFirewall` 原来只 catch `ManagementException`，
  抛出别的异常（如 `UnauthorizedAccessException`）会让后面的 RDP 与共享检查
  全部不执行，外层只看到"整个主机失败"。现在统一走 `RunGuarded`，
  单项失败产出一条 Info 级「未能完成」。
- **`ConnectionOptions.Timeout` 是操作超时，不是连接超时**；连不上的主机可能卡很久。
- **`ManagementScope` 不实现 `IDisposable`**，不能 `using`；`ManagementObjectSearcher`
  与 `ManagementObject` 才需要。
- **读不存在的属性会抛 `ManagementException`**，不会静默返回 null。
  但 `Convert.ToInt32((object?)null)` **会**静默返回 0 —— 这类写法会把"读不到"
  变成 0 参与业务判断（旧代码 `fDenyTSConnections` 若真能读到 null 就会被判成
  "远程桌面已启用"）。凡是要参与判断的属性，用能区分 null 的转换函数。

### 13.9 扫描性能：并发数必须真的用上

`SecurityScanOptions.Concurrency` 定义了却**从未被任何代码读取**，
导致资产指纹按 12 个端口串行探测，一台不可达主机实测 24.09 秒（超时 2s × 12）。
100 台就是 40 分钟。

约定：端口级探测一律并发 + `SemaphoreSlim` 限流，且并发数取
`AppServices.Settings.Current.MaxConcurrency`（设置页那个值）。
结果按原始端口顺序聚合，不因并发而乱序。

**单测里不要用真实网络地址做"不可达"假设**：实测访问 `192.0.2.1`
（RFC 5737 规定不可路由）时，部分端口会被网络侧的 TCP 拦截设备接受连接，
导致测试结果与环境强相关。把探测函数做成可注入的，用桩测并发行为。

### 13.10 合规判定必须是三态，且阈值只能有一处

`PolicyGapService` 把 AD 体检结果对照 CIS / 等保基线。两个必须遵守的约定：

**1. 读不到 ≠ 符合**。原实现把所有"没找到告警"一律判为符合，于是权限不足读不到
域密码策略时，10 条基线在界面上全是绿色 —— 用户以为策略没问题，实际什么都没查到。
现在 `PolicyGapResult.Status` 是 `Passed / Failed / Unknown` 三态，`Passed` 属性
只在 `Passed` 时为 true。视图对 `Unknown` 用警告色单独标出，汇总行也单列条数。

判定"读不到"要用 `AdFinding.IsUnknown` 这个**机器可读标记**，不要靠标题字符串猜。
AD 侧 `UnknownFinding()` 产出的标题是「无法读取X」，而告警标题是「X仅为N位」，
两者的字符串形态不同，`StartsWith` 一类匹配必然漏掉前者。

**2. 基线阈值与 AD 告警阈值必须是同一个数字**。原来两边各写一套：
POL-03 要求历史 ≥24 次，AD 却在 <10 次才告警，于是 10~23 次被判定符合；
POL-04 要求阈值 ≤10 次，AD 在 >20 次才告警，11~20 次被判定符合。
现在阈值集中在 `PolicyGapService.Baseline*` 常量，测试直接断言这些数字。

另注意：`POL-10` 只对「**非约束**委派」判不符合。「配置了约束委派目标」是正常业务配置，
原实现用 `Contains("委派")` 匹配，会把它也算成不受限委派。

> 命名坑：`PasswordComplianceViewModel` 自身有一个字符串属性 `PolicyGapStatus`
> （用于界面提示），与枚举类型 `PolicyGapStatus` 同名。在该类里引用枚举必须写
> 完全限定名 `Models.PolicyGapStatus.Passed`，否则得到 CS1061。

### 13.11 DNS 查询：三个「看起来有结果、其实是错的」

`NetworkToolService` 的 MX / NS 查询走 DoH（`application/dns-json`）。有三处
不会崩溃、但结论是错的地方，都已在代码注释里标注，改动时不要退回去：

**1. `Answer` 数组必须按 `type` 过滤。**
DoH 返回的不只有所查类型，还夹着解析链上的 CNAME、DNSSEC 的 RRSIG 等。
实测 `www.github.com` 查 MX 会同时返回 `type=5 data=github.com.` ——
不过滤就会在界面上显示一条 `MX = github.com.`。
过滤掉的记录不要默默丢掉，用「说明」类别如实报条数，否则用户以为漏查。

**2. `Status=3` 是 NXDOMAIN，不是「查不到记录」。**
原实现两种都走「该域可能不收邮件」，等于把不存在的域名说成能查到。
现在 NXDOMAIN 单独报「域名不存在」；只有域名存在（有 A/CNAME 等其他记录）
才提示可能不收邮件。

**3. 超时抛的是 `TaskCanceledException`，它继承自 `OperationCanceledException`。**
原实现第一个 catch 就是 `catch (OperationCanceledException)`，于是超时被当成
用户取消向上抛，界面显示「查询已取消」——用户根本没点取消。
正确写法是给这个 catch 加 `when (cancellationToken.IsCancellationRequested)` 过滤，
让超时落到后面的 `catch (TaskCanceledException)` 分支报「查询超时」。

> 相关的编译限制：`catch (OperationCanceledException)` 和 `catch (TaskCanceledException)`
> 不能并列写在同一个 try 里（CS0160：上一个 catch 已捕获该类型），必须靠 `when` 区分。

### 13.12 输入校验：.NET 抛的异常类型不总是你以为的那个

这三个都是实测出来的，原实现只 catch 了「按理说该抛的」那个类型，
结果英文异常原文直接漏到状态栏：

| 输入 | 实际抛的异常 | 只 catch 它会怎样 |
|---|---|---|
| 主机名 >255 字符 | `ArgumentOutOfRangeException` | 原以为 `SocketException`，实际漏出去 |
| `abc:def:ghi`（HTTP 头查询） | `UriFormatException` | 原以为 `HttpRequestException`，显示出 "Invalid port specified." |
| `http://`、`http://[` | `UriFormatException` | 同上 |

现在 `ResolveAsync` / `QueryDnsAsync` 先用 `MaxHostNameLength`（255）拦长度，
`GetHttpHeadersAsync` 先用 `Uri.TryCreate` 校验并限定 http/https，
同时把 `UriFormatException` 作为兜底 catch。

注意 `ReverseLookupAsync` 不需要长度校验：它前面用 `IPAddress.TryParse` 卡住了
非 IP 输入，超长字符串进不到 `GetHostEntryAsync`。

### 13.13 CSV 导入必须按「记录」解析，不能按「行」

`HostTransferService.ExportCsv` 用 `Escape()` 把每个字段都包在双引号里，
并对内部双引号做 `""` 转义 —— 这符合 CSV 规范，**但换行没有处理**：
备注里带 `\n` 时，导出结果是一个跨行的引号字段。

而原 `ParseCsv` 用 `TargetListParser.ReadAllLines` 拿到物理行后逐行解析，
于是那条多行备注的**第二行会被当成一条新主机**：

```
"10.0.0.1","web01",...,"第一行
第二行,含逗号"
```

导入后得到两台主机，第二台的 IP 是「第二行」——垃圾数据入到主机库，
原备注也被截断。一次导出+导入就污染数据，且界面上看不出是导入造成的。

修法是 `JoinMultilineRecords`：用 `HasUnbalancedQuotes` 判断当前引号是否闭合，
未闭合就继续吞下一行（中间补 `\n`），凑成一条逻辑记录再交给 `ParseLine`。
文件被截断导致引号永不闭合时，把已读内容收成最后一条，不让整份文件静默丢弃。

配套约定：
- `ParseLine` 直接复用 `TargetListParser.SplitCsvLine`，两处不要各写一份；
- 解析逻辑抽成 `internal static ParseCsvLines(string[])`，测试不需要文件与数据库；
- 日期用 `TryParseExact` 白名单 + `yyyyMMdd` 紧凑格式（Excel 常见），
  不要用 `TryParse` 兜底：它把 `05/03/2026` 按不变文化解析成 5 月 3 日，
  与用户以为的 3 月 5 日相反，**日期歧义宁可判失败也不要猜错**。

> 一个我起初判断错的地方，记录下来避免再犯：以为 `File.ReadAllText(path, Encoding.UTF8)`
> 会把 BOM 当正文导致 JSON 解析失败。实测 `StreamReader` 默认 `detectEncodingFromByteOrderMarks: true`，
> 会跳过 BOM，两种写法读到的首字符都是 `[`。**BOM 不是问题**。真正要改的是
> `JsonException` 的原始消息（`LineNumber` / `BytePositionInLine`）会被调用方
> 直接弹进 MessageBox，需要包一层人话。

### 13.14 离线审计：三个让结论方向相反的地方

`OfflineAuditService` 解析 hashcat potfile 与 `账号,哈希[,明文]` 形式的 CSV。

**1. 排序方向反了。**
原实现 `OrderBy(entry => entry.Strength)`，而枚举是 `Unknown=0 < Critical=1`，
升序把「未破解」排在「极弱」前面 —— 表格首屏全是没破解出来的账号，
最需要处理的极弱口令被推到几十行之后。改用 `SeverityRank` 显式给风险权重
（Critical 0 → Strong 3 → Unknown 4），未破解的永远排最后。

**2. CSV 正则把含逗号的账号整行丢掉。**
账号段用 `[^,]+`，而 AD 的 CN 允许逗号（`Doe, John`），NTDSDumpEx 会原样输出
`Doe, John,<hash>,<clear>`。匹配失败后整行走不进任何分支 —— **账号与明文一起静默消失**，
统计条数偏小且无任何提示。改为 `(?:""[^""]*""|[^""])*?` 配合 `(?=,<hash>)` 前瞻，
让账号段吞到「后面紧跟哈希」为止；账号外层引号由 `NormalizeAccount` 去掉
（引号是 CSV 语法符号，不属于账号本身）。

**3. 去重必须用完整哈希。**
用 8 位前缀去重会在多账号场景碰撞（32 bit 空间），把不同记录误判成同一条，
统计偏小。对外只暴露 8 位前缀，但去重键用全量。

### 13.15 长文本列必须显式换行

`NetworkToolsView` 的「说明」列会显示超时原因、被过滤记录明细等长句。
`DataGridTextColumn` 默认不换行，超出列宽的内容直接被裁掉 ——
用户看到的是「DNS 服务在 10 秒内未…」，正好丢掉最关键的后半句。

长文本列要加 `ElementStyle` 设 `TextWrapping="Wrap"`；
固定宽度的短列（如「结果」）则用 `TextTrimming="CharacterEllipsis"` + `ToolTip`
兜底，避免 MX 记录这类长主机名被硬截断后无从查看。

`HttpClient` 通过 `internal NetworkToolService(HttpClient)` 注入，测试用假
`HttpMessageHandler` 驱动，不依赖真实网络。

### 13.16 服务指纹：解析逻辑必须可单测，偏移写错只会静默失效

`ServiceFingerprintService` 在扫描时对已开放端口抓 banner，推断系统与服务版本。
这类逻辑的失效**不会抛异常**，只会让「系统类型」列显示错值，因此每条判定都抽成
`internal` 纯函数并钉住（`ParseSshBanner` / `ClassifySshSystemType` / `DetectDistro` /
`IdentifyWebProduct` / `DescribeSmbDialect`）。

已经踩过的坑，改动时不要退回去：

- **SMB 报文不要自己再写一份**。初版自己实现 `BuildSmb2Negotiate`，结果漏了 SMB2 头的
  StructureSize、且在越界偏移（包长 104、写在 112）写方言，直接把 445 探测变成抛
  `IndexOutOfRangeException`；更糟的是它**冒出去中断了整轮扫描**。现在统一复用
  `ExposureScanner.BuildSmb2Negotiate()` 与 `IsSmb2NegotiateResponse()`。
  dialect 在协商体 `+4/+5`，`+2/+3` 是 SecurityMode——写成后者不会报错，只会显示
  `SMB 0x0003` 这类无意义的值。
- **SSH 注释段必须参与判定**。正则只取 `\S+` 会丢掉 `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1`
  里的 `Ubuntu-...` 与 `for Windows`，导致发行版永远识别不出来、
  Windows 的 OpenSSH 被判成 Linux。正则要带可选的 `comments` 分组。
- **dropbear 要归「网络设备」而不是 Linux**。一台路由器同时开着 22（dropbear）和
  23（Telnet），按端口顺序第一个命中的是 SSH，直接采用就会把路由器显示成 Linux 服务器。
  `ResolveSystemType` 的优先级是：RDP（最确定的 Windows 证据）> 网络设备指纹 > 其余指纹 > 端口推断。
- **单个端口的探测异常必须兜底**。`ProbeAsync` 除了捕获 Socket / IO / 取消异常，
  还要有 `catch (Exception)` 兜底并 `Debug.WriteLine`——指纹只是补充信息，
  不能因为解析意外把整台主机丢弃。静默吞掉会让同类 bug 永远发现不了。

### 13.17 系统类型只能是固定取值

`HostInfo.SystemType` 写进分组页的「系统」筛选下拉框，而下拉框的选项来自
`SystemTypes.All`（未知 / Windows / Linux / 网络设备 / 其他）。
指纹探测若把产品名（如「VMware ESXi」「Nginx」）直接塞进 `SystemType`，
筛选框会多出一堆只出现一次的脏选项。**产品名一律写进 `Detail` / `Fingerprint`**，
`SystemType` 只允许取那五个值。

### 13.18 指纹明细不落库，详情窗口必须能退回摘要

`HostInfo.Fingerprints`（结构化明细，含原始 banner）只在本次扫描的结果对象里存在，
落库的只有拼好的 `Fingerprint` 摘要字符串（`" | "` 分隔）。原因：指纹是"扫描那一刻的样子"，
存成多行结构会让 schema 变复杂，而摘要足够展示在列表里。

**但详情窗口不能因此报「未采集」**——从数据库读回的主机只有摘要，
此时要把摘要按 `" | "` 与 `" / "` 拆成条目展示，并如实把原始 banner 留空
（不能用摘要冒充原始数据）。`HostDetailWindow.BindFromSummary` 负责这条退路。

### 13.19 双击事件不要用 CanExecute 判断

```csharp
// 错误：SelectedItem 到 ViewModel 的绑定同步是异步的（排到 Dispatcher 队列），
// 紧接着的 CanExecute 读到的仍是旧值，双击会静默不响应。
DgHosts.SelectedItem = row.Item;
if (viewModel.ShowHostDetailCommand.CanExecute(null)) { ... }

// 正确：把行对象直接作为命令参数传入，命令内部 ??= SelectedHost 兜底
viewModel.ShowHostDetailCommand.Execute(row.Item);
```

### 13.20 WPF 控件有线程亲和性，测试里要在 STA 线程内读完再断言

`HostDetailWindow` 在 `StaTestContext` 的 STA 线程上创建，若把窗口实例返回到测试线程
再读控件，会抛 `The calling thread cannot access this object because a different thread owns it`。
正确做法：在 `StaTestContext.Current.Invoke(...)` 内**一次性读出所有需要的控件值**
成快照对象，测试线程只对快照断言。

另外 UIA 的输入注入在这个项目上不可靠：`mouse_event` 合成输入**不会**生成
`WM_LBUTTONDBLCLK`（WPF 的 `MouseDoubleClick` 依赖 `ClickCount == 2`），
`PostMessage` 发该消息也不被 WPF 的输入系统接受；`InvokePattern` 对扫描页按钮有效、
对分组页按钮无效。因此**交互行为不要依赖 UIA 验证**，改为单测覆盖窗口的数据填充。

### 13.21 漏洞库：必须离线比对，且大文件必须流式解析

**为什么不能用在线 API**：查询 `services.nvd.nist.gov/rest/json/cves/2.0?cpeName=...`
会把「产品名 + 版本号」作为查询参数发出去，等于把内网软件清单完整外泄。
`VulnDatabaseService` 只**下载**公开 feed，请求里不含任何内网信息，比对全程在本机完成。

**feed 必须流式解析**。NVD 单年 feed 实测：压缩 50 MB、**解压 591 MB**。
早期版本用 `JsonDocument.ParseAsync(stream)` 整体载入，DOM 展开后占用 2~4 GB 内存，
扫描期间足以让机器卡死；而且当时设的 256 MB 上限会让整年同步直接失败。
现在用 `JsonArrayElementSplitter` 逐个提取数组元素，内存占用只与单个 CVE 大小有关。

`JsonArrayElementSplitter` 的状态机有三个必须处理对的陷阱（都有单测钉住）：

- 字符串里的括号不算嵌套：`{"text":"a } b { c"}` 的 `}` 不能当成对象结束；
- 转义引号不结束字符串：`"he said \"hi\""`；
- **属性名定位不能用"逐字节匹配 needle"**——那样在字符串内部也要维护匹配进度，
  中途失配要回退，状态机极易写错（初版就因此一个元素都切不出来）。
  正确做法：在字符串之外遇到引号时**收集整个字符串内容**，结束时与目标名比较。

**CPE 字段不能直接 `Split(':')`**。厂商名含冒号时 NVD 写成 `foo\:bar`，
朴素分割会切成两段导致 vendor/product 错位、比对永远命中不了。
要按「未转义的冒号」分割。

### 13.22 一条 CVE 的多个版本区间必须能并存

`VulnEntries` 的唯一约束是**复合键** `(CveId, Vendor, Product, VersionStart, VersionEnd)`，
不是 `CveId` 单列。

一条 CVE 常对应多个受影响产品/版本区间，存成多行才能正确比对。
早期版本用 `CveId TEXT NOT NULL UNIQUE` + `ON CONFLICT(CveId) DO UPDATE`，
后写入的区间覆盖前面的——**实测 20 万条解析结果只剩 10 万条，且随机丢掉一半区间**。
这类丢失不会报错，表现是「库看起来有数据，但比对命中不全」。

SQLite 不能 ALTER 去掉列级 UNIQUE，迁移只能重建表。
`RebuildVulnTableIfLegacyUnique` 的判断有个坑：遍历唯一索引时
**不能遇到自己的复合索引就 `return false`**，必须把所有索引看完——
表上可能同时存在旧单列 UNIQUE 与新复合索引。

### 13.23 `Modifiers` 的 XAML 语法不接受逗号

```xml
<!-- 错误：运行时抛 NotSupportedException「ModifierKeys"CONTROL,SHIFT"无法识别」，程序起不来 -->
<KeyBinding Key="V" Modifiers="Control,Shift" .../>

<!-- 正确 -->
<KeyBinding Key="V" Modifiers="Control+Shift" .../>
```

这是**运行时**错误（XAML 编译期能过），表现为启动即崩、错误窗口标题是
「InnerConnect 发生错误」。改快捷键后务必实际启动一次。

### 13.24 页签索引集中在 TabIndexes

主窗口页签索引在四处被引用：`MainWindow.xaml` 的 TabItem 顺序、`MenuViewModel` 的视图菜单、
`MainViewModel` 的嵌入 RDP 跳转、首页卡片的跳转目标。分散写死时加一个页签就要全库搜，
漏一处就出现「点菜单跳到别的页」——不报错，但行为完全错位。

所有索引统一取自 `Core/TabIndexes.cs`，新增页签只改那里与 `MainWindow.xaml`。

**新增页签不要插在中间**：那会让现有 `Ctrl+1~0` 的映射整体后移，破坏用户已形成的肌肉记忆。
新页签放末尾，用独立快捷键（漏洞库用的是 `Ctrl+Shift+V`）。

### 13.25 漏洞比对的准确性边界（宁可漏报不可误报）

指纹 → 漏洞库的比对有三处会给出错误结论的地方，都必须如实标注而不是掩盖：

**1. banner 名与 CPE 名对不上，必须有映射表**
- `nginx/1.24.0` → CPE product 是 `nginx_open_source`（vendor=**f5**），**库里没有纯 `nginx`**
- `Apache/2.4.52` → CPE product 是 `http_server`（vendor=apache）
- `Microsoft-IIS/10.0` → CPE product 是 `internet_information_services`

直接拿 banner 名去查库会「永远查不到」。而 `http_server` 在库里有
**oracle / apache / ibm 三个厂商**，不带 vendor 匹配会把 Apache 的漏洞报给 Oracle HTTP Server。
因此匹配必须用 `(vendor, product)` 组合。

**2. Windows 的 build 修订号扫描拿不到**
NVD 的区间用完整版本（`10.0.17763.9376`），WMI 只能给 `10.0.17763`。
此时会判为命中，但**无法区分「已打补丁」与「未打补丁」**——
`VersionComparer.IsTruncatedAgainst` 检测这种情况，命中必须标记 `IsReliable = false`
并在报告里写明原因。实测 Windows Server 2019 的 2991 条命中全部属于这种情况。

**3. 发行版会 backport 补丁**
Ubuntu 的 `8.9p1-3ubuntu0.1` 可能已修补但版本号仍是 `8.9p1`。
映射只做名字转换，不判断补丁状态；命中一律标注「需人工确认」，**不能直接判为高危**。

**版本比较的三条规则**（`VersionComparer`）：

- 按 `.` 分段逐段**数值**比较（字符串比较会把 `10.0.0.10` 排在 `10.0.0.9` 前面）；
- 数字相同则有字母后缀的更新（`8.9p1` > `8.9`，补丁号更高）；
- 形态不认识（pre-release 标记 alpha/beta/rc/pre/dev/snapshot）返回
  `VersionMatchResult.Inconclusive`，上层当作**不命中**。

### 13.26 SSH 摘要与原始 banner 格式不同，必须分开解析

落库的指纹摘要是 `SSH 2.0 / OpenSSH 8.9p1 / Ubuntu`（空格 + `/` 分隔），
原始 banner 是 `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1`（连字符 + 下划线）。

`FromSshBanner` 的正则要求 `^SSH-[\d.]+-`，拿摘要去套**一个标识都提取不出来**
（实测从数据库读回的主机提取到 0 个）。必须用 `FromSshSummary` 处理摘要格式。

同理，`OpenSSH_for-Windows_SERVER_9.5` 的版本号在**末尾**而不是第一个分隔符后，
`ExtractVersion` 要按 `_` / `-` 切开取「最后一个以数字开头的段」。

### 13.27 漏洞比对的结论必须降级并标注，且「没比对」不能显示成「没问题」

`VulnScanScanner` 的三条硬性约定：

**1. 不可靠命中降一级，最低降到 Low**

```csharp
if (!match.IsReliable && severity > SecuritySeverity.Low)
{
    severity -= 1;
}
```

降到 Info 就失去意义（用户会直接忽略），不降级则会让用户按 CVSS 分数去修一个
可能根本不存在的漏洞。标题要带「（需人工确认）」，建议文案要明确写「**需人工核实**」。

**2. 库为空时必须产出「未执行比对」的提示**

漏洞库需要先同步（体积大、需要外网）。库为空时若静默通过，
用户会看到「未发现风险」——那是把「没查过」呈现成「没问题」，
与登录审计静默截断同一类错误。必须产出一条 Info 级说明。

**3. 三种「无法比对」的情形都要如实说明**

- 目标不在资产库 → 「主机不在资产库中，无法比对」
- 主机没有指纹 → 「没有可用的服务指纹，无法比对」
- 指纹认不出产品 → 同上（并说明可能是自研服务）

漏洞比对依赖主机库里**已有的**指纹（终端扫描时采集），不在检测时现场重抓 banner：
安全检测的「资产指纹」模块只探端口不抓 banner，现场重抓会拖慢整轮且与主机库不一致。

**报告里必须写明准确性边界**：数据源表要显示漏洞库的条目数与最后同步时间
（库越旧，「没命中」越不能说明「没漏洞」），安全检测章节要统计「需人工确认」的条数。

### 13.28 RDP 网关：共享网关库，连接时选，默认不用

网关是**共享资源**——同一台网关后面可能挂着几十台机器。所以：

- 网关存在 `RdpGateways` 表里（可复用的命名条目），在「工具 → RDP 网关设置」维护；
- **主机不绑定网关**；连接时挑一个，**默认不使用网关**（直连）；
- 设置页里那个全局网关已删除（`AppSettings` 里的 5 个字段也删了）；
- 旧设置里的那个网关由 `ConfigMigration` 搬进网关库——**搬进去但不自动启用**。

三处最容易出错的细节（都写错了不会报错，只会「看起来直连、实际绕网关」）：

1. **连接窗口的下拉框第一项必须是「不使用网关」**。
   曾经直接把网关库灌进下拉框并 `SelectedIndex = 0`，
   结果库里的第一个网关被默认选中并自动勾上「使用网关」——
   用户没选也走了网关。改用 `RdpGatewayChoice`（`IsNone` 表示「不选」）来区分。
2. **「使用方式」必须一路带到连接参数**（`RdpGatewaySettings.UseDetectMode`）。
   漏了它，「按服务器设置自动判断」就变成「一定走网关」——服务器没要求也被硬塞一层。
3. **模式存枚举名**（`Always` / `Detect`），不存本地化显示文本，
   否则换个语言就解析不出来，用户的设置会「自己变回去」。

**凭据窗口里的网关是「引用」，不是「设置」**（用户明确要求）：

- 网关**只能从网关库里选**，窗口里没有直接填写地址的地方；
- 没选网关时，网关那一块**下面整块不显示**（下面全是网关库里的值，没有网关就没有内容）；
- 选中的网关，其地址、账号、域、「共用账号」都是**只读**；
  允许临时改的话，同一个网关在不同机器上连出来行为就不一样、出了问题很难查；
- 只有**网关密码**可以输入——它根本不落在网关库里（设置文件是明文的）。

**所有 RDP 入口走同一条路**：分组页「RDP 连接」、远程连接页表格「RDP」、
双击主机后详情窗口里的「RDP」，都弹同一个凭据窗口。
（详情窗口里的 RDP 原来走的是外部 mstsc，与分组页不一致，已统一。）
SSH 同理：三处都走内置（凭据窗口 + 内嵌终端），外部 ssh 只剩远程连接页的「外部」按钮。

**连接入口按系统类型显示**（用户明确要求）：

- 选中的主机是 **Windows** → 不显示 SSH；
- 选中的主机是 **Linux** → 不显示 RDP；
- 端口没开的同样不显示（系统类型只是第二道筛子）；
- 系统类型「未知」时两个都显示——猜不出来就都留着。

三处入口都要照这个规则来：分组页工具栏（按 `SelectedHost`）、
远程连接页表格（按行的 `HostInfo`）、主机详情窗口（按该主机）。
`HostInfo.IsWindowsSystem` / `IsLinuxSystem` 是唯一判据，
`SystemType` 变化时要发通知，否则按钮显示会停在旧值上。

> **测绑定要真的挂到窗口上**：离屏的 `UserControl` 里绑定不会生效
> （`BindingExpression.Status` 是 `Unattached`），
> 断言 Visibility 会假失败。做法是塞一个 `Left = -4000` 的离屏 `Window` 里 `Show()`。

### 13.29 详细资产扫描：走 PowerShell，不要直接调 WMI

分组页右键「资产详细扫描」→ 登录目标机器读硬件 / 系统 / 软件，结果存库并显示在详情窗口。

**为什么不用 WMI 直连**：WMI 直连走的是 DCOM/RPC，很多机器的防火墙默认挡着，
表现是「RPC 服务器不可用」——连接在读到任何数据之前就断了。
PowerShell 的 `Get-CimInstance -ComputerName` 会自己挑协议（DCOM 不行就试 WinRM），
而且两条路都不通时，它的报错比裸 WMI 清楚得多。
脚本内嵌在 `Services/AssetScanScript.cs`（不落成外部文件，发布时不会缺）。

**四个必须记住的坑**（都是实测踩出来的）：

1. **`return` 后面跟命令要加括号**：写成 `return Get-CimInstance -ClassName $x`
   会被当成返回字符串，脚本直接解析报错。
2. **没给账号时不能传 `-Credential`**：传空值会让 PowerShell 转去交互式询问账号密码，
   后台跑就**永远等下去**（表现为「扫描卡住不动」）。
   同理，脚本文件必须存成 **UTF-8 带 BOM**——Windows PowerShell 5.1 按 ANSI 读无 BOM 的文件，
   中文注释变乱码，解析失败。
3. **超时必须显式收紧**：`Invoke-Command` 连不上时默认会等很久，
   要配 `-SessionOption (New-PSSessionOption -OpenTimeout 10000 -OperationTimeout 20000)`，
   C# 侧还要再加一道硬超时并杀掉进程。
4. **凭据走环境变量，不走命令行**：命令行是本机任何进程都能读到的
   （进程列表会显示完整命令行）。

另外两条约定：

- **读不到 ≠ 没有**：某一段读失败要写进 `HostAssetProfile.Warnings`，
  不能静默丢弃——否则用户会以为这台机器没装软件。
- **值不翻译、标签才翻译**：库里存稳定的 Key + 原样读到的事实，
  显示时用 `LocalizationAssets.Label(key)` 映射成中文/英文标签。

两条路径的分工：

| 路径 | 硬件 / 系统 | 已安装程序 |
|---|---|---|
| WinRM（脚本跑在目标机上） | 读到 | 读到（读的是目标机自己的注册表，身份天然正确） |
| DCOM（脚本跑在本机） | 读到 | 读不到 → 由 C# 用 `StdRegProv` 补 |

补软件清单用的 `StdRegProv` 有两个细节：

- 带凭据取远程 `StdRegProv` 只有一种写法（`ManagementClass` 的构造函数里
  只有「scope + 相对路径」能带 `ConnectionOptions`）：
  `new ManagementClass(scope, new ManagementPath("StdRegProv"), null!)`。
  用 `ManagementObject`（对象路径）会抛 `ArgumentOutOfRangeException`。
- `EnumKey` 一次返回**全部**子键名（输出参数 `sNames` 是字符串数组，
  不是文档里说的「第一个」），之后逐个读 `DisplayName`/`DisplayVersion`。

**漏洞库种子（seeds）**：发布包里带一份漏洞库数据（`Assets\seeds\vuln-seed.sqlite.gz`，约 19 MB），
用户装好就有数据可用，不用自己下 2 GB 的库。

- **种子就是漏洞库那个 SQLite 库，但只留漏洞表**：资产、设置、凭据、日志、报告一概没有——
  那些是运行数据，属于使用者自己的东西。
- 种子与同步写进同一张表，复合唯一键（CveId + 厂商 + 产品 + 版本区间）保证不重复。
- 导出只留**能参与比对**的条目（厂商或产品非空）：被 NVD 撤回的 CVE 永远匹配不上主机。
- 首次启动时后台导入（库里空着才导），导入失败不影响启动——漏洞库可以从 NVD 同步。
- 生成方式：`InnerConnect.exe --export-vuln-seed [输出路径]`。

**两个必须记住的坑**：

1. **导出/导入的 SQLite 连接要 `Pooling = false`**：Microsoft.Data.Sqlite 默认 pooling，
   连接 Dispose 之后文件句柄还留在池里，后面压缩/删除这个文件就报「被另一个进程占用」。
2. **`StreamVulnEntries` 的 SELECT 必须带上 `Id` 列**：`ReadVulnEntry` 按列名取 Id，
   少一列直接抛 `ArgumentOutOfRangeException`。

发布脚本里，种子是**明确放行**的唯一文件（`$allowedFiles`），
其余运行数据照旧禁止——`ReleasePackagingTests` 把「只允许一个文件」钉死了。

**「外部」按钮按机器类型选客户端**：`RemoteViewModel.ResolveExternalKind`——
Windows 起 mstsc（RDP），Linux 起 ssh，系统类型认不出来时才沿用快速连接面板里选的类型。
之前一律用面板里选的类型（默认 RDP），于是 Linux 机器点「外部」会起 mstsc——
连不上，用户只会以为机器有问题。

**点主机那行的「外部」只传 IP 地址**（用户明确要求）：端口由客户端自己按协议默认来
（`RemoteConnectionService.ExternalDefaultPort`：RDP 3389 / SSH 22 / Telnet 23）。
主机记录里的端口只是「扫出来/填进去的」一个值，照抄给外部客户端反而可能连错。
快速连接面板里**用户自己填的端口仍然照用**（`Connect(address, kind, port)`）。
审计里记的端口要和外部客户端真正连的那个一致：只传 IP 时记默认端口，
否则日志里的端口和实际连的端口对不上。

**外部 ssh 必须显式放开 ssh-rsa**：`RemoteConnectionService.BuildSshCommand` 里带
`-o HostKeyAlgorithms=+ssh-rsa`。老设备（路由器、交换机、旧版 Linux）只提供
ssh-rsa（SHA-1）主机密钥，OpenSSH 8.8 之后默认不再接受，直接报
`no matching host key type found. Their offer: ssh-rsa`——连都连不上，谈不上认证。
`+` 是追加不是替换，新设备的算法照旧优先。
内置连接（SSH.NET）实测不受影响：它与只提供 ssh-rsa 的设备能正常握手，
失败会停在认证阶段而不是密钥协商阶段。

网关属性在 `IMsRdpClientTransportSettings*`（2/3/4 逐版增加凭据与预认证），
**不在 `IMsRdpClientAdvancedSettings`**。取值方式与第 4 条同源：
`client.TransportSettings` 返回旧接口，需按版本逐个尝试转型，不能 `ocx as ...`。
`GatewayUsageMethod`：0=不使用、1=始终使用、2=自动检测、3=默认。

证书导入有两个入口（网关设置窗口、连接窗口），**共用 `CertificateImportHelper`**，
不要各写一遍。

### 13.30 表格列头：按列对象绑定，不要按列序号

`DataGridColumn` 不在可视化树里，`{DynamicResource}` 对列头无效——
切换语言后列头仍是旧语言。解决办法是把列头登记到 `LocalizedColumns`，
由它在语言切换时统一重设。

**登记必须按列对象（`DataGridColumn`），不能按列序号（int）。**

序号绑定的坑已经踩过一次：分组页主机表的第 0 列是勾选框，
序号表却从 IP 开始写，于是**整张表的列头右移一格**——
「IP 地址」顶在勾选框上、同时出现两个「备注」列，
而且**不会报任何错**。端口扫描页也有一模一样的错位。

改成按列对象绑定后，加列、换序都不会再错位。

XAML 里给列起名字（`x:Name="ColIp"`），代码里：

```csharp
LocalizedColumns.Bind(DgHosts, new[]
{
    new LocalizedColumns.Binding("L.Groups.Column.Ip", ColIp),
    ...
});
```

新增表格时用 `tools/add_localized_columns.py` 生成登记代码，
它直接从 XAML 读出每列的资源键与位置，序号错不了。

> 脚本只在「视图的 .xaml.cs 里还没有 `LocalizedColumns.Bind`」时生效；
> 已经手工维护过的四个视图（分组 / 终端扫描 / 端口扫描 / 远程连接）不在脚本范围内。

### 13.31 列头与单元格的长文本：截断 + 悬停显示全文

DataGrid 的列头与单元格默认都是**直接裁掉**超出部分的内容。
英文的 "Service fingerprint" 在 180px 的列里会被截成 "Service fingerpr"，
用户根本看不出那一列是什么；安全检测页的「证据」「处置建议」是整句话，
被裁掉等于没显示。

两条约定：

- **列头**用主题里的 `ColumnHeaderText` 模板（`HeaderTemplate="{StaticResource ColumnHeaderText}"`）。
  **不要**图省事在 `GridColumnHeader` 样式上全局设 `ContentTemplate`——
  分组页勾选列的表头是一个 `CheckBox`，全局套模板会把它变成 TextBlock，
  显示成 `System.Windows.Controls.CheckBox Content: IsChecked:False`，
  「全选」功能直接消失。
- **单元格**用 `GridCellText` 样式（`ElementStyle="{StaticResource GridCellText}"`）。
  它绑定的是 TextBlock 自己的 `Text`，所以每一列不必各写一遍绑定路径。

> 截断只影响显示，`TextBlock.Text` 里仍是完整内容——提示框因此可以直接绑自己。

### 13.32 搜索框：统一用 SearchBox 样式，别再手搓

六个列表页都有搜索框。统一用主题里的 `SearchBox` 样式：

```xml
<TextBox Style="{StaticResource SearchBox}"
         core:PlaceholderService.Placeholder="{DynamicResource L.Groups.Filter.SearchHint}"
         Text="{Binding SearchText, UpdateSourceTrigger=PropertyChanged}"/>
```

- WPF 的 `TextBox` 在 .NET 8 上**没有** `PlaceholderText` 属性，
  占位提示是本项目自己的附加属性 `PlaceholderService.Placeholder`。
- 样式里带矢量放大镜图标（不要再用 🔍 emoji：Windows 上会渲染成彩色字形，
  且不同系统显示不一致）。
- 样式同时置 `PlaceholderService.IsSearchBox = True`，
  主窗口的 **Ctrl+F** 就是靠这个标记在当前页里找搜索框的——
  新增搜索框只要用这个样式，就自动支持 Ctrl+F，不用另行登记。

### 13.33 状态栏的忙碌指示

状态栏原来永远显示绿点加「就绪」——跑 AD 体检、生成 PDF、同步漏洞库时也是「就绪」，
用户会以为程序卡死了。

耗时操作开头占一个忙碌名额：

```csharp
using Core.AppEvents.BusyScope _busy = Core.AppEvents.EnterBusy();
```

`AppEvents` 内部是**计数**不是布尔：几个操作可能重叠，
用布尔的话先结束的那个会把标志清掉，另一个还在跑，状态栏却又显示「就绪」。

### 13.34 全屏折叠标签栏依赖模板里的 `HeaderPanel` 命名

全屏远程桌面靠 `MainTabs.Template.FindName("HeaderPanel", MainTabs)`
折叠标签栏。`Themes/Controls.xaml` 的自定义 TabControl 模板里，
页签容器**必须**起名 `HeaderPanel`；没起名时 `FindName` 返回 null，
折叠全屏会**静默跳过**——标签栏留在全屏画面上方，
而全屏的整个目的就是「只剩远程画面」。

改动 TabControl 模板时别把这个名字弄丢。

### 13.35 空状态、长窗口与危险操作

- **两张主机表（分组页 / 远程连接页）必须有空状态**。
  只留一张空表格时，新装程序的用户看到的是一块带边框的空白，
  分不清是「没有数据」还是「界面坏了」。
  空状态要说清楚下一步做什么。
- **窗口内容可能超屏时要能滚，操作按钮固定在底部**。
  主机详情窗口原来 `SizeToContent="Height"` + 六张卡片直排且没有滚动容器，
  屏高不够时底部的「编辑 / 关闭」被顶出窗口——既关不掉窗口也点不到按钮。
- **危险操作按钮要有 ToolTip，说明「删了什么」**。
  按钮上只有「删除」两个字，用户只能先删了再说。

### 13.36 数据目录：程序目录可写就用程序目录，否则用用户目录

程序把配置、资产库、审计日志、报告、口令字典都放在**程序目录**下——
好处是「整个文件夹拷走就是完整备份」。

但**「为所有用户安装」会把程序装进 `C:\Program Files`**，普通用户在那里没有写权限：
配置与数据库存不下去，程序要么起不来，要么每次都像丢了设置。

所以规则统一在 `Core/AppPaths.cs`：

| 情况 | 数据根目录 |
|---|---|
| 程序目录可写（免安装、每用户安装） | 程序目录（保持旧行为：文件夹即备份） |
| 程序目录不可写（装在 Program Files 下） | `%LOCALAPPDATA%\InnerConnect`，**每用户一份** |

**只读的程序内容**（内置终端资源 `Assets\terminal`、文档 `docs`、漏洞库种子）
始终从程序目录取，不跟着数据根目录跑——否则「免安装文件夹整体拷贝」就失效了。

判断「能不能写」要**真的落一个临时文件再删掉**：
只看目录存在、或用属性判断权限，在「装了但没写权限」「ACL 拒绝」「只读卷」
几种情况下都会判错。

> 新增数据目录时，**不要**再直接用 `AppDomain.CurrentDomain.BaseDirectory`，
> 一律走 `AppPaths`——否则装成全机器版时那个目录会写不进去。

### 13.37 MSI 安装包：几个会让「装不上」的地方

安装包在 `installer/`（WiX v6）。这一节记的都是实测踩过的坑。

**一、对话框链必须用 `EndDialog Value="Return"`，不能用 `NewDialog`。**

`Show` 动作是一个序列步骤，**它的对话框会挡住序列**。
用 `NewDialog` 串起来的对话框链**不会推进序列**——整条链仍然算第一个 `Show` 动作。
于是链条一结束（`EndDialog Return`），序列就走到**下一个 `Show` 动作**，
把用户刚走过的对话框又弹一遍：向导无限循环，最后以 1602（用户取消）收场。

所以：向前一律 `EndDialog Value="Return"`；`NewDialog` 只用在「取消确认」上。

**二、`ProductCode` 必须由版本号推出来，不能用随机 GUID。**

WiX 默认生成随机 `ProductCode`。同一个版本重新构建出来的包 `ProductCode` 就变了，
`MajorUpgrade` 会把「上一个自己」当成旧版本卸载——而那个旧版本可能装在另一个位置
（每用户 / 全机器），卸载失败，安装以 1715（"无法安装此升级程序"）收场。

按版本推出来之后：同版本重装是「维护」（修复 / 卸载），跨版本才是「升级」。

**三、WiX v6 的 `[!StringId]` 机制解析出空串。**

`.wxl` 里的字符串 + 控件里写 `[!Id]`，在 WiX v6 上控件文字与窗口标题**全变空**——
安装向导连标题都没有。现在改成构建前用 `installer/tools/apply_strings.py`
把文案替换进 `.wxs`，文案仍然只放在 `.wxl` 里（翻译只动那两个文件）。

**四、标准目录在双用途包里一律解析成「全用户」位置。**

`ProgramMenuFolder` / `DesktopFolder` 在双用途包里指向
`C:\ProgramData\…` 与 `C:\Users\Public\Desktop`。
「仅当前用户」那一路要自己写显式路径（`%AppData%\Microsoft\Windows\Start Menu\Programs`），
否则普通用户没有写权限，**装不上**。

**五、CheckBox 必须写 `CheckBoxValue`。**

MSI 的 CheckBox 勾选时把 `Property` 设成**控件的 Value**；
不给 `CheckBoxValue` 那个值是空的，`DESKTOPSHORTCUT = "1"` 永远不成立，
桌面快捷方式就永远不生成。

**六、「已经装过了」的入口要自己做。**

MSI 自带的维护模式要靠内置界面才触发；本项目自带界面，所以用注册表里的安装标记判断，
首屏换成「修复 / 卸载」：修复走标准的 `REINSTALL`/`REINSTALLMODE`，
卸载走 `REMOVE=ALL`（功能项被移除，等于卸载），不需要任何自定义动作。

> 已经装过再跑一次安装包，MSI 会以 1302 拒绝，除非给出 `REINSTALL`——
> 所以「已安装」这件事本身就要触发 `REINSTALL`，不只是点了「修复」才触发。

### 13.38 安装作用域：必须在 CostFinalize 之前定下来

「仅当前用户 / 为所有用户」这个选择，以前两个选项装出来是**同一个目录**——
用户以为选了没用。根因有三层，缺一不可。

**一、`Scope="perUser"` 的包根本不能装成全机器版。**

包改成**双用途包**（不写 `Scope` 属性），MSI 才允许 per-user / per-machine 两种作用域。

**二、作用域要在 `CostFinalize` 之前定下来。**

`CostFinalize`（序列 1000）是客户端结算成本、**解析目录**、决定安装模式
（per-user 还是 per-machine，也就是注册表写哪个 hive、快捷方式落哪）的时刻。
用户在那之后选什么都不算了。

所以「安装选项」页排在**序列 950**，而不是原来的 1297。
而且 MSI 把 `Before="CostFinalize"` 的动作排在 **994~999**，
所以对话框还要排在这些动作**之前**（950 < 994）✓。

**三、`SetDirectory` 用不了，只能用 `SetProperty`。**

WiX v6 的 `<SetDirectory>` **没有** `Before`/`After`/`Sequence` 属性，
只能待在默认序列 1500——那已经是 `CostFinalize` 之后，目录早定死了。

`<SetProperty>` 是 type 51 动作，可以排在 `CostFinalize` 之前；
把 `INSTALLFOLDER` 设成绝对路径，正是 Windows Installer 换安装目录的做法：

```xml
<SetProperty Id="INSTALLFOLDER" Action="SetInstallFolderMachine"
             Value="[ProgramFiles64Folder]InnerConnect"
             Before="CostFinalize" Sequence="both"
             Condition="INSTALLSCOPE = &quot;1&quot;" />
```

条件里用 `INSTALLSCOPE`（用户的选择）而不是 `ALLUSERS`：
两者由同批动作设置，谁先谁后不确定。

**四、已经装过的时候不要碰 `ALLUSERS`。**

修复一台按「为所有用户」装好的机器时，`ALLUSERS` 必须保持 1。
条件里加上 `NOT (ALREADYINSTALLED_USER OR ALREADYINSTALLED_MACHINE)`。

**五、安装标记要写两处。**

per-user 装到 `HKCU\Software\InnerConnect`，per-machine 装到 `HKLM\Software\InnerConnect`，
两处都搜——只看一处的话，管理员装了全机器版之后，
另一个用户再跑安装包会当成没装过，然后撞上 1638。

两个搜索**刻意分成两个属性**：合成一个的话，
一个搜索失败会把另一个找到的值清掉。

### 13.39 安装向导的界面：三个反直觉的地方

**一、文字样式的语法是 `{&样式名}`，不是 `[样式名]`。**

官方文档写的是「prefix with {style} or {&style}」，实测**只有带 & 的那种**被认出来：

| 写法 | 结果 |
|---|---|
| `Text="AAA"` | 默认字体 |
| `Text="[DlgBody]AAA"` | 方括号被当成**属性引用**，属性不存在就替换成空串——样式等于没写 |
| `Text="{DlgBody}AAA"` | 花括号原样显示 |
| `Text="{&DlgBody}AAA"` | **正确**：前缀去掉，字号/字体/粗细都生效 |

`.wxs` 里 `&` 要写成 `&amp;`。
`apply_strings.py` 的正则因此要匹配 `\{&amp;xxx\}`。

`DefaultUIFont` 属性指向一个样式名后，**没有**样式前缀的控件
（按钮、单选框、复选框）也会用它——整个界面的字体才统一。

另外 WiX v6 的 `<TextStyle>` **不接受** `Color` 属性（v3 有）。

**二、Text 控件不会自动折行。**

一行放不下，文字直接画到控件外面，被对话框右边缘切掉（不是折行）。
所以每段正文都必须**手工排版换行**。
文案由脚本按控件宽度自动折行（`installer/tools/apply_strings.py` 的同款算法），
改文案后跑一遍宽度检查。

**三、WiX v6 的 `<Control>` 没有 `Condition` 属性。**

想按条件显示/隐藏控件，只能改用别的方式
（本项目用两个控件分别写两条作用域的安装路径，靠并排摆放区分）。

### 13.40 对话框尺寸与行高（实测）

对话框统一 **769 x 577**（4:3，约 800 物理像素高，横向宽于高）。

DLU（安装程序单位）在 96 DPI 下约等于 1 个逻辑像素，实测行高：

| 字号 | 行高 | 用途 |
|---|---|---|
| 16 号 | 40 DLU | 页面标题 |
| 12 号 | 30 DLU | 分节小标题 |
| 11 号 | 28 DLU | 正文 |
| 10 号 | 25 DLU | 说明、许可证 |

控件高度 = 行数 × 行高 **+ 一行留白**，否则最后一行贴着控件下边缘，
看起来就像被裁掉了。

半角字符宽度：16 号 10.8 px、12 号 8.1 px、11 号 7.4 px、10 号 6.7 px；
全角字符约为半角的 2.35 倍。

> 排查用的两个小知识：
> MSI 的安装向导对话框的窗口类名是 **`MsiDialogNoCloseClass`**（不是 `#32770`）；
> `PrintWindow` 抓不到按钮，而且会把静态文字画偏——**量尺寸要用
> `GetWindowRect`，别信截图**。

### 13.41 卸载不掉：属性表里写死 ALLUSERS=1 的后果

「在系统里点卸载，卸载不掉」的真正原因，和 UI 无关：

```
Note: 1: 1730
产品: InnerConnect -- 错误 1730。请 Administrator 移除此产品，
或与 Administrator 身份登录的用户数据以删除此产品。
```

**1730 = 这个产品被当成「全机器安装」，卸载要管理员权限。**
普通用户点卸载 → 弹提权 → 取消 → 「卸载不掉」。

**根因：`ALLUSERS=1` 被写进了安装包的 Property 表。**

WiX 的 `<Package>` **不写 `Scope` 时默认是 `perMachine`**，于是它往属性表里
写一行 `ALLUSERS=1`。MSI 读的是**缓存下来的安装包**里的这个属性，
所以即使这次装的是「仅当前用户」（文件进了 `%LOCALAPPDATA%\Programs`），
产品仍然被当成全机器产品：

- ARP（应用列表）条目写进 **HKLM** 而不是 HKCU；
- 卸载时要求管理员权限（1730）；
- 升级时也会去动别处的同名产品，报 1715。

**三种写法的差别（实测）：**

| 写法 | 属性表里的 ALLUSERS | 卸载要管理员吗 |
|---|---|---|
| 不写 `Scope` | `ALLUSERS=1` | **要**（连 per-user 安装也要） |
| `Scope="perMachine"` | `ALLUSERS=1` | 要 |
| `Scope="perUser"` | **不写这一行**（也不写 `MSIINSTALLPERUSER`） | 不要 ✓ |

`Scope="perUser"` 正是双作用域包需要的：**属性表里没有 ALLUSERS，
MSI 才不会在运行时把它当全机器产品**（缓存下来的包里写着 `ALLUSERS=1`，
MSI 读的是缓存副本，不是当前包）。

> WiX 不让手工声明 `ALLUSERS`（保留属性，重复声明直接报 WIX0091），
> `Value=""` 也不行（WIX0006）。所以只能靠 `Scope="perUser"`。

### 13.41b 作用域到底怎么选：**per-user 什么都不设，per-machine 设 ALLUSERS=1**

这一节是**实测出来的**，和微软文档《Single Package Authoring》的推荐写法
不一样——照文档写会装不上。

#### 文档推荐的写法（在 WiX v6 上用不了）

文档说双用途包应该在 Property 表里写 `ALLUSERS=2` + `MSIINSTALLPERUSER=1`，
运行时用 `MSIINSTALLPERUSER=1`（per-user）/ `""`（per-machine）来切换。

**前提是包本身不能是「UAC 兼容包」。** 而 `Scope="perUser"` 恰好会把它变成
UAC 兼容包——WiX 源码（`Compiler_Package.cs`）：

```csharp
case "perUser":
    isPerMachine = false;
    sourceBits |= 8;          // ← summary info 的 WordCount 第 3 位
    break;
```

bit 8 = 「这个包不需要提权」。MSI 见到这一位就会说：

```
MSIINSTALLPERUSER property is not valid for UAC compliant package.
Ignoring the MSIINSTALLPERUSER property.
```

于是只剩 `ALLUSERS=2` 生效，而 `ALLUSERS=2` 的语义是
**「当前用户是管理员就装全机器」**——本机账户在 `BUILTIN\Administrators` 里
（即使没提权，MSI 看的是组成员身份），于是 MSI 判成 per-machine，
非提权用户直接报 **1925**：

```
Product: InnerConnect -- Error 1925. You do not have sufficient privileges to
complete this installation for all users of the machine.
```

**报错码 1708 是假象**——MSI 失败之后去重新打开安装源才报 1708，
真正的原因是 1925。排查时一定要往**前面**找第一条错误码。

WiX v6 既没有 `Scope="perUserOrMachine"`（v7 才有），
也没有能单独控制那个 bit 的 `Package/@InstallPrivileges`，
所以文档那套在 v6 上走不通。

#### 实际能用的写法

微软文档 ALLUSERS 一节里还有一条被忽略的规则：

> If the ALLUSERS property value is not set, the system uses the
> **per-user** installation context.

于是：

| 场景 | 属性表 | 运行时 | 结果 |
|---|---|---|---|
| 装「仅当前用户」 | **不写 ALLUSERS** | 不设 | per-user ✓（管理员也一样） |
| 装「为所有用户」 | 不写 ALLUSERS | `SetProperty ALLUSERS=1` | per-machine ✓（弹 UAC） |
| 修复/卸载 per-machine 装好的机器 | 不写 ALLUSERS | `SetProperty ALLUSERS=1`（按 HKLM 标记判断） | 保持 per-machine，不报 1730 |

也就是说：**per-user 分支一个属性都不用设**。

> 实测：per-user 安装 → 文件进 `%LOCALAPPDATA%\Programs\InnerConnect`、
> 产品注册落在**用户 SID** 下的 UserData、非提权安装成功；
> per-user 安装 → 非提权卸载 → 退出码 0、文件真被删掉、**不报 1730**。

#### 两个已知现象（不是 bug）

1. **per-user 安装的「应用和功能」条目写在 HKLM**，不是 HKCU。
   用一个最小包（只有一个文件、只有 HKCU）复现过——只要 `Scope="perUser"`
   且 ALLUSERS 不设，MSI 就这么写。**不影响功能**：非提权卸载照样成功、
> 不报 1730（产品本身注册在用户 SID 下，MSI 认得它是 per-user）。
2. **per-user 安装的组件在卸载时可能不删**，日志里是
   `Disallowing uninstallation of component: {…} since another client exists`。
   原因是**机器上有别的旧安装注册了同样的组件 GUID**
   （WiX 按文件路径生成 GUID，载荷一样 GUID 就一样）。
   旧安装的注册清干净就不会有这问题——**不是安装包的问题**。

### 13.41c 卸载时 REINSTALL 会把「卸载」变成「重装」

这一条比 13.41 更隐蔽，也是「在系统里点卸载，卸载不掉」的**直接**原因：

```xml
<SetProperty Id="REINSTALL" Value="ALL"
             Condition="(ALREADYINSTALLED_USER OR ALREADYINSTALLED_MACHINE) AND MAINTENANCEACTION = &quot;1&quot;" />
```

从「应用和功能」卸载（或 `msiexec /x`）时**界面不会出现**，
`MAINTENANCEACTION` 停在默认值 1（=修复），条件照样成立，
`REINSTALL=ALL` 就被设上了——MSI 于是**把产品重新装了一遍**：

- 事件日志写「成功完成删除」（ID 1034，状态 0），文件和注册项却都还在；
- 反复卸载多少次都没用。

条件里必须加上 `AND NOT REMOVE = "ALL"`：

- 维护页选了「卸载」→ `REMOVE=ALL` 由我们自己的 `SetREMOVE` 设；
- 从应用列表卸载 → `REMOVE=ALL` 由 MSI 自己设。

两种情况都看 `REMOVE`，而不是只看 `MAINTENANCEACTION`。

**连带后果**：残留的旧产品会把新安装也堵死——
同一个 UpgradeCode 下，旧的（per-machine）和新的（per-user）作用域冲突，
安装直接报 1638，旧产品还删不掉。

> 清理这类残留有个取巧的办法：**先把安装标记删掉**
> （`HKCU\Software\InnerConnect` / `HKLM\SOFTWARE\InnerConnect`），
> `ALREADYINSTALLED_*` 就为空了，卸载时那个 REINSTALL 条件不成立，
> 卸载才是真的卸载。

### 13.41d 卸载显示成功、文件却一个没少：`another client exists`

现象：卸载退出码 0、事件日志写「成功完成删除」、ARP 条目也没了，
**但程序目录里的文件一个都没删**。卸载日志里是：

```
Disallowing uninstallation of component: {BF172196-…} since another client exists
```

原因不在安装包，在**注册表**。Windows Installer 给每个组件在
**共享组件表**里记一份「谁在用」：

```
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\<SID>\Components\<哈希>
    命名值 = 打包后的产品码        值 = 文件路径
```

同一个命名值出现一次 = 一个「客户端」。旧安装（哪怕已经卸载、
`Products` 里的注册都删了）在这张表里的引用**还在**，
MSI 就会认为「还有别的客户端在用这个文件」，于是拒绝删除。

组件 GUID 是 WiX **按文件路径**生成的（载荷一样 GUID 就一样），
所以同一台机器上装过两版 InnerConnect，旧版的引用会挡住新版的卸载。

**清理时必须多删一张表**：`UserData\<SID>\Components\<哈希>` 里
指向 InnerConnect 安装目录的那几条引用（删掉命名值；整条空了就把键删掉）。

> 只删 `UserData\<SID>\Products` 是不够的——本项目就踩过：
> 头几轮清理脚本删了 ARP、MSI 产品注册、UserData\Products、缓存包，
> 文件还是删不掉，直到补上共享组件表这一项（一次清掉 330 处引用）。

`cleanup-test-installs.ps1` 现在有六步，第 3 步就是干这个的。

> 反过来找也很方便：按**文件路径**反查共享组件表，
> 指向 `…\Programs\InnerConnect\` 的条目就是我们的。

### 13.42 卸载时的数据残留

MSI 只会删自己装过的文件。程序运行时才产生的
`data\` / `config\` / `reports\` / `help\` / `dictionaries\` 它不认得，
卸载后会留在原地（每用户安装留在程序目录里，全机器安装留在
`%LOCALAPPDATA%\InnerConnect`）。

这些是用户自己的资产库、审计日志和报告，**默认不能删**——
静默删掉等于丢数据，而且「卸载后重装、配置还在」本来就是这个应用的设计
（见 13.36）。

所以做成维护页上的一个显式勾选框（`DELETEREDATA`，默认不勾），
勾上以后由一个延迟执行的自定义动作在 `RemoveFiles` 之后清理：

```xml
<CustomAction Id="RemoveLeftoverData" Directory="INSTALLFOLDER"
              ExeCommand='cmd.exe /c rmdir /s /q "[INSTALLFOLDER]\data" &amp; ...'
              Execute="deferred" Impersonate="no" Return="ignore" />
```

两个细节：

- 条件写 `REMOVE = "ALL" AND DELETEREDATA = "1"`。
  **升级时**旧版本也是这么被删的（`REMOVE=ALL`），但那时 `DELETEREDATA`
  是空的（属性在各自版本的包里，而且 Secure，命令行改不了），所以升级
  不会误删数据。
- `Impersonate="no"`（SYSTEM 身份）才删得掉当前用户的文件；
  `Return="ignore"` 保证删不掉也不让卸载失败。

## 待实现

RDP 网关与证书导入已实现，设计与踩过的坑见 `docs/待实现-RDP网关与证书导入.md`
与本文 13.28。

## 验证清单（提交前）

```powershell
dotnet build InnerConnect.slnx                              # 必须 0 警告 0 错误
dotnet test InnerConnect.Tests/InnerConnect.Tests.csproj    # 必须全部通过
```

启动程序，确认十页均可正常切换、无启动异常。

## 发布（产物不得含当前数据）

**发布一律走脚本，不要手工打包 bin 目录**：

```powershell
powershell -ExecutionPolicy Bypass -File .\publish-release.ps1
```

脚本按顺序做三件事，任何一步不过就中止、**不产出压缩包**：

1. **质量门禁**：构建 + 全部单元测试（对应上面那份验证清单）
2. **发布到全新目录**：`artifacts\publish\<版本>-<运行时>\`——
   绝不复用跑过程序的 `bin` 目录，那里可能有正在使用的数据
3. **内容检查 + 打包**：检查通过才生成 `artifacts\*.zip`

### 为什么第 3 步不能省

程序运行后会在**程序目录**留下这些（都相对 `AppDomain.CurrentDomain.BaseDirectory`）：

| 路径 | 内容 | 敏感性 |
|---|---|---|
| `data\` | 资产库数据库（IP、主机名、备注）+ 审计日志 + 报告快照 | **极高** |
| `reports\` | 安全检测 / 漏洞扫描的正式 PDF 报告、整改台账 | **极高** |
| `InnerConnect.exe.WebView2\` | 内嵌浏览器用户数据 | 中 |
| `dictionaries\` | 运行时下载的口令字典 | 低 |
| `help\` | 由 `docs\*.md` 生成的 HTML 帮助页 | 低（可再生） |

直接打包 `bin` 目录，等于把内网资产清单和安全评估报告一起发出去。
实测 `data\innerconnect.db` 单文件就有 260 MB 量级。

### 约定

- **源码可以推到 GitHub，发布产物必须干净**。`.gitignore` 已挡住 `*.db`、
  `**/bin/**/data/`、`artifacts/`，这些规则不许放松。
- 发布脚本里的禁止项清单（目录名 + 文件通配符）是**硬门禁**，
  `ReleasePackagingTests` 会检查它没有被删掉。
- 脚本必须存成 **UTF-8 带 BOM**：Windows PowerShell 5.1 读无 BOM 的 .ps1 会按
  ANSI 解码，中文注释里的字节会被当成语法，报出一堆莫名其妙的 `)` 错误。
- 调试符号（`*.pdb`）会嵌构建机源码路径，公开发布前由脚本移除。
- 审计一份已有产物用 `-VerifyOnly <目录>`：只检查、不构建不打包。

## 部署包目录 `up\`

`up\` 是**部署包目录**：放到服务器、交给用户的，就是这里的东西。
本项目的部署单元是 **MSI 安装包**（英文 + 简体中文各一个）。

```powershell
powershell -ExecutionPolicy Bypass -File .\copy-to-up.ps1
```

脚本按顺序做三件事，任何一步不过就中止、**不产出部署包**：

1. **质量门禁**：`dotnet build` + 全部单元测试（与上面那份验证清单一致）
2. **编译安装包**：`installer\build-msi.ps1`
   （它自己会再发布一次、剔除运行数据、校验必需文件、管理安装解包验证、生成 `.sha256`）
3. **同步到 `up\`**：复制 MSI 与 `.sha256`，并**逐个核对哈希**

### 为什么要单独一个脚本

「生成部署包」与「通过验证」必须是**同一个动作**。
手工复制的话，早晚会出现两种情况：

- 包里的是**旧版本**（改完代码忘了重新出包）
- **没过门禁就发出去了**（测试没过，先把包发出去再说）

第 3 步的哈希核对也不是多余的：复制过程中文件被改写或损坏，
发出去就是坏包，而用户拿到坏包的第一反应是「这软件装不上」。

### 约定

- `up\` **不进 git**（`.gitignore` 已挡住），它与 `artifacts\` 一样是生成目录。
- 同步前会先清空 `up\` 里的旧文件——目录里只保留本次产物，
  否则会留下上个版本的 MSI，用户分不清哪个是当前的。
- 复制要重试：杀毒软件与网盘同步客户端（`baidunetdiskhost.exe` 之类）
  会短暂占住刚写出来的文件，`PermissionDenied` 是暂时的，隔几秒再拷即可。
- 想只同步不重新出包：`copy-to-up.ps1 -SkipBuild`；
  想跳过测试：`-SkipTests`（只在刚单独跑过时用）。

### 读脚本输出前先看编码：**数字可能是假的**

本项目的控制台代码页是 **936（GBK）**，而脚本里
`[Console]::OutputEncoding = [System.Text.Encoding]::UTF8` 输出的是 UTF-8。
中文全角字符（`：` U+FF1A 之类）按 UTF-8 是 3 字节，被 GBK 解码时会
**吃掉后面的一个 ASCII 字符**。

实测踩过：

```
脚本输出：  大小：34.84 MB      ← 真实值
看到的：    大小：4.84 MB       ← 全角冒号把「3」吃掉了
```

差点为一个根本不存在的「体积算错」的 bug 去改发布脚本。
**判断依据**：用 Python 的 `os.path.getsize` 或
`Get-Item … | Select-Object Length` 量原始字节数，别信终端里那一行。

同样的坑对**任何**中文标点旁边的数字都成立（`：` `，` `；` 都是 3 字节）。
看到「数字对不上」时，先量一遍原始值再下结论。
