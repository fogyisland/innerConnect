# InnerConnect 内网资产与安全工具

基于 **C# + WPF (.NET 8)** 的 Windows 桌面工具，使用 **SQLite** 本地持久化。连接密码默认现场输入、仅存在于内存；如需保存，可显式存入「凭据管理」，由 Windows DPAPI 加密后落库。

> 作者：徐鹏　·　邮箱：10853913@qq.com　·　仓库：https://github.com/fogyisland/innerConnect

> 仅用于获得授权的内部网络管理与安全自查，请勿用于未授权目标。

## 功能

1. **终端扫描**：选择本机网卡（用于确定网段），自动计算 IPv4 网段；逐地址探测 22 / 3389 / 23 三个端口，**只有至少一个可达才收录**（仅 Ping 通的设备不入库，因为它既连不上也判断不出系统）；结果自动写入数据库。
2. **端口扫描**：指定主机或 **CIDR 网段**（如 `10.0.1.0/24`、`10.0.1.1/16`，支持逗号/换行混写多个）与端口（支持 `22,80,8000-8100`），并发检测并将 22/3389 状态回写主机记录。网段展开有 65536 上限，大范围扫描前会提示预计耗时并二次确认。
3. **远程连接**：
   - 外部连接：`mstsc`(RDP)、`ssh`、`telnet`、自定义工具/URL。
   - **嵌入式 RDP**：基于 `MsTscAx` ActiveX 控件，直接在程序内显示远程桌面，支持多会话标签、断开/关闭。
   - **嵌入式 SSH**：基于 WebView2 + xterm.js + SSH.NET 的真终端，支持多会话标签；命令只记录文本，不记录输出。
   - 连接时输入的密码只在内存中用于建立会话，不落盘；若需要免输入，可在「分组管理 → 凭据管理」中保存，密码经 Windows DPAPI（机器级）加密后存入本地库，换机器后旧密文无法解密，会提示重新录入。
4. **分组管理**：**树形多级分组**（如 公司 → 业务 → 系统类型，层级不限）、按系统类型过滤、按过期状态过滤、分页浏览、新增/编辑/删除服务器；**右键菜单可把服务器加入叶子分组或移出分组**。
   - 主机只能挂在**叶子分组**（没有子分组的分组）上，父分组自动汇总所有子孙分组的数量。
   - 删除分组会级联删除其所有子孙分组，被删分组下的主机清除归属但保留主机本身。
5. **设置按钮**（窗口右上角）：配置 mstsc / telnet / ssh / cmd 的可执行文件路径或命令名、默认端口、扫描超时与并发、每页条数，以及自定义工具（`{host}`、`{port}` 占位符，可填跳转机 URL）。
6. **过期日期**：新增/编辑服务器时可设置过期日期；列表展示并在过期时以红色标记，支持按“已过期 / 未过期 / 长期有效”筛选。
7. **命令审计**：记录 SSH 会话中执行的命令文本（不含输出），支持按主机/用户/命令关键字和时间范围查询、CSV 导出、清理 30 天前记录。
8. **AD 活动目录问题审计**：只读查询域密码策略、密码永不过期、未要求预认证（AS-REP Roastable）、SPN（Kerberoastable）、adminCount、长期未登录等风险；不做任何密码猜测。只看域环境，主机侧问题归「安全检测」。
   - **体检发现**：策略与账号风险，可按级别筛选（含「未知」——读不到不算合格）。
   - **域密码策略 / 账号合规**：默认策略与细粒度策略明细、逐账号密码状态与风险项。
   - **基线差距**：体检结果对标 10 条 CIS / 等保 2.0 基线，逐条给出符合/不符合/无法判定与证据。
   - **离线审计**：解析破解工具输出或 `账号,哈希[,明文]` CSV，只保留长度与模式特征，明文不落盘、不上屏；支持导出结论 CSV。
   - **口令验证**：单账号、单次、许可式绑定，前置检查失败次数与锁定阈值；同一账号进程内失败后不再重试。
   - 说明文档：[docs/离线审计结果说明.md](docs/离线审计结果说明.md)、[docs/弱口令清单说明.md](docs/弱口令清单说明.md)
9. **安全检测**：服务暴露面（SMB 签名/空会话、WinRM、Redis/MongoDB/Elasticsearch 未授权、SNMP 默认社团字）、证书与协议（有效期、SHA-1、密钥长度、TLS 1.0/1.1）、主机基线（补丁/防火墙/RDP/共享，WMI）、登录审计（4624/4625/4740 汇总）、资产指纹。
10. **安全报告**：两个子页——**生成报告**（选模块生成 PDF）与**历史记录**（历次报告归档，支持内嵌预览、外部打开、删除）。手动生成的报告同样会归档；PDF 默认存于程序目录 `reports`。
11. **CSV 导入**：安全检测与端口扫描均支持导入目标清单，自动识别 `IP`/`Host`/`地址`/`主机`/`目标` 等列，兼容 UTF-8、UTF-8 BOM 与 GBK（Excel 中文默认）编码。

## 构建与运行

```powershell
# 需要 .NET 8 SDK（当前环境已安装 8.0.418 / 10.0.102）
dotnet restore InnerConnect.slnx
dotnet build InnerConnect.slnx
dotnet run --project InnerConnect/InnerConnect.csproj
```

也可直接双击 `InnerConnect\bin\Debug\net8.0-windows\InnerConnect.exe`。

运行单元测试（xUnit，覆盖 CIDR 边界、分组树汇总、CSV 编码兼容、扫描收录规则）：

```powershell
dotnet test InnerConnect.Tests/InnerConnect.Tests.csproj
```

发布请用仓库自带的脚本，不要手工打包 bin 目录：

```powershell
powershell -ExecutionPolicy Bypass -File .\publish-release.ps1
```

脚本会依次做三件事：先跑质量门禁（构建 + 单元测试），再把程序发布到全新的
`artifacts\publish\<版本>-<运行时>\` 目录，最后检查产物内容并打包成
`artifacts\InnerConnect-<版本>-<运行时>.zip`。

也可以只审计一份已有的产物（不构建、不打包）：

```powershell
powershell -ExecutionPolicy Bypass -File .\publish-release.ps1 -VerifyOnly .\artifacts\publish\1.0.0-win-x64
```

### 安装包（MSI）

除了免安装的压缩包，还能生成 **WiX v6 的 MSI 安装包**（安装向导有**中文版和英文版**两个包）：

```powershell
# 需要 wix 6.x：dotnet tool install --global wix --version 6.0.2
powershell -ExecutionPolicy Bypass -File .\installer\build-msi.ps1
```

产物：

| 文件 | 安装向导语言 |
|---|---|
| `artifacts\InnerConnect-<版本>-win-x64.msi` | 英文 |
| `artifacts\InnerConnect-<版本>-win-x64-zh-CN.msi` | 中文 |

安装向导里可以选择：

- **仅当前用户**（默认）：装到 `%LOCALAPPDATA%\Programs\InnerConnect`，**不需要管理员权限**。
- **这台电脑上的所有用户**：装到 `%Program Files\InnerConnect`，会弹 UAC。
- **创建桌面快捷方式**：勾选即可。

已经装过的话，首屏会变成「修复 / 卸载」。

本程序把配置、资产库、报告都写在**程序目录**下；装到 `Program Files` 时普通用户写不进去，
所以数据会改放 `%LOCALAPPDATA%\InnerConnect`——**程序共用、数据各人一份**。

安装包同样遵守「发布包不得含当前数据」的纪律：打包前会剔除
`data\`、`reports\`、`help\`、字典与浏览器数据，只保留漏洞库种子。
细节见 [`installer/README.md`](installer/README.md)。

> **发布包里不能有当前的数据。**
>
> 程序运行后会在程序目录留下资产库数据库、审计日志、正式 PDF 报告、口令字典、
> 浏览器用户数据等文件——直接打包 bin 目录等于把内网资产清单和评估报告一起发出去。
> 脚本会在打包前逐项检查，发现任何一项就**中止发布、不产出压缩包**。
> 源码可以推到 GitHub，但发布产物必须干净。

### 发布依赖清单

`--self-contained false`（框架依赖）发布时，目标机器需预先具备：

- **.NET 8 桌面运行时**（`Microsoft.WindowsDesktop.App 8.x`）。仅装 .NET Runtime 不够，WPF 需要 Desktop Runtime。
- **WebView2 Runtime**：嵌入式 SSH 终端依赖。Win11 与较新 Win10 通常已内置；若缺失，终端会提示安装，可到微软官网下载「WebView2 Runtime（Evergreen）」常青版引导程序。
- **OpenSSH 客户端**（可选）：外部 SSH 连接默认调用 `C:\Windows\System32\OpenSSH\ssh.exe`。嵌入式 SSH 由 SSH.NET 实现，不依赖系统 ssh.exe。
- **Telnet 客户端**（可选）：仅在用外部 Telnet 连接时需要，见下方「使用注意」。

随发布包一同输出、**无需单独安装**的文件：

- `MSTSCLib.dll` / `AxInterop.MsTscAx.dll`：嵌入式 RDP 的 COM 互操作程序集，位于 `Interop\`。项目已设 `Private=true`，`dotnet publish` 会自动带上；手动拷贝发布目录时不要漏掉这两个 DLL，否则 RDP 会话无法初始化。
- `Assets\terminal\**`：xterm.js 终端静态资源，随构建复制。
- `docs\*.md`：随程序打包的说明文档。

> 若想让目标机器免装 .NET 运行时，改用 `--self-contained true`（包体较大，但开箱即用）。RDP 的 COM 控件是 Windows 组件，本程序仅支持 Windows，不支持跨平台。

## 数据存储

- 数据库文件：程序目录下的 `data\innerconnect.db`（首次运行自动建表，无需安装数据库服务，便于随程序整体拷贝与备份）。
  旧版本放在 `%LocalAppData%\InnerConnect` 的数据会在首次启动时自动迁移过来。
- 表：`Hosts`（主机）、`HostGroups`（分组）、`CommandLogs`（命令审计）、`ConnectionLogs`（连接审计）、`Credentials`（加密凭据）、`AppSettings`（键值设置）。
- 扫描结果只更新探测字段，**不会覆盖**人工维护的别名、分组、过期日期与备注。
- 表结构变更在 `DatabaseService.Initialize()` 中通过 `EnsureSchema()` 自动补齐缺失列并建索引，
  从任意历史版本升级都能直接打开，无需手工执行迁移脚本。
- SQLite 已启用 WAL 模式，扫描写入与界面读取可并行。

## 使用注意

- **Telnet 客户端**：Windows 默认可能未启用。若提示找不到 `telnet.exe`，请以管理员身份执行：
  `dism /online /Enable-Feature /FeatureName:TelnetClient`，或在“设置”中指定已有 telnet 路径。
- **SSH**：使用 Windows 10/11 内置 OpenSSH 客户端；若未安装，请在“设置”中改为自定义 ssh.exe 路径。
- **网段大小**：/20 之类的网段会枚举 4094 个地址，扫描耗时较长；可用“停止”按钮随时取消，已扫到的结果会保留并入库。
- **端口扫描规模**：单次组合上限 50 万项（主机数 × 端口数），超过会提示缩小范围；组合数 ≥ 1000 时开扫前会二次确认预计耗时。
- **超时与并发**：在“设置”中按网络环境调整；默认 Ping 400ms、端口 300ms、并发 64。
- **过期日期**：到期仅作提醒，不会阻止连接。

## 项目结构

```
InnerConnect/
  Core/          MVVM 基类、命令、事件总线、服务容器、跨模块结果暂存
  Models/        数据模型与常量
  Data/          SQLite 持久化（含自动补列与索引）
  Services/      网卡/扫描/远程连接/设置/AD 审计/安全检测/报告服务
  ViewModels/    10 个功能页 + 设置页 ViewModel
  Views/         功能页、设置窗口、凭据/主机编辑、锁屏与解锁窗口
  Assets/        程序图标与内置终端资源（xterm.js）
  Themes/        色板令牌与控件样式
```
