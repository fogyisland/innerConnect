# NTDS 离线审计说明

> 适用场景：**已获得书面授权**的内部安全审计。
> 必须在**隔离环境**（离线或专用审计网段）中进行，导出文件按等同「域管理员凭据」的密级保管。
> 本工具只做**结果解析与风险汇总**，不执行导出、不执行破解。

---

## 1. 先理解 NTDS.dit 是什么

`NTDS.dit` 是 Active Directory 的核心数据库文件，保存了域内所有对象（用户、组、计算机）以及**用户口令的 NT 哈希**。

它有三个特点，决定了"不能直接复制"：

| 特点 | 影响 |
|---|---|
| 运行时被 `lsass` 独占锁定 | 直接 `copy` 会失败或拿到损坏文件 |
| 哈希与「BootKey」绑定 | 单独一个 `ntds.dit` 解不开，必须配套 `SYSTEM` 注册表 hive |
| 位于 `C:\Windows\NTDS\` | 需要域控本地管理员权限 |

所以标准做法是：**先做快照/备份，再从快照里取文件**。

---

## 2. 三种导出方式（按推荐度排序）

### 方式一：ntdsutil IFM（推荐，微软官方）

IFM = Install From Media，本来是用于"离线提升额外域控"的官方功能，产出的就是一份可读的 NTDS 副本。

在**域控本机**以管理员身份执行：

```
ntdsutil
  activate instance ntds
  ifm
  create full C:\Audit\IFM
  quit
  quit
```

产出目录结构：

```
C:\Audit\IFM\
  Active Directory\ntds.dit
  registry\SYSTEM
  registry\SECURITY
```

优点：官方支持、不停机、不破坏 AD、文件可直接被 DSInternals 读取。
注意：`create full` 会包含 SECURITY hive，保管要求更高。

### 方式二：AD 快照（snapshot）

```
ntdsutil
  activate instance ntds
  snapshot
  create
  mount <上一步返回的 GUID>
  quit
  quit
```

挂载后快照出现在类似 `C:\$SNAP_xxx\` 的路径，从中复制：

```
C:\$SNAP_xxx\Windows\NTDS\ntds.dit
C:\$SNAP_xxx\Windows\System32\config\SYSTEM
```

用完记得卸载并删除：

```
ntdsutil
  snapshot
  unmount <GUID>
  delete <GUID>
```

优点：不改动生产文件；缺点：快照本身也是高敏数据，必须及时清理。

### 方式三：Windows Server Backup / 系统状态备份

通过 `wbadmin` 做一次 System State 备份，再从备份中还原出 `ntds.dit` 与注册表 hive。

优点：可纳入现有备份体系；缺点：流程较重，适合已有备份平台的场景。

---

## 3. 离线读取：从 NTDS 到哈希列表

在隔离的分析机上操作，**不要在生产域控上安装第三方工具**。

### 3.1 DSInternals（.NET，推荐）

```powershell
Install-Module DSInternals -Scope CurrentUser

# 读取单个账号，确认库能打开
Get-ADDBAccount -SamAccountName zhangsan `
  -DatabasePath  'C:\Audit\IFM\Active Directory\ntds.dit' `
  -BootKeyPath   'C:\Audit\IFM\registry\SYSTEM'

# 统计账号总数
Get-ADDBAccount -All `
  -DatabasePath 'C:\Audit\IFM\Active Directory\ntds.dit' `
  -BootKeyPath  'C:\Audit\IFM\registry\SYSTEM' |
  Measure-Object
```

要点：`-BootKeyPath` 指向的是 **SYSTEM** hive 文件，不是 SECURITY。

### 3.2 secretsdump（impacket，Python）

```bash
secretsdump.py -ntds ntds.dit -system SYSTEM -outputfile audit LOCAL
```

输出形如：

```
CORP\zhangsan:1105:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::
```

字段：`域\账号:RID:LM哈希:NT哈希:::`

---

## 4. 与 InnerConnect 对接

工具「⑧ 密码与合规 → A · 离线审计结果」支持两种输入：

### 格式一：`账号,哈希[,明文]` 的 CSV

```
zhangsan,8846f7eaee8fb117ad06bdd830b7586c,
lisi,5f4dcc3b5aa765d61d8327deb882cf99,
```

- 第 2 列必须是 16~64 位十六进制（NT 哈希为 32 位）
- 第 3 列可留空；破解完成后补上明文即可重新导入
- 工具会**丢弃明文**，只保留长度与模式特征

从 secretsdump 输出转成上述格式（PowerShell）：

```powershell
Get-Content .\audit.ntds |
  Where-Object { $_ -match ':' } |
  ForEach-Object {
    $parts = $_ -split ':'
    $account = ($parts[0] -split '\\')[-1]
    $nthash  = $parts[3]
    "$account,$nthash,"
  } | Set-Content .\audit-accounts.csv -Encoding UTF8
```

### 格式二：hashcat potfile（`哈希:明文`）

```
8846f7eaee8fb117ad06bdd830b7586c:password
5f4dcc3b5aa765d61d8327deb882cf99:Password1
```

破解流程（**在你自己的隔离环境执行**）：

```bash
# 1. 从 CSV 提取哈希做字典/规则攻击
cut -d, -f2 audit-accounts.csv > hashes.txt

# 2. hashcat 模式 1000 = NT 哈希
hashcat -m 1000 -a 0 hashes.txt wordlist.txt -r rules/best64.rule

# 3. 产出 potfile 后导入工具 A 页
hashcat -m 1000 hashes.txt --show > audit.potfile
```

> 提示：NT 哈希无法直接"解密"，只能穷举比对。字典规模与算力决定命中率，建议先用真实口令策略定制字典（如 `公司名+年份`、`姓名拼音+特殊字符`），比通用大字典更有效。

---

## 5. 安全要求（重要）

1. **书面授权**：明确审计范围、时间窗口、数据保管责任人。
2. **隔离分析**：在断网或专用审计网段的分析机上执行破解，不要在生产网段跑 hashcat。
3. **密级等同域管**：`ntds.dit` + `SYSTEM` 等同于全部域账号凭据，泄露即等于域沦陷。
4. **限期销毁**：审计结束后按流程销毁导出文件与中间产物，保留审计记录而非数据本身。
5. **不要在生产域控安装工具**：DSInternals / hashcat 只装在分析机。
6. **注意合规**：多数企业要求此类操作报备，且不得对未授权范围执行。

---

## 6. 常见坑

| 现象 | 原因 | 处理 |
|---|---|---|
| `copy` 报文件被占用 | NTDS 运行时独占 | 用 IFM 或快照 |
| DSInternals 报 BootKey 无效 | 用了 `SECURITY` 而不是 `SYSTEM` | 改 `-BootKeyPath` 指向 SYSTEM |
| 读出的哈希全为 `31d6cfe0...` | 该账号为空口令 | 单独列为高风险 |
| CSV 导入后 0 条 | 哈希列不是纯十六进制，或含 `0x` 前缀 | 去掉前缀，确保 16~64 位 |
| 破解命中率极低 | 字典/规则与目标口令策略不匹配 | 按公司命名习惯定制字典 |
| IFM 目录体积很大 | 含 SECURITY hive 与日志 | 只保留 `ntds.dit` 与 `SYSTEM`，其余按流程销毁 |

---

## 7. 与本工具其他模块的关系

```
AD 体检（只读 LDAP）      → 发现策略/账号风险，不接触哈希
        ↓
策略差距分析（C 子页）    → 对标 CIS / 等保，输出整改清单
        ↓
NTDS 离线审计（本文档）   → 授权后离线导出 + 破解
        ↓
离线结果导入（A 子页）    → 汇总弱口令账号，输出风险报告
        ↓
弱口令合规检查（B 子页）  → 前置拦截，避免新的弱口令产生
```

在线爆破**不在**本工具范围内：会触发账户锁定、留下攻击痕迹，且难以界定责任边界。
