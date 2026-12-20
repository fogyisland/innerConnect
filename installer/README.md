# InnerConnect MSI installer (WiX v6)

Builds Windows Installer packages for InnerConnect from a **pristine
`dotnet publish` output**.  **Two packages are produced — one with an
English wizard and one with a Chinese wizard.**

---

## Quick start / 快速开始

```powershell
# from the repository root
powershell -ExecutionPolicy Bypass -File .\installer\build-msi.ps1

# reuse an existing publish output (skip the dotnet publish step)
powershell -ExecutionPolicy Bypass -File .\installer\build-msi.ps1 -SkipPublish

# or point at a publish directory of your own
powershell -ExecutionPolicy Bypass -File .\installer\build-msi.ps1 -PublishDir artifacts\publish\1.0.1-win-x64
```

Result:

| File | Wizard language |
|---|---|
| `artifacts\InnerConnect-<version>-win-x64.msi` | English |
| `artifacts\InnerConnect-<version>-win-x64-zh-CN.msi` | Chinese |

(`<version>` is read from `<Version>` in `InnerConnect\InnerConnect.csproj`.)

在仓库根目录执行上面的命令即可。产物位于
`artifacts\InnerConnect-<版本>-win-x64.msi`，版本号与
`InnerConnect\InnerConnect.csproj` 中的 `<Version>` 保持一致。

Requirements: `wix` 6.x (`dotnet tool install --global wix --version 6.0.2`)
and the .NET 8 SDK.

---

## What the script does / 脚本做了什么

1. `dotnet publish` (Release, `win-x64`, framework dependent) into a fresh
   staging directory — **never** from `bin\`.
2. Copies the publish output to a payload directory and **prunes every piece
   of runtime data**:
   * directories `data`, `reports`, `help`, `dictionaries`, `*.WebView2*`
   * files `*.db`, `*.db-wal`, `*.db-shm`, `*.sqlite`, `*.sqlite3`, `*.log`,
     `*.pdf`, `*.csv`, `*.pfx`, `*.p12`, `*.key`, `*.pem`, `*.pdb`
   * single exception: `Assets\seeds\vuln-seed.sqlite.gz` — that is program
     content (the bundled vulnerability database seed), not runtime data.
3. Verifies the required payload files; the build fails loudly if one is
   missing.
4. Runs `wix build` over `InnerConnect.Installer.wxs`.
5. Verifies the result with `msiexec /a` (administrative install) and checks
   that the extracted tree contains every required file and no runtime data.

安装包内容只来自全新的 `dotnet publish` 输出，所有运行数据（资产库、审计
日志、报告、字典、浏览器数据）都会在打包前被剔除，只保留漏洞库种子这一个
程序内容例外。

---

## What gets installed / 安装内容

The wizard's **Setup Options** page offers two choices, and the page shows the
install path each of them leads to (the paths are formatted from the MSI
directory properties, so they are always the real ones):

| Choice | Install location | Elevation |
|---|---|---|
| **Just me** (default) | `%LOCALAPPDATA%\Programs\InnerConnect` | not required |
| **Everyone on this computer** | `%Program Files\InnerConnect` | UAC prompt |

### The scope has to be decided before `CostFinalize`

`CostFinalize` (sequence 1000) is where the client settles the cost, resolves
the target directories and decides the install mode (per-user vs per-machine,
i.e. which registry hive and which shortcut folders are used).  Everything the
user picks afterwards is ignored - that is why an earlier version showed both
options installing into the same folder.

So the *Setup Options* page sits at sequence **950**, before `CostFinalize` -
and before the `SetProperty` actions that MSI schedules at 994..999.
`ALLUSERS` and `INSTALLFOLDER` are both set there.

`SetDirectory` cannot be used for this: WiX v6 gives it no `Before`/`After`/
`Sequence` attributes, so it always runs at its default sequence (1500) -
*after* `CostFinalize`, when the target path is already fixed.  A `SetProperty`
action (a type 51 custom action) can be scheduled before `CostFinalize` in both
the UI and the execute sequence, and setting the `INSTALLFOLDER` property to an
absolute path is exactly how Windows Installer moves the install directory.

| Item | Location |
|---|---|
| Application | the folder chosen above |
| Start Menu shortcut | the user's own Start Menu (*just me*) or the shared one (*everyone*) |
| Desktop shortcut | optional, controlled by the check box on the *Setup Options* page |
| Add/Remove Programs | `InnerConnect`, publisher `InnerConnect Project`, help link <https://github.com/fogyisland/innerConnect> |

### The data always lives in the user's own profile

InnerConnect keeps its settings, asset database, reports and word lists in a
**writable** folder: next to the executable when that is possible, otherwise in
`%LOCALAPPDATA%\InnerConnect`.  A machine-wide install under `Program Files`
would otherwise be read-only for a normal user, and the product could not
persist anything.

The *program* is shared in the "everyone" case; the *data* is per user.  See
`Core\AppPaths.cs`.

### Already installed? / 已经装过了？

If InnerConnect is already on the machine, the first page becomes a
**maintenance page** instead of the welcome page:

- **Repair** — revalidates and reinstalls the program files (`REINSTALL`/`REINSTALLMODE`).
- **Uninstall** — removes the installation (`REMOVE=ALL`).

Detection is by the install marker in the registry: a per-user install writes
`HKCU\Software\InnerConnect\InstallFolder`, a per-machine install writes the
`HKLM` counterpart.  Both are searched, so the wizard notices an existing
installation no matter which scope was used and for which user.  The two
searches deliberately stay in two separate properties - a single one would
mean a failed search clearing the value found by the other.

## How the wizard is laid out / 安装向导的版面

* Every dialog is **769 x 577** - a 4:3 landscape, about 800 physical pixels
  tall on a 1080p screen (1 DLU is roughly one logical pixel).
* Text comes in four sizes, defined as MSI *text styles*:

  | Style | Size | Used for |
  |---|---|---|
  | `DlgTitle` | 16 pt bold | page title |
  | `DlgSubtitle` | 12 pt bold | section heading |
  | `DlgBody` | 11 pt | body text |
  | `DlgNote` | 10 pt | footnotes |

  The font name lives in the language file (`DlgFont`): Segoe UI for English,
  Microsoft YaHei UI for Chinese.  Segoe UI has no Chinese glyphs, so Chinese
  text would fall back to SimSun (a serif face) and look wrong next to the
  Latin text.
* A style is applied by **prefixing the text with `{&StyleName}`** - the `&`
  is required.  Written as `[StyleName]` it is treated as a *property*
  reference (and silently replaced by nothing), written as `{StyleName}` the
  braces are shown literally.  `{&DlgBody}` is the only form that works.
* `DefaultUIFont` points at a text style, so the controls without a style
  prefix (buttons, radio buttons, check boxes) use the same font as the body
  text.
* **The Text control does not word-wrap.**  A line that is too long simply
  runs past the dialog and gets cut off, so every paragraph is hard-wrapped by
  hand.  The strings are generated by a script that wraps them at the width of
  the control they go into.
* The *License Agreement* page shows the agreement in full and only lets you
  continue after the "I accept" box is ticked (the *Next* button carries
  `Condition="EULAACCEPTED = \"1\""`).

## Two things that are easy to get wrong

**1. The dialog chain must use `EndDialog Value="Return"`, not `NewDialog`.**
A `Show` action is one sequence step and its dialog blocks the sequence.
A chain built with `NewDialog` does **not** advance the sequence - the whole
chain is still the *first* `Show` action.  So the moment the chain ended with
`EndDialog Return`, the sequence moved on to the *next* `Show` action and
re-opened a dialog the user had already been through: the wizard looped
forever and the install finally died with status 1602 ("user cancelled").

Forward navigation therefore uses `EndDialog Value="Return"`; `NewDialog` is
only used for the "Cancel" confirmation.

**2. The `ProductCode` must be derived from the version, not random.**
WiX generates a random `ProductCode` by default.  Re-building the *same*
version then produces a different `ProductCode`, so `MajorUpgrade` treats the
previous build as an old version to remove.  If that old build was installed
somewhere else (per user vs. per machine) the removal fails and the install
dies with 1715 ("cannot install this upgrade program").  Deriving the
`ProductCode` from the version makes a same-version reinstall a *maintenance
operation* and leaves only real version bumps as upgrades.

`build-msi.ps1` computes it:

```powershell
$md5 = [System.Security.Cryptography.MD5]::Create()
$hash = $md5.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("InnerConnect|$version"))
$productCode = '{' + ([guid]::new($hash)).ToString().ToUpper() + '}'
```

## How the two languages are built / 两种语言怎么来的

The wizard text lives in `Strings.en-US.wxl` / `Strings.zh-CN.wxl` - one
`<String>` per visible sentence, so translators only ever touch those two
files.

WiX's own `[!StringId]` mechanism does **not** work on WiX v6: the control
text and the window title both come out **empty**, which leaves the wizard
with no title at all.  So `tools\apply_strings.py` substitutes the strings
into the `.wxs` before compiling:

```powershell
python installer\tools\apply_strings.py \
    installer\InnerConnect.Installer.wxs \
    installer\Strings.zh-CN.wxl \
    build\InnerConnect.Installer.zh-CN.wxs
```

`Codepage="936"` (GBK) is deliberate.  The UI strings are pure ASCII, but the
payload contains the user manual whose file names are Chinese
(`docs\使用说明.md`).  Windows Installer stores file names in the package
code page, so with 1252 the Chinese characters are silently dropped and the
application can no longer find its own help documents.

The package has **no `Scope` attribute**, i.e. it is a dual-purpose package
that can be installed per-user *or* per-machine.  `Scope="perUser"` would pin
every install to the user profile and the "for everyone" option would silently
do nothing.

The application writes its settings, its SQLite asset database, its reports
and its password dictionaries **next to the executable** when it can, and in
`%LOCALAPPDATA%\InnerConnect` when it cannot (a machine-wide install under
`C:\Program Files` is read only for a normal user).  See `Core\AppPaths.cs`.

安装包没有 `Scope` 属性（双用途包）：安装时可以让用户选「仅当前用户」
还是「为所有用户」，两个作用域装的是同一套程序。选「为所有用户」时装到
`C:\Program Files\InnerConnect`（需要管理员权限），选「仅当前用户」时装到
`%LOCALAPPDATA%\Programs\InnerConnect`。开始菜单 / 桌面快捷方式按作用域落在
对应位置，桌面快捷方式由“Setup Options”对话框上的复选框控制。

---

## Files / 文件

| File | Purpose |
|---|---|
| `InnerConnect.Installer.wxs` | WiX authoring: package metadata, directories, the wizard UI, shortcuts, ARP entries |
| `Strings.en-US.wxl` / `Strings.zh-CN.wxl` | every string the wizard shows (one file per language) |
| `tools/apply_strings.py` | substitutes the language file into the `.wxs` before compiling |
| `build-msi.ps1` | driver script: publish → prune → verify → `wix build` → verify MSI (UTF-8 **with BOM**) |

`InnerConnect.Installer.wxs` is driven by three preprocessor variables that
the script passes in:

* `$(ProductVersion)` – product version
* `$(PayloadDir)` – absolute path of the pruned payload that WiX harvests
* `$(IconFile)` – absolute path of `InnerConnect\Assets\app.ico`

---

## Notes / 注意事项

* The installer UI is authored by hand instead of using the `WixUI_*`
  styles: the styles shipped with WiX v6 embed a placeholder
  “Lorem ipsum” licence agreement dialog whose symbols are global scope and
  therefore cannot be overridden.
* `Codepage="936"` (GBK) is deliberate.  The installer UI is English, but the
  payload contains the user manual whose file names are Chinese
  (`docs\使用说明.md`).  Windows Installer stores file names in the package
  code page, so with 1252 the Chinese characters are silently dropped and
  the application can no longer find its own help documents.
* Upgrades are supported through `MajorUpgrade`
  (`AllowSameVersionUpgrades="yes"`, `Schedule="afterInstallInitialize"`).
* The MSI is built for `x64` (`-arch x64`).

### Wiring it into `publish-release.ps1`

The release script should call the driver after the publish output has been
produced and verified:

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\build-msi.ps1 `
    -PublishDir $publishDir -OutputRoot $OutputRoot
```

The MSI is written to `artifacts\InnerConnect-<version>-win-x64.msi`.
`-SkipPublish` makes the script reuse `artifacts\msi-staging\publish`
instead of publishing again.

发布脚本在生成并检查完发布包之后调用上面的命令即可，安装包会输出到
`artifacts\InnerConnect-<版本>-win-x64.msi`。

