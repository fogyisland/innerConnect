# InnerConnect MSI installer (WiX v6)

Builds a Windows Installer package for InnerConnect from a **pristine
`dotnet publish` output**.  The installer UI is **English only**.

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

Result: `artifacts\InnerConnect-<version>-win-x64.msi`
(`<version>` is read from `<Version>` in `InnerConnect\InnerConnect.csproj`).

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

| Item | Location |
|---|---|
| Application | `%LOCALAPPDATA%\Programs\InnerConnect` (per user) |
| Start Menu shortcut | `InnerConnect` (per user, `HKCU`) |
| Desktop shortcut | optional, controlled by the check box on the *Setup Options* dialog |
| Add/Remove Programs | `InnerConnect` 1.0.1, publisher `InnerConnect Project`, help link <https://github.com/fogyisland/innerConnect> |

The application writes its settings, its SQLite asset database, its reports
and its password dictionaries **next to the executable**, therefore the
package is scoped per user (`Scope="perUser"`, `ALLUSERS=2`,
`MSIINSTALLPERUSER=1`).  A machine wide install under `C:\Program Files`
would be read only for a normal user and the product could not persist
anything.

安装目录是当前用户可写的 `%LOCALAPPDATA%\Programs\InnerConnect`，
开始菜单快捷方式位于 `HKCU`，桌面快捷方式由“Setup Options”对话框上的
复选框控制。

---

## Files / 文件

| File | Purpose |
|---|---|
| `InnerConnect.Installer.wxs` | WiX authoring: package metadata, per-user directories, English UI, shortcuts, ARP entries |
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

