<#
.SYNOPSIS
    Builds the InnerConnect MSI installer (WiX v6).

.DESCRIPTION
    The MSI payload is ALWAYS built from a pristine `dotnet publish` output -
    never from bin\.  The publish output is written to a fresh staging
    directory, every piece of runtime data is pruned from it, the required
    payload files are verified and only then is the tree harvested by WiX.

    The following must never end up inside the MSI (they contain the internal
    asset inventory, audit logs, generated reports or browser profile data):

      data\            asset database (SQLite) + audit log + report snapshots
      reports\         generated PDF reports
      help\            generated HTML help
      dictionaries\    runtime password dictionaries
      *.WebView2*      embedded browser profile
      *.db *.db-wal *.db-shm *.sqlite *.sqlite3 *.log *.pdf *.csv
      *.pfx *.p12 *.key *.pem

    The single exception is Assets\seeds\vuln-seed.sqlite.gz - that is
    program content (the bundled vulnerability database seed), not runtime
    data, and it is explicitly allowed.

    The installer is per-user (Scope="perUser") and installs into
    %LOCALAPPDATA%\Programs\InnerConnect, because the application writes its
    settings, database and reports next to the executable.

.PARAMETER Configuration
    Build configuration of the application.  Default: Release

.PARAMETER Runtime
    Runtime identifier of the publish.  Default: win-x64

.PARAMETER OutputRoot
    Directory that receives the MSI.  Default: artifacts

.PARAMETER StagingDir
    Scratch directory used for the publish output and the pruned payload.
    Default: artifacts\msi-staging

.PARAMETER PublishDir
    Reuse an existing publish output instead of publishing again.

.PARAMETER SkipPublish
    Reuse the existing publish output in the staging directory (equivalent to
    -PublishDir <staging>\publish).

.PARAMETER SkipInstallTest
    Skip the msiexec administrative-install verification of the produced MSI.
#>
[CmdletBinding()]
param(
    [string]$Configuration = 'Release',
    [string]$Runtime = 'win-x64',
    [string]$OutputRoot = 'artifacts',
    [string]$StagingDir = '',
    [string]$PublishDir = '',
    [switch]$SkipPublish,
    [switch]$SkipInstallTest
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$repoRoot = Split-Path -Parent $PSScriptRoot
$installerDir = $PSScriptRoot
Set-Location $repoRoot

# ===== 常量：禁止进入安装包的运行数据 =====

# 目录名（任意层级匹配）
$forbiddenDirectories = @(
    'data',
    'reports',
    'help',
    'dictionaries'
)

# 目录通配符
$forbiddenDirectoryPatterns = @('*.WebView2*')

# 文件通配符
$forbiddenFilePatterns = @(
    '*.db',
    '*.db-wal',
    '*.db-shm',
    '*.sqlite',
    '*.sqlite3',
    '*.log',
    '*.pdf',
    '*.csv',
    '*.pfx',
    '*.p12',
    '*.key',
    '*.pem'
)

# 明确放行的程序内容（相对发布目录，用 \ 分隔）
$allowedFiles = @(
    'Assets\seeds\vuln-seed.sqlite.gz'
)

# ===== 必需文件（缺少即失败） =====
$requiredItems = @(
    'InnerConnect.exe',
    'InnerConnect.dll',
    'Assets',
    'docs',
    'MSTSCLib.dll',
    'AxInterop.MsTscAx.dll',
    'Assets\seeds\vuln-seed.sqlite.gz'
)

function Write-Step([string]$message) {
    Write-Host ''
    Write-Host "==> $message" -ForegroundColor Cyan
}

function Fail([string]$message) {
    Write-Host "构建中止：$message" -ForegroundColor Red
    exit 1
}

# ===== 定位 WiX 编译器 =====
function Resolve-WixCommand {
    $onPath = Get-Command 'wix' -ErrorAction SilentlyContinue
    if ($onPath) {
        return $onPath.Source
    }

    $toolPath = Join-Path $env:USERPROFILE '.dotnet\tools\wix.exe'
    if (Test-Path $toolPath) {
        return $toolPath
    }

    Fail '找不到 WiX 编译器（wix）。请先安装：dotnet tool install --global wix --version 6.0.2'
}

# ===== 读取版本号 =====
$csproj = Join-Path $repoRoot 'InnerConnect\InnerConnect.csproj'
if (-not (Test-Path $csproj)) {
    Fail "找不到项目文件：$csproj"
}

$version = '0.0.0'
$versionMatch = Select-String -Path $csproj -Pattern '<Version>([^<]+)</Version>' | Select-Object -First 1
if ($versionMatch) {
    $version = $versionMatch.Matches[0].Groups[1].Value.Trim()
}
if ([string]::IsNullOrWhiteSpace($version)) {
    Fail '无法从 InnerConnect.csproj 读取 <Version>。'
}
Write-Host "InnerConnect 版本：$version"

# ===== 目录规划 =====
if ([string]::IsNullOrWhiteSpace($StagingDir)) {
    $StagingDir = Join-Path $OutputRoot 'msi-staging'
}
if (-not [System.IO.Path]::IsPathRooted($StagingDir)) {
    $StagingDir = Join-Path $repoRoot $StagingDir
}

$outputRootFull = $OutputRoot
if (-not [System.IO.Path]::IsPathRooted($outputRootFull)) {
    $outputRootFull = Join-Path $repoRoot $OutputRoot
}

$msiPath = Join-Path $outputRootFull "InnerConnect-$version-$Runtime.msi"

# 发布目录
if ([string]::IsNullOrWhiteSpace($PublishDir)) {
    $PublishDir = Join-Path $StagingDir 'publish'
}
if (-not [System.IO.Path]::IsPathRooted($PublishDir)) {
    $PublishDir = Join-Path $repoRoot $PublishDir
}

# 收割目录（WiX 从这里 harvest）
$payloadDir = Join-Path $StagingDir 'payload'

# ===== 1. 发布到全新目录 =====
if ($SkipPublish) {
    if (-not (Test-Path $PublishDir)) {
        Fail "-SkipPublish 指定了复用发布目录，但目录不存在：$PublishDir"
    }
    Write-Step "复用已有发布目录：$PublishDir"
}
else {
    Write-Step "发布到全新目录：$PublishDir"
    if (Test-Path $PublishDir) {
        Remove-Item $PublishDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $PublishDir -Force | Out-Null

    $publishArgs = @(
        'publish', 'InnerConnect/InnerConnect.csproj',
        '-c', $Configuration,
        '-r', $Runtime,
        '--self-contained', 'false',
        '-o', $PublishDir,
        '-v', 'minimal'
    )

    # 杀毒软件、网盘同步客户端、并行构建都可能短暂占住 obj\ 里的中间文件，
    # 失败后重试几次即可（与 publish-release.ps1 的做法一致）。
    $publishAttempts = 3
    for ($attempt = 1; $attempt -le $publishAttempts; $attempt++) {
        & dotnet @publishArgs
        if ($LASTEXITCODE -eq 0) {
            break
        }
        if ($attempt -ge $publishAttempts) {
            Fail "发布失败（退出码 $LASTEXITCODE）。"
        }
        Write-Host "  发布时文件被占用，几秒后重试（第 $attempt/$publishAttempts 次）" -ForegroundColor Yellow
        Start-Sleep -Seconds 5
    }
}

# ===== 2. 复制到收割目录并剔除运行数据 =====
Write-Step "准备安装负载：$payloadDir"
if (Test-Path $payloadDir) {
    Remove-Item $payloadDir -Recurse -Force
}
New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null

try {
    Copy-Item -Path (Join-Path $PublishDir '*') -Destination $payloadDir -Recurse -Force
}
catch {
    Fail "复制发布输出失败：$($_.Exception.Message)"
}

# 2.1 删除禁止的目录
$removedDirs = New-Object System.Collections.Generic.List[string]
Get-ChildItem $payloadDir -Directory -Recurse -Force | Sort-Object { $_.FullName.Length } -Descending | ForEach-Object {
    $relative = $_.FullName.Substring($payloadDir.Length + 1)
    $isForbidden = ($forbiddenDirectories -contains $_.Name)
    if (-not $isForbidden) {
        foreach ($pattern in $forbiddenDirectoryPatterns) {
            if ($_.Name -like $pattern) {
                $isForbidden = $true
                break
            }
        }
    }
    if ($isForbidden) {
        $removedDirs.Add($relative)
        Remove-Item $_.FullName -Recurse -Force
    }
}
if ($removedDirs.Count -gt 0) {
    $removedDirs | ForEach-Object { Write-Host "  剔除目录：$_" -ForegroundColor DarkGray }
}

# 2.2 删除禁止的文件（以及调试符号）
$removedFiles = New-Object System.Collections.Generic.List[string]
Get-ChildItem $payloadDir -File -Recurse -Force | ForEach-Object {
    $relative = $_.FullName.Substring($payloadDir.Length + 1)
    if ($allowedFiles -contains $relative) {
        return
    }
    $isForbidden = ($_.Extension -eq '.pdb')
    if (-not $isForbidden) {
        foreach ($pattern in $forbiddenFilePatterns) {
            if ($_.Name -like $pattern) {
                $isForbidden = $true
                break
            }
        }
    }
    if ($isForbidden) {
        $removedFiles.Add($relative)
        Remove-Item $_.FullName -Force
    }
}
if ($removedFiles.Count -gt 0) {
    $removedFiles | ForEach-Object { Write-Host "  剔除文件：$_" -ForegroundColor DarkGray }
}

# 2.3 删除空的父目录（发布目录里遗留的空壳）
Get-ChildItem $payloadDir -Directory -Recurse -Force | Sort-Object { $_.FullName.Length } -Descending | ForEach-Object {
    if (-not (Get-ChildItem $_.FullName -Force)) {
        Remove-Item $_.FullName -Recurse -Force
    }
}

# ===== 3. 必需文件检查 =====
Write-Step '检查必需文件'
$missing = New-Object System.Collections.Generic.List[string]
foreach ($item in $requiredItems) {
    if (-not (Test-Path (Join-Path $payloadDir $item))) {
        $missing.Add($item)
    }
}
if ($missing.Count -gt 0) {
    $missing | ForEach-Object { Write-Host "  缺少 $_" -ForegroundColor Red }
    Fail '发布输出缺少必需文件（目标机器上装完不可用）。'
}
Write-Host '  必需文件齐全' -ForegroundColor Green

# 3.1 运行数据复查（收割前最后一道闸）
$leftovers = New-Object System.Collections.Generic.List[string]
Get-ChildItem $payloadDir -Directory -Recurse -Force | ForEach-Object {
    if ($forbiddenDirectories -contains $_.Name) {
        $leftovers.Add("目录 $($_.FullName.Substring($payloadDir.Length + 1))")
    }
    foreach ($pattern in $forbiddenDirectoryPatterns) {
        if ($_.Name -like $pattern) {
            $leftovers.Add("目录 $($_.FullName.Substring($payloadDir.Length + 1))")
        }
    }
}
Get-ChildItem $payloadDir -File -Recurse -Force | ForEach-Object {
    $relative = $_.FullName.Substring($payloadDir.Length + 1)
    if ($allowedFiles -contains $relative) {
        return
    }
    foreach ($pattern in $forbiddenFilePatterns) {
        if ($_.Name -like $pattern) {
            $leftovers.Add("文件 $relative")
        }
    }
}
if ($leftovers.Count -gt 0) {
    $leftovers | Select-Object -First 30 | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    Fail '安装负载里仍有运行数据，已中止。'
}
Write-Host '  安装负载不含任何运行数据' -ForegroundColor Green


# ===== 4. 编译 MSI =====
#
# 每种语言各出一个安装包。
#
# 安装向导的文案写在 Strings.*.wxl 里（单一来源），
# 构建前先用 tools\apply_strings.py 把文案替换进 .wxs。
#
# 为什么不用 WiX 的 [!StringId] 机制：那套写法在 WiX v6 上解析出来是**空串**
# （控件文字、窗口标题全部变空），安装向导直接没有标题。
# 自己在构建前替换最稳。
$wix = Resolve-WixCommand
Write-Host "  WiX：$wix"

New-Item -ItemType Directory -Path $outputRootFull -Force | Out-Null

# 路径转斜杠 / 指向预处理变量，避免被当成 glob 展开
$payloadDirForWix = $payloadDir.Replace('\', '/')
$iconFile = Join-Path $repoRoot 'InnerConnect\Assets\app.ico'
if (-not (Test-Path $iconFile)) {
    Fail "找不到应用图标：$iconFile"
}
$iconFileForWix = $iconFile.Replace('\', '/')

# ProductCode 必须固定：按版本号推出来。
#
# 随机 GUID 的话，同一个版本重新构建出来的安装包 ProductCode 会变，
# MajorUpgrade 会把「上一个自己」当成旧版本卸载——而那个旧版本可能装在
# 另一个位置（每用户 / 全机器），卸载失败，安装就以 1715 收场
# （"无法安装此升级程序"）。
# 固定之后：同版本重装是「维护」（修复 / 卸载），跨版本才是「升级」。
$md5 = [System.Security.Cryptography.MD5]::Create()
$hash = $md5.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("InnerConnect|$version"))
$productCode = '{' + ([guid]::new($hash)).ToString().ToUpper() + '}'
Write-Host "  ProductCode: $productCode"


# 语言列表：文件名 = LCID（安装包名里带语言后缀）
$languages = @(
    @{ Name = 'en-US'; Lcid = 1033; Suffix = '' },
    @{ Name = 'zh-CN'; Lcid = 2052; Suffix = '-zh-CN' }
)

$wxsTemplate = Join-Path $installerDir 'InnerConnect.Installer.wxs'

foreach ($language in $languages) {
    $stringsFile = Join-Path $installerDir ("Strings.{0}.wxl" -f $language.Name)
    if (-not (Test-Path $stringsFile)) {
        Fail "缺少语言文件：$stringsFile"
    }

    $target = Join-Path $outputRootFull ("InnerConnect-{0}-{1}{2}.msi" -f $version, $Runtime, $language.Suffix)
    if (Test-Path $target) {
        # 上一轮的安装进程可能还占着这个文件，删不掉就重试几次。
        for ($attempt = 1; $attempt -le 10; $attempt++) {
            try {
                Remove-Item $target -Force -ErrorAction Stop
                break
            }
            catch {
                if ($attempt -ge 10) { throw }
                Start-Sleep -Seconds 2
            }
        }
    }

    # 用该语言的文案生成一份 .wxs
    $generated = Join-Path $StagingDir ("InnerConnect.Installer.{0}.wxs" -f $language.Name)
    & python (Join-Path $installerDir 'tools\apply_strings.py') $wxsTemplate $stringsFile $generated
    if ($LASTEXITCODE -ne 0) {
        Fail "生成 $($language.Name) 的 .wxs 失败（退出码 $LASTEXITCODE）"
    }

    Write-Step "编译 MSI（$($language.Name)）"
    Write-Host "  WiX：$wix"

    $wixArgs = @(
        'build',
        '-arch', 'x64',
        '-d', "ProductVersion=$version",
        '-d', "PayloadDir=$payloadDirForWix",
        '-d', "IconFile=$iconFileForWix",
        '-d', "PackageLanguage=$($language.Lcid)",
        '-d', "ProductCode=$productCode",
        '-o', $target,
        $generated
    )
    & $wix @wixArgs
    if ($LASTEXITCODE -ne 0) {
        Fail "WiX 编译失败（退出码 $LASTEXITCODE）"
    }
    if (-not (Test-Path $target)) {
        Fail "WiX 没有生成 MSI：$target"
    }

    $msiInfo = Get-Item $target
    Write-Host ''
    Write-Host "MSI 生成成功：$target" -ForegroundColor Green
    Write-Host ("  大小：{0:N2} MB" -f ($msiInfo.Length / 1MB))

    if ($language.Suffix -eq '') {
        $msiPath = $target
    }
}


# ===== 5. 验证：管理安装解包并核对文件清单 =====
if (-not $SkipInstallTest) {
    Write-Step '验证：msiexec /a 管理安装'
    $extractDir = Join-Path $StagingDir 'verify'
    if (Test-Path $extractDir) {
        Remove-Item $extractDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null

    $logFile = Join-Path $StagingDir 'msiexec-admin.log'

    # 1618 = "另一个安装正在进行中"。
    #
    # 上一轮安装被中断（例如用户在提权弹窗上点了取消）时，Windows Installer
    # 服务会把互斥体按住不放，之后所有 msiexec 调用都返回 1618。
    # 这种情况**不是这个安装包的问题**，重试几次通常不会好转，
    # 只能重启或结束掉那个挂起的安装。
    #
    # 所以这里把 1618 当成「验证跳过」而不是「构建失败」：
    # 包已经编译出来了，内容检查也已经过了；只是这一次的
    # 解包验证做不成。不该因此把整个发布卡住。
    $exitCode = 1618
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $process = Start-Process -FilePath 'msiexec.exe' `
            -ArgumentList @('/a', "`"$msiPath`"", '/qn', "TARGETDIR=`"$extractDir`"", '/l*v', "`"$logFile`"") `
            -Wait -PassThru
        $exitCode = $process.ExitCode

        if ($exitCode -ne 1618) {
            break
        }

        Write-Host "  Windows Installer 正忙（1618），重试 $attempt/3 …" -ForegroundColor Yellow
        Start-Sleep -Seconds 10
    }

    if ($exitCode -eq 1618) {
        Write-Host '  跳过解包验证：Windows Installer 被上一次中断的安装占用（1618）。' -ForegroundColor Yellow
        Write-Host '  安装包本身已编译并通过内容检查；重启后再跑一次即可补上这项验证。' -ForegroundColor Yellow
        return
    }

    if ($exitCode -ne 0) {
        if (Test-Path $logFile) {
            Get-Content $logFile -Tail 40 | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray }
        }
        Fail "管理安装失败（msiexec 退出码 $($process.ExitCode)）。"
    }

    $extracted = Get-ChildItem $extractDir -File -Recurse -Force
    $extractedDirs = Get-ChildItem $extractDir -Directory -Recurse -Force
    $normalized = $extracted | ForEach-Object {
        $_.FullName.Substring($extractDir.Length + 1).Replace('\', '/')
    }

    $problems = New-Object System.Collections.Generic.List[string]
    foreach ($item in $requiredItems) {
        $needle = $item.Replace('\', '/')
        $hit = $normalized | Where-Object { $_ -eq $needle -or $_ -like "*/$needle" -or $_ -like "*/$needle/*" }
        if (-not $hit) {
            $problems.Add("缺少 $item")
        }
    }

    # 运行数据复查：目录名
    foreach ($dir in $extractedDirs) {
        $relative = $dir.FullName.Substring($extractDir.Length + 1)
        if ($forbiddenDirectories -contains $dir.Name) {
            $problems.Add("运行数据目录 $relative")
        }
        foreach ($pattern in $forbiddenDirectoryPatterns) {
            if ($dir.Name -like $pattern) {
                $problems.Add("运行数据目录 $relative")
            }
        }
    }

    # 运行数据复查：文件名
    foreach ($file in $extracted) {
        $relative = $file.FullName.Substring($extractDir.Length + 1)
        if ($allowedFiles -contains $relative) {
            continue
        }
        foreach ($pattern in $forbiddenFilePatterns) {
            if ($file.Name -like $pattern) {
                $problems.Add("运行数据文件 $relative")
            }
        }
    }

    if ($problems.Count -gt 0) {
        $problems | Select-Object -First 30 | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
        Fail '管理安装解包结果与预期不符。'
    }

    Write-Host ("  解包文件数：{0}" -f $extracted.Count) -ForegroundColor Green
    Write-Host '  解包内容包含全部必需文件，且不含运行数据' -ForegroundColor Green
}

# ===== 6. 生成 .sha256 校验文件 =====
#
# 每个安装包旁边放一个同名 .sha256，格式是 GNU coreutils 那一套：
#     <64 位小写哈希>  <文件名>
# 发行说明里让用户用 Get-FileHash 核对，格式不一致就没法对。
#
# 放在脚本里生成，而不是每次手工算——手工的那几次已经漏过一次，
# 线上出现过哈希与文件对不上的情况。
Write-Step '生成 SHA256 校验文件'
foreach ($msi in Get-ChildItem $outputRootFull -Filter '*.msi' -File -ErrorAction SilentlyContinue) {
    $hash = (Get-FileHash $msi.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $sidecar = "$($msi.FullName).sha256"
    [System.IO.File]::WriteAllText($sidecar, "$hash  $($msi.Name)`n", (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ("  {0}  {1}" -f $hash.Substring(0, 16), $msi.Name)
}

Write-Host ''
Write-Host '完成。' -ForegroundColor Green
Write-Host "  MSI：$msiPath"
