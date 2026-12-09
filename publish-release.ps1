<#
.SYNOPSIS
    发布 InnerConnect：先过质量门禁，再产出**不含任何运行数据**的发布包。

.DESCRIPTION
    这个脚本存在的唯一理由：**发布包里不能有当前的数据**。

    程序在运行后会在程序目录留下这些东西：

      data\            资产库数据库（IP、主机名、备注、审计日志）与报告快照
      reports\         安全检测 / 漏洞扫描的正式 PDF 报告与整改台账
      help\            由文档生成的 HTML 帮助页
      dictionaries\    运行时下载的口令字典
      *.WebView2\      内嵌浏览器的用户数据

    直接把 bin 目录打成压缩包，等于把内网资产清单和安全评估报告一起发出去。
    所以这里坚持三步：

      1. 质量门禁：先构建、先跑测试（对应 AGENTS.md 的部署包质量门禁）
      2. 发布到全新目录：artifacts\publish\...，绝不复用跑过程序的 bin 目录
      3. 内容检查：发现任何运行数据就直接失败，不产出压缩包

    另外还会检查必需文件是否齐全——MSTSCLib / AxInterop.MsTscAx 少了，
    目标机器上的 RDP 会话起不来，而这种问题只有到了客户机器上才会暴露。

.PARAMETER Configuration
    构建配置，默认 Release。

.PARAMETER Runtime
    运行时标识，默认 win-x64。

.PARAMETER SelfContained
    自包含发布（目标机器不需要装 .NET 运行时），包体较大。

.PARAMETER SkipTests
    跳过测试。只在已经单独跑过测试时使用。

.PARAMETER OutputRoot
    产物根目录，默认仓库根下的 artifacts。

.PARAMETER VerifyOnly
    只做内容检查，不构建、不发布、不打包。给一个目录（或解压后的压缩包目录），
    用来审计**已有的**发布产物里有没有混进运行数据。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\publish-release.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\publish-release.ps1 -VerifyOnly .\artifacts\publish\1.0.0-win-x64
#>
[CmdletBinding()]
param(
    [string]$Configuration = 'Release',
    [string]$Runtime = 'win-x64',
    [switch]$SelfContained,
    [switch]$SkipTests,
    [string]$OutputRoot = 'artifacts',
    [string]$VerifyOnly = ''
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $repoRoot

# ===== 禁止出现在发布包里的东西 =====
#
# 目录名按名称匹配（任意层级），文件按扩展名/通配符匹配。
# 宁可误报——发布包里多一个 data\ 目录，代价只是多检查一次。
$forbiddenDirectories = @(
    'data',
    'reports',
    'help',
    'dictionaries'
)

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

# WebView2 用户数据目录名带版本号（InnerConnect.exe.WebView2），用通配符处理。
$forbiddenDirectoryPatterns = @('*.WebView2*')

# ===== 明确放行的文件 =====
#
# 漏洞库种子（seeds）是**程序内容**，不是运行数据：
# 它是漏洞库那个 SQLite 库，但里面只留漏洞表——
# 资产、设置、凭据、审计日志、报告一概没有。
# 用户装好就有漏洞数据可用，不用自己从 NVD 下载。
#
# 只放行这一个文件，其它一律照旧禁止。
$allowedFiles = @(
    'Assets\seeds\vuln-seed.sqlite.gz'
)

# ===== 发布包里必须有的东西 =====
#
# 缺任何一个都要失败：这些是目标机器上真正跑起来的前提。
$requiredItems = @(
    'InnerConnect.exe',
    'InnerConnect.dll',
    'Assets',
    'docs',
    'LatoFont'
)

# 漏洞库种子：缺了它用户就得自己下 2 GB 的库，用途少了一半。
$requiredFilePatterns = @(
    'MSTSCLib.dll',
    'AxInterop.MsTscAx.dll',
    'vuln-seed.sqlite.gz'
)

function Write-Step([string]$message) {
    Write-Host ''
    Write-Host "==> $message" -ForegroundColor Cyan
}

function Fail([string]$message) {
    Write-Host "发布中止：$message" -ForegroundColor Red
    exit 1
}

# ===== 1. 质量门禁 =====

# 只审计已有目录时跳过构建与发布。
$auditOnly = -not [string]::IsNullOrWhiteSpace($VerifyOnly)

if (-not $auditOnly) {
    Write-Step "质量门禁：构建（$Configuration）"
    & dotnet build InnerConnect.slnx -c $Configuration -v minimal
    if ($LASTEXITCODE -ne 0) {
        Fail "构建失败（退出码 $LASTEXITCODE）。"
    }

    if (-not $SkipTests) {
        Write-Step '质量门禁：单元测试'
        & dotnet test InnerConnect.Tests/InnerConnect.Tests.csproj -c $Configuration -v minimal
        if ($LASTEXITCODE -ne 0) {
            Fail "测试未全部通过（退出码 $LASTEXITCODE）。"
        }
    } else {
        Write-Host '（按参数跳过测试）' -ForegroundColor Yellow
    }
}

# ===== 2. 发布到全新目录 =====

$version = '0.0.0'
$csproj = Join-Path $repoRoot 'InnerConnect\InnerConnect.csproj'
$versionMatch = Select-String -Path $csproj -Pattern '<Version>([^<]+)</Version>' | Select-Object -First 1
if ($versionMatch) {
    $version = $versionMatch.Matches[0].Groups[1].Value.Trim()
}

$publishRoot = Join-Path $repoRoot (Join-Path $OutputRoot 'publish')
$publishDir = Join-Path $publishRoot "$version-$Runtime"
$zipPath = Join-Path $repoRoot (Join-Path $OutputRoot "InnerConnect-$version-$Runtime.zip")

if ($auditOnly) {
    $publishDir = (Resolve-Path $VerifyOnly).Path
    Write-Step "只做内容检查：$publishDir"
} else {
    Write-Step "发布到全新目录：$publishDir"
    if (Test-Path $publishDir) {
        # 只删自己创建的发布目录，绝不碰 bin（那里可能有正在使用的数据）。
        Remove-Item $publishDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $publishDir -Force | Out-Null

    $publishArgs = @(
        'publish', 'InnerConnect/InnerConnect.csproj',
        '-c', $Configuration,
        '-r', $Runtime,
        '--self-contained', $(if ($SelfContained) { 'true' } else { 'false' }),
        '-o', $publishDir
    )
    & dotnet @publishArgs -v minimal
    if ($LASTEXITCODE -ne 0) {
        Fail "发布失败（退出码 $LASTEXITCODE）。"
    }

    # 调试符号里会嵌构建机的源码路径（如 D:\Users\xxx\...），公开发布不该带。
    Get-ChildItem $publishDir -Filter '*.pdb' -File -Recurse -ErrorAction SilentlyContinue |
        ForEach-Object {
            Write-Host "  移除调试符号：$($_.Name)"
            Remove-Item $_.FullName -Force
        }
}

# ===== 3. 内容检查 =====

Write-Step '内容检查：确认发布包不含运行数据'

$problems = New-Object System.Collections.Generic.List[string]

foreach ($dir in Get-ChildItem $publishDir -Directory -Recurse -Force) {
    if ($forbiddenDirectories -contains $dir.Name) {
        $problems.Add("目录 $($dir.FullName.Substring($publishDir.Length + 1))")
    }

    foreach ($pattern in $forbiddenDirectoryPatterns) {
        if ($dir.Name -like $pattern) {
            $problems.Add("目录 $($dir.FullName.Substring($publishDir.Length + 1))")
        }
    }
}

foreach ($file in Get-ChildItem $publishDir -File -Recurse -Force) {
    # 明确放行的种子文件跳过（它是程序内容，不是运行数据）。
    $relative = $file.FullName.Substring($publishDir.Length + 1)
    if ($allowedFiles -contains $relative) {
        continue
    }

    foreach ($pattern in $forbiddenFilePatterns) {
        if ($file.Name -like $pattern) {
            $problems.Add("文件 $relative")
        }
    }
}

if ($problems.Count -gt 0) {
    Write-Host '发布包中出现了运行数据：' -ForegroundColor Red
    $problems | Select-Object -First 30 | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    if ($problems.Count -gt 30) {
        Write-Host "  …… 另有 $($problems.Count - 30) 项" -ForegroundColor Red
    }
    Fail '发布包包含运行数据，未生成压缩包。'
}

Write-Host '  运行数据检查通过（无 data / reports / help / dictionaries / WebView2 数据 / 数据库 / 报告；漏洞库种子为明确放行的程序内容）' -ForegroundColor Green

# 必需文件检查
$missing = New-Object System.Collections.Generic.List[string]
foreach ($item in $requiredItems) {
    if (-not (Test-Path (Join-Path $publishDir $item))) {
        $missing.Add($item)
    }
}
foreach ($pattern in $requiredFilePatterns) {
    if (-not (Get-ChildItem $publishDir -Filter $pattern -File -Recurse -ErrorAction SilentlyContinue)) {
        $missing.Add("*$pattern")
    }
}

if ($missing.Count -gt 0) {
    $missing | ForEach-Object { Write-Host "  缺少 $_" -ForegroundColor Red }
    Fail '发布包缺少必需文件（目标机器上会起不来）。'
}

Write-Host '  必需文件检查通过' -ForegroundColor Green

# ===== 4. 打包 =====

if ($auditOnly) {
    Write-Host ''
    Write-Host '仅做检查，未打包。' -ForegroundColor Green
    exit 0
}

Write-Step "打包：$zipPath"
if (Test-Path $zipPath) {
    Remove-Item $zipPath -Force
}

# 压缩要重试：杀毒软件、网盘同步客户端会短暂占住刚发布出来的文件，
# Compress-Archive 遇到被占用的文件会直接抛 PermissionDenied，
# 整个发布就卡在这里。文件被占住是暂时的，隔几秒再压就行。
$compressAttempts = 12
for ($attempt = 1; $attempt -le $compressAttempts; $attempt++) {
    try {
        Compress-Archive -Path (Join-Path $publishDir '*') -DestinationPath $zipPath -CompressionLevel Optimal -ErrorAction Stop
        break
    }
    catch {
        if ($attempt -ge $compressAttempts) {
            throw
        }

        Write-Host "  打包时文件被占用，几秒后重试（第 $attempt/$compressAttempts 次）" -ForegroundColor Yellow
        Start-Sleep -Seconds 5
    }
}

$fileCount = (Get-ChildItem $publishDir -File -Recurse).Count
$sizeMb = [math]::Round(((Get-ChildItem $publishDir -File -Recurse | Measure-Object Length -Sum).Sum / 1MB), 1)
$zipMb = [math]::Round(((Get-Item $zipPath).Length / 1MB), 1)

Write-Host ''
Write-Host "发布完成：$zipPath" -ForegroundColor Green
Write-Host "  文件数：$fileCount    目录体积：$sizeMb MB    压缩包：$zipMb MB"
Write-Host '  包内不含资产库、审计日志、PDF 报告、字典与浏览器数据。' -ForegroundColor Green
