<#
.SYNOPSIS
    质量门禁 -> 编译安装包 -> 同步到 up\ 目录。

.DESCRIPTION
    up\ 是**部署包目录**：放到服务器 / 交给用户的就是这里的东西。
    本项目的部署单元是 MSI 安装包（两个语言版本各一个）。

    之所以要有这个脚本，而不是手工复制：
    「生成部署包」与「通过验证」必须是**同一个动作**——
    手工复制的话，早晚会出现「包里的是旧版本」或者「没过门禁就发出去了」。

    顺序：

      1. 质量门禁：dotnet build（必须 0 警告 0 错误）+ 单元测试全部通过
      2. 编译安装包：installer\build-msi.ps1
         （它自己会再发布一次、剔除运行数据、校验必需文件、解包验证、生成 .sha256）
      3. 同步到 up\：复制 MSI 与 .sha256，并核对哈希

    服务器上不做任何验证，只负责运行。

.PARAMETER Configuration
    构建配置，默认 Release。

.PARAMETER Runtime
    运行时标识，默认 win-x64。

.PARAMETER OutputRoot
    安装包产出目录，默认 artifacts。

.PARAMETER UpDir
    部署包目录，默认 up。

.PARAMETER SkipTests
    跳过单元测试（只在刚单独跑过时用）。

.PARAMETER SkipBuild
    不重新编译安装包，只把 OutputRoot 里已有的安装包同步到 up\。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\copy-to-up.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\copy-to-up.ps1 -SkipBuild
#>
[CmdletBinding()]
param(
    [string]$Configuration = 'Release',
    [string]$Runtime = 'win-x64',
    [string]$OutputRoot = 'artifacts',
    [string]$UpDir = 'up',
    [switch]$SkipTests,
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $repoRoot

function Write-Step([string]$message) {
    Write-Host ''
    Write-Host "==> $message" -ForegroundColor Cyan
}

function Fail([string]$message) {
    Write-Host "中止：$message" -ForegroundColor Red
    exit 1
}

$outputRootFull = $OutputRoot
if (-not [System.IO.Path]::IsPathRooted($outputRootFull)) {
    $outputRootFull = Join-Path $repoRoot $OutputRoot
}
$upDirFull = $UpDir
if (-not [System.IO.Path]::IsPathRooted($upDirFull)) {
    $upDirFull = Join-Path $repoRoot $UpDir
}

# ===== 1. 质量门禁 =====

if (-not $SkipBuild) {
    Write-Step "质量门禁：构建（$Configuration）"
    & dotnet build InnerConnect.slnx -c $Configuration -v minimal
    if ($LASTEXITCODE -ne 0) {
        Fail "构建失败（退出码 $LASTEXITCODE），不出部署包。"
    }

    if (-not $SkipTests) {
        Write-Step '质量门禁：单元测试'
        & dotnet test InnerConnect.Tests/InnerConnect.Tests.csproj -c $Configuration -v minimal
        if ($LASTEXITCODE -ne 0) {
            Fail "测试未全部通过（退出码 $LASTEXITCODE），不出部署包。"
        }
    }
    else {
        Write-Host '（按参数跳过测试）' -ForegroundColor Yellow
    }

    # ===== 2. 编译安装包 =====
    Write-Step '编译安装包'
    & powershell -ExecutionPolicy Bypass -File (Join-Path $repoRoot 'installer\build-msi.ps1') `
        -Configuration $Configuration -Runtime $Runtime -OutputRoot $OutputRoot
    if ($LASTEXITCODE -ne 0) {
        Fail "安装包编译失败（退出码 $LASTEXITCODE）。"
    }
}
else {
    Write-Host '（按参数跳过构建，只同步已有安装包）' -ForegroundColor Yellow
}

# ===== 3. 同步到 up\ =====

Write-Step "同步到部署包目录：$upDirFull"

$msiFiles = @(Get-ChildItem $outputRootFull -Filter '*.msi' -File -ErrorAction SilentlyContinue)
if ($msiFiles.Count -eq 0) {
    Fail "$outputRootFull 里没有 MSI 安装包。"
}

New-Item -ItemType Directory -Path $upDirFull -Force | Out-Null

# 旧文件先清掉：目录里只保留本次的产物，
# 否则会留下上个版本的 MSI，用户分不清哪个是当前的。
Get-ChildItem $upDirFull -File -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-Item $_.FullName -Force
}

$copied = New-Object System.Collections.Generic.List[string]
foreach ($msi in $msiFiles) {
    # 复制要重试：杀毒软件与网盘同步客户端会短暂占住刚写出来的文件。
    $copiedOk = $false
    for ($attempt = 1; $attempt -le 12; $attempt++) {
        try {
            Copy-Item $msi.FullName -Destination (Join-Path $upDirFull $msi.Name) -Force -ErrorAction Stop
            $copiedOk = $true
            break
        }
        catch {
            if ($attempt -ge 12) { throw }
            Start-Sleep -Seconds 4
        }
    }

    $sidecar = "$($msi.FullName).sha256"
    if (Test-Path $sidecar) {
        for ($attempt = 1; $attempt -le 12; $attempt++) {
            try {
                Copy-Item $sidecar -Destination (Join-Path $upDirFull "$($msi.Name).sha256") -Force -ErrorAction Stop
                break
            }
            catch {
                if ($attempt -ge 12) { throw }
                Start-Sleep -Seconds 4
            }
        }
    }

    $copied.Add($msi.Name)
}

# ===== 4. 核对哈希 =====
#
# 复制完必须核对：哈希对不上说明复制过程中文件被改写/损坏，
# 发出去就是坏包。这里的 .sha256 就是发行说明里让用户核对用的那份。
Write-Step '核对哈希'
$hashProblems = New-Object System.Collections.Generic.List[string]
foreach ($name in $copied) {
    $target = Join-Path $upDirFull $name
    $source = Join-Path $outputRootFull $name
    $sourceHash = (Get-FileHash $source -Algorithm SHA256).Hash.ToLowerInvariant()
    $targetHash = (Get-FileHash $target -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($sourceHash -ne $targetHash) {
        $hashProblems.Add($name)
    }
    else {
        Write-Host ("  {0}  {1}" -f $targetHash.Substring(0, 16), $name)
    }
}
if ($hashProblems.Count -gt 0) {
    $hashProblems | ForEach-Object { Write-Host "  哈希不一致：$_" -ForegroundColor Red }
    Fail '同步后的文件哈希与源文件不一致。'
}

Write-Host ''
Write-Host "部署包已就绪：$upDirFull" -ForegroundColor Green
Write-Host ("  文件数：{0}" -f (Get-ChildItem $upDirFull -File).Count)
Write-Host ("  更新时间：{0}" -f (Get-Item $upDirFull).LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
Get-ChildItem $upDirFull -File | ForEach-Object {
    Write-Host ("    {0,-45} {1,8:N2} MB" -f $_.Name, ($_.Length / 1MB))
}
