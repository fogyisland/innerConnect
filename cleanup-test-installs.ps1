$ErrorActionPreference = 'Continue'

# 清掉这台机器上残留的 InnerConnect 测试安装（需要管理员权限）
#
# ## 为什么常规卸载不管用
#
# 两个原因叠在一起：
#
# 1. 旧安装包里有这么一段（现已修好）：
#
#        <SetProperty Id="REINSTALL" Value="ALL" ... />
#
#    从「应用和功能」卸载时界面不会出现，MAINTENANCEACTION 停在默认值 1（=修复），
#    这个动作照样把 REINSTALL=ALL 设上了——MSI 于是**把产品重新装了一遍**，
#    事件日志写着「成功完成删除」，文件和注册项却都还在。
#
# 2. 这台机器上 Windows Installer 的注册/注销步骤本身是坏的
#    （缓存目录 C:\Windows\Installer 被反复中断的安装搞脏了，
#    注销时报 1708 / 2318）。
#
# 所以这里不指望 msiexec 能删干净：直接清注册表 + 缓存文件。
#
# 用法：在**管理员** PowerShell 里执行
#     .\cleanup-test-installs.ps1

$productName = 'InnerConnect'

function Get-RegisteredProducts {
    $found = New-Object System.Collections.ArrayList
    $hives = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    foreach ($hive in $hives) {
        Get-ChildItem $hive -ErrorAction SilentlyContinue | ForEach-Object {
            $prop = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            if ($prop.DisplayName -like "*$productName*") {
                [void]$found.Add([pscustomobject]@{
                    Code    = $prop.PSChildName
                    ArpKey  = $_.PSPath
                    Install = $prop.InstallLocation
                })
            }
        }
    }
    return $found
}

function Get-CachedPackage([string]$code) {
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        return $installer.GetType().InvokeMember('ProductInfo', 'GetProperty', $null, $installer, @($code, 'LocalPackage'))
    }
    catch {
        return $null
    }
}

$registered = Get-RegisteredProducts
if ($registered.Count -eq 0) {
    Write-Host '系统里没有登记着 InnerConnect，不需要清理。' -ForegroundColor Green
    return
}

Write-Host ("系统里登记着 {0} 个 InnerConnect：" -f $registered.Count) -ForegroundColor Cyan
foreach ($item in $registered) {
    Write-Host ("  {0}  {1}" -f $item.Code, $item.Install)
}

# ---- 第 1 步：删掉 MSI 缓存里的安装包 ----
Write-Host ''
Write-Host '第 1 步：删除 MSI 缓存里的安装包……' -ForegroundColor Yellow
foreach ($item in $registered) {
    $cached = Get-CachedPackage $item.Code
    if ($cached -and (Test-Path $cached)) {
        Remove-Item $cached -Force -ErrorAction SilentlyContinue
        Write-Host "  删除 $cached"
    }
}

# ---- 第 2 步：删 ARP 条目 ----
Write-Host ''
Write-Host '第 2 步：删除「应用和功能」里的条目……' -ForegroundColor Yellow
foreach ($item in $registered) {
    Remove-Item $item.ArpKey -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "  删除 $($item.Code)"
}

# ---- 第 3 步：删 MSI 自己的产品注册 ----
Write-Host ''
Write-Host '第 3 步：删除 Windows Installer 的产品注册……' -ForegroundColor Yellow
$productsRoot = 'HKLM:\SOFTWARE\Classes\Installer\Products'
Get-ChildItem $productsRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $prop = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($prop.ProductName -like "*$productName*") {
        Remove-Item $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  删除 $($_.PSChildName)"
    }
}

# ---- 第 4 步：删安装标记和残留目录 ----
Write-Host ''
Write-Host '第 4 步：删除安装标记与残留目录……' -ForegroundColor Yellow
foreach ($key in @('HKCU:\Software\InnerConnect', 'HKLM:\SOFTWARE\InnerConnect')) {
    if (Test-Path $key) {
        Remove-Item $key -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  删除标记 $key"
    }
}
foreach ($folder in @("$env:LOCALAPPDATA\Programs\InnerConnect",
                      "$env:LOCALAPPDATA\InnerConnect",
                      'C:\Program Files\InnerConnect')) {
    if (Test-Path $folder) {
        Remove-Item $folder -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  删除目录 $folder"
    }
}

Write-Host ''
$left = Get-RegisteredProducts
if ($left.Count -eq 0) {
    Write-Host '清理干净了。' -ForegroundColor Green
}
else {
    Write-Host '还剩下这些：' -ForegroundColor Yellow
    foreach ($item in $left) {
        Write-Host ("  {0}  {1}" -f $item.Code, $item.Install)
    }
}
