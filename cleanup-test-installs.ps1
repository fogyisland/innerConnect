$ErrorActionPreference = 'Continue'

# 清掉这台机器上残留的 InnerConnect 测试安装（需要管理员权限）
#
# ## 为什么删了三遍还删不干净
#
# 一个「全机器安装」在注册表里有**三处**记录，删一处不算删：
#
#   1. ARP 条目        HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{ProductCode}
#   2. MSI 产品注册    HKLM\SOFTWARE\Classes\Installer\Products\{打包后的 GUID}
#   3. **UserData**    HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\<SID>\Products\{打包后的 GUID}
#
# 第 3 处才是「这个产品在机器上装着」的真正依据（managed 产品的 SID 是 S-1-5-18 = SYSTEM）。
# 只删 ARP，MSI 照样认为产品装着 → 新安装直接报 1715
# （"Cannot install this upgrade program"）。
#
# 另外旧安装包里有这么一段（现已修好）：
#
#     <SetProperty Id="REINSTALL" Value="ALL" ... />
#
# 从「应用和功能」卸载时界面不会出现，MAINTENANCEACTION 停在默认值 1（=修复），
# 条件照样成立，REINSTALL=ALL 就被设上了——MSI 于是**把产品重新装了一遍**，
# 事件日志写着「成功完成删除」，文件和注册项却都还在。
#
# 用法：在**管理员** PowerShell 里执行
#     .\cleanup-test-installs.ps1

$productName = 'InnerConnect'

function Remove-Key([string]$path) {
    if (Test-Path $path) {
        Remove-Item $path -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  删除 $path"
    }
}

# ---- 收集：ARP 条目 + UserData 里的产品注册 ----
$arpEntries = New-Object System.Collections.ArrayList
foreach ($hive in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                     'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')) {
    Get-ChildItem $hive -ErrorAction SilentlyContinue | ForEach-Object {
        $prop = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        if ($prop.DisplayName -like "*$productName*") {
            [void]$arpEntries.Add($_.PSPath)
        }
    }
}

$userDataRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData'
$userDataEntries = New-Object System.Collections.ArrayList
Get-ChildItem $userDataRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $sid = $_
    Get-ChildItem (Join-Path $sid.PSPath 'Products') -ErrorAction SilentlyContinue | ForEach-Object {
        $propsPath = Join-Path $_.PSPath 'InstallProperties'
        $props = Get-ItemProperty $propsPath -ErrorAction SilentlyContinue
        if ($props.DisplayName -like "*$productName*") {
            [void]$userDataEntries.Add([pscustomobject]@{
                Key         = $_.PSPath
                LocalPackage = $props.LocalPackage
            })
        }
    }
}

if ($arpEntries.Count -eq 0 -and $userDataEntries.Count -eq 0) {
    Write-Host '系统里没有 InnerConnect 的注册记录，不需要清理。' -ForegroundColor Green
    return
}

Write-Host ("找到 ARP 条目 {0} 个、UserData 产品注册 {1} 个" -f $arpEntries.Count, $userDataEntries.Count) -ForegroundColor Cyan
foreach ($entry in $userDataEntries) {
    Write-Host ("  {0}  <- {1}" -f (Split-Path $entry.Key -Leaf), $entry.LocalPackage)
}

# ---- 第 1 步：删 MSI 缓存里的安装包 ----
Write-Host ''
Write-Host '第 1 步：删除 MSI 缓存里的安装包……' -ForegroundColor Yellow
foreach ($entry in $userDataEntries) {
    if ($entry.LocalPackage -and (Test-Path $entry.LocalPackage)) {
        Remove-Item $entry.LocalPackage -Force -ErrorAction SilentlyContinue
        Write-Host "  删除 $($entry.LocalPackage)"
    }
}

# ---- 第 2 步：删 UserData 里的产品注册（关键的一步）----
Write-Host ''
Write-Host '第 2 步：删除 Windows Installer 的产品注册（UserData）……' -ForegroundColor Yellow
foreach ($entry in $userDataEntries) {
    Remove-Key $entry.Key
}

# ---- 第 3 步：删 MSI 自己的产品注册 ----
Write-Host ''
Write-Host '第 3 步：删除 Installer\Products 里的产品注册……' -ForegroundColor Yellow
$productsRoot = 'HKLM:\SOFTWARE\Classes\Installer\Products'
Get-ChildItem $productsRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $prop = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($prop.ProductName -like "*$productName*") {
        Remove-Key $_.PSPath
    }
}

# ---- 第 4 步：删 ARP 条目 ----
Write-Host ''
Write-Host '第 4 步：删除「应用和功能」里的条目……' -ForegroundColor Yellow
foreach ($path in $arpEntries) {
    Remove-Key $path
}

# ---- 第 5 步：删安装标记和残留目录 ----
Write-Host ''
Write-Host '第 5 步：删除安装标记与残留目录……' -ForegroundColor Yellow
foreach ($key in @('HKCU:\Software\InnerConnect', 'HKLM:\SOFTWARE\InnerConnect')) {
    Remove-Key $key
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
Write-Host '复查……' -ForegroundColor Cyan
$left = 0
Get-ChildItem $userDataRoot -ErrorAction SilentlyContinue | ForEach-Object {
    Get-ChildItem (Join-Path $_.PSPath 'Products') -ErrorAction SilentlyContinue | ForEach-Object {
        $props = Get-ItemProperty (Join-Path $_.PSPath 'InstallProperties') -ErrorAction SilentlyContinue
        if ($props.DisplayName -like "*$productName*") { $script:left++ }
    }
}
if ($left -eq 0) {
    Write-Host '清理干净了。' -ForegroundColor Green
}
else {
    Write-Host "还剩 $left 个注册。" -ForegroundColor Yellow
}
