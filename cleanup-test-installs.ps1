$ErrorActionPreference = 'Continue'

# 清掉这台机器上残留的 InnerConnect 测试安装（需要管理员权限）
#
# ## 为什么删了几遍还删不干净
#
# 一个产品在注册表里留下的痕迹不止一处，而且**每一处都会挡住卸载**：
#
#   1. ARP 条目      HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{ProductCode}
#   2. MSI 产品注册  HKLM\SOFTWARE\Classes\Installer\Products\{打包后的 GUID}
#   3. UserData      HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\<SID>\Products\{打包后的 GUID}
#   4. **共享组件表** HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\<SID>\Components\{哈希}
#
# 第 3 处是「这个产品在机器上装着」的真正依据（managed 产品的 SID 是 S-1-5-18 = SYSTEM）。
# 只删前两处，MSI 照样认为产品装着 -> 新安装直接报 1715。
#
# 第 4 处最隐蔽：每个条目的**命名值**是「打包后的产品码」= 文件路径。
# 旧产品的产品码还挂在上面，MSI 卸载时就会认为「还有别的客户端在用这个组件」，
# 于是拒绝删除文件：
#
#   Disallowing uninstallation of component: {…} since another client exists
#
# 结果就是「卸载显示成功，文件却一个没少」。这一处必须单独清。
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

$userDataRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData'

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

$userDataEntries = New-Object System.Collections.ArrayList
Get-ChildItem $userDataRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $sidDir = $_
    Get-ChildItem (Join-Path $sidDir.PSPath 'Products') -ErrorAction SilentlyContinue | ForEach-Object {
        $props = Get-ItemProperty (Join-Path $_.PSPath 'InstallProperties') -ErrorAction SilentlyContinue
        if ($props.DisplayName -like "*$productName*") {
            [void]$userDataEntries.Add([pscustomobject]@{
                Sid          = $sidDir.PSChildName
                Key          = $_.PSPath
                PackedCode   = $_.PSChildName      # 打包后的产品码
                LocalPackage = $props.LocalPackage
            })
        }
    }
}

# 共享组件表里的「旧产品码」有两条来源：
#   a) UserData\Products 里还没删掉的条目（键名就是打包后的产品码）
#   b) UserData\Components 里残留的引用 —— 这时 Products 已经删了，
#      只能按**文件路径**反查：指向 InnerConnect 安装目录的那几条就是我们的。
# 只做 a) 的话，清过一轮之后就再也找不到该清谁了。
$staleCodes = New-Object System.Collections.ArrayList
foreach ($entry in $userDataEntries) {
    [void]$staleCodes.Add($entry.PackedCode)
}
Get-ChildItem $userDataRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $componentsRoot = Join-Path $_.PSPath 'Components'
    Get-ChildItem $componentsRoot -ErrorAction SilentlyContinue | ForEach-Object {
        $componentKey = $_
        $item = Get-Item $componentKey.PSPath
        foreach ($name in $item.GetValueNames()) {
            $path = "$($item.GetValue($name))"
            if ($path -like '*InnerConnect*') {
                if (-not $staleCodes.Contains($name)) { [void]$staleCodes.Add($name) }
            }
        }
    }
}

if ($arpEntries.Count -eq 0 -and $userDataEntries.Count -eq 0 -and $staleCodes.Count -eq 0) {
    Write-Host '系统里没有 InnerConnect 的注册记录，不需要清理。' -ForegroundColor Green
    return
}

Write-Host ("找到 ARP 条目 {0} 个、UserData 产品注册 {1} 个" -f $arpEntries.Count, $userDataEntries.Count) -ForegroundColor Cyan
foreach ($entry in $userDataEntries) {
    Write-Host ("  {0}  {1}  <- {2}" -f $entry.Sid, $entry.PackedCode, $entry.LocalPackage)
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
Write-Host '第 2 步：删除 Windows Installer 的产品注册（UserData\Products）……' -ForegroundColor Yellow
foreach ($entry in $userDataEntries) {
    Remove-Key $entry.Key
}

# ---- 第 3 步：清共享组件表里的旧引用（不卸文件就永远是这几句）----
#
# Components\<哈希> 里的命名值 = 「打包后的产品码」，值 = 文件路径。
# 旧产品的产品码还挂着，MSI 就会说「还有别的客户端在用这个组件」，
# 拒绝删除文件（Disallowing uninstallation of component ... another client exists）。
Write-Host ''
Write-Host '第 3 步：清理共享组件表里的旧产品引用……' -ForegroundColor Yellow
$cleaned = 0
Get-ChildItem $userDataRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $componentsRoot = Join-Path $_.PSPath 'Components'
    Get-ChildItem $componentsRoot -ErrorAction SilentlyContinue | ForEach-Object {
        $componentKey = $_
        $names = (Get-Item $componentKey.PSPath).GetValueNames()
        $stale = @($names | Where-Object { $staleCodes -contains $_ })
        foreach ($name in $stale) {
            Remove-ItemProperty -Path $componentKey.PSPath -Name $name -Force -ErrorAction SilentlyContinue
        }
        if ($stale.Count -gt 0) {
            $script:cleaned += $stale.Count
            $left = @((Get-Item $componentKey.PSPath).GetValueNames())
            if ($left.Count -eq 0) {
                Remove-Item $componentKey.PSPath -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}
Write-Host "  清掉 $cleaned 处旧引用"

# ---- 第 4 步：删 MSI 自己的产品注册 ----
Write-Host ''
Write-Host '第 4 步：删除 Installer\Products 里的产品注册……' -ForegroundColor Yellow
$productsRoot = 'HKLM:\SOFTWARE\Classes\Installer\Products'
Get-ChildItem $productsRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $prop = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($prop.ProductName -like "*$productName*") {
        Remove-Key $_.PSPath
    }
}

# ---- 第 5 步：删 ARP 条目 ----
Write-Host ''
Write-Host '第 5 步：删除「应用和功能」里的条目……' -ForegroundColor Yellow
foreach ($path in $arpEntries) {
    Remove-Key $path
}

# ---- 第 6 步：删安装标记和残留目录 ----
Write-Host ''
Write-Host '第 6 步：删除安装标记与残留目录……' -ForegroundColor Yellow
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

# ---- 复查 ----
Write-Host ''
Write-Host '复查……' -ForegroundColor Cyan
$left = 0
Get-ChildItem $userDataRoot -ErrorAction SilentlyContinue | ForEach-Object {
    Get-ChildItem (Join-Path $_.PSPath 'Products') -ErrorAction SilentlyContinue | ForEach-Object {
        $props = Get-ItemProperty (Join-Path $_.PSPath 'InstallProperties') -ErrorAction SilentlyContinue
        if ($props.DisplayName -like "*$productName*") { $script:left++ }
    }
}
$leftArp = 0
foreach ($hive in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                     'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')) {
    Get-ChildItem $hive -ErrorAction SilentlyContinue | ForEach-Object {
        $prop = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        if ($prop.DisplayName -like "*$productName*") { $script:leftArp++ }
    }
}
if ($left -eq 0 -and $leftArp -eq 0) {
    Write-Host '清理干净了。' -ForegroundColor Green
}
else {
    Write-Host "还剩：UserData $left 个，ARP $leftArp 个。" -ForegroundColor Yellow
}
