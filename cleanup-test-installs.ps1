$ErrorActionPreference = 'Continue'

# 清掉这台机器上残留的 InnerConnect 测试安装（需要管理员权限）
#
# ## 为什么普通卸载不管用
#
# 旧安装包里有这么一段（现已修好）：
#
#     <SetProperty Id="REINSTALL" Value="ALL" ... />
#
# 从「应用和功能」卸载时界面不会出现，MAINTENANCEACTION 停在默认值 1（=修复），
# 这个动作照样把 REINSTALL=ALL 设上了——MSI 于是**把产品重新装了一遍**，
# 日志里还写着「成功完成删除」，文件和注册项却都还在（事件 ID 1034：状态 0）。
#
# 卸载时那个动作是靠「安装标记」判断的：标记还在，条件就成立。
# 所以这里先把标记删掉，条件就不成立了，卸载才是真的卸载。
#
# 用法：在**管理员** PowerShell 里执行
#     .\cleanup-test-installs.ps1

function Remove-Marker {
    foreach ($key in @('HKCU:\Software\InnerConnect', 'HKLM:\SOFTWARE\InnerConnect')) {
        if (Test-Path $key) {
            Write-Host "  删除安装标记 $key"
            Remove-Item $key -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-RegisteredInnerConnect {
    $found = New-Object System.Collections.ArrayList
    foreach ($hive in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')) {
        Get-ChildItem $hive -ErrorAction SilentlyContinue | ForEach-Object {
            $prop = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            if ($prop.DisplayName -like '*InnerConnect*') {
                [void]$found.Add([pscustomobject]@{
                    Code    = $prop.PSChildName
                    Where   = $hive
                    Install = $prop.InstallLocation
                })
            }
        }
    }
    return $found
}

$registered = Get-RegisteredInnerConnect
if ($registered.Count -eq 0) {
    Write-Host '系统里没有登记着 InnerConnect，不需要清理。' -ForegroundColor Green
    return
}

Write-Host ("系统里登记着 {0} 个 InnerConnect：" -f $registered.Count) -ForegroundColor Cyan
foreach ($item in $registered) {
    Write-Host ("  {0}  {1}" -f $item.Code, $item.Install)
}

Write-Host ''
Write-Host '第 1 步：删除安装标记（否则卸载会被当成「修复」）……' -ForegroundColor Yellow
Remove-Marker

Write-Host ''
Write-Host '第 2 步：卸载（会弹一次提权，请点「是」）……' -ForegroundColor Yellow
foreach ($item in (Get-RegisteredInnerConnect)) {
    $process = Start-Process msiexec -ArgumentList @('/x', $item.Code, '/qn') -Wait -PassThru -ErrorAction SilentlyContinue
    Write-Host ("  {0} -> 退出码 {1}" -f $item.Code, $process.ExitCode)
}

Write-Host ''
Write-Host '第 3 步：清掉残留目录……' -ForegroundColor Yellow
foreach ($folder in @("$env:LOCALAPPDATA\Programs\InnerConnect",
                      "$env:LOCALAPPDATA\InnerConnect",
                      'C:\Program Files\InnerConnect')) {
    if (Test-Path $folder) {
        Write-Host "  删除 $folder"
        Remove-Item $folder -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ''
$left = Get-RegisteredInnerConnect
if ($left.Count -eq 0) {
    Write-Host '清理干净了。' -ForegroundColor Green
}
else {
    Write-Host '还剩下这些（看一下是不是别的程序装的同名产品）：' -ForegroundColor Yellow
    foreach ($item in $left) {
        Write-Host ("  {0}  {1}  ({2})" -f $item.Code, $item.Install, $item.Where)
    }
}
